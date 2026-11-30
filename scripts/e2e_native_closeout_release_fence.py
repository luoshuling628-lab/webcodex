#!/usr/bin/env python3
"""Real isolated Server + Runner negative closeout E2E across both restarts.

This intentionally cannot claim positive native removal while the production
Runner release gate is disabled. No production credentials, paths, or process
are touched; every Project and process is created under TemporaryDirectory.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import subprocess
import tempfile
from urllib.error import HTTPError
from urllib.request import Request

from e2e_local_agent_execution import Acceptance
from e2e_session_continuity_ws import check
import os


def stop(process):
    if process is None or process.poll() is not None:
        return
    if os.name == "nt":
        # Runner can own child processes retaining its log file after a
        # Windows terminate(). Kill only this isolated fixture process tree,
        # never any production process or unrelated Runner.
        subprocess.run(
            ["taskkill", "/PID", str(process.pid), "/T", "/F"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            check=False, timeout=15,
        )
    else:
        process.send_signal(__import__("signal").SIGINT)
    try:
        process.wait(timeout=15)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=5)


class CloseoutFenceSmoke(Acceptance):
    def close(self):
        stop(self.runner)
        stop(self.server)
        for log in self.logs:
            log.close()

    def launch(self, binary: str, args: list[str], env: dict) -> subprocess.Popen:
        # Windows binaries are named .exe. POSIX uses plain names.
        executable = self.bin_dir / (binary + (".exe" if __import__("os").name == "nt" else ""))
        log = (self.root / f"{binary}-{len(self.logs)}.log").open("wb")
        self.logs.append(log)
        return subprocess.Popen([str(executable), *args], env=env,
                                stdin=subprocess.DEVNULL, stdout=log, stderr=log)

    def prepare(self):
        # All Git objects, recovery refs, allowed roots and service credentials
        # belong to this disposable fixture, never to a production Project.
        super().prepare()
        stop(self.runner)
        self.runner = None
        config = self.root / "runner.toml"
        old = "allowed_roots = [" + json.dumps(str(self.project_dir)) + "]"
        content = config.read_text(encoding="utf-8")
        check(content.count(old) == 1, "fixture policy binding drifted")
        config.write_text(content.replace(old, "allowed_roots = [" +
                          json.dumps(str(self.root)) + "]"), encoding="utf-8")
        self.git(self.project_dir, "init", "-b", "main")
        self.git(self.project_dir, "config", "user.name", "Closeout fixture")
        self.git(self.project_dir, "config", "user.email", "fixture@example.invalid")
        (self.project_dir / "README.md").write_text("isolated closeout fixture\n")
        (self.project_dir / ".gitignore").write_text("*.cache\n", encoding="utf-8")
        self.git(self.project_dir, "add", "README.md", ".gitignore")
        self.git(self.project_dir, "commit", "-m", "fixture baseline")
        remote = self.root / "recovery.git"
        self.git(self.root, "init", "--bare", str(remote))
        self.git(self.project_dir, "remote", "add", "origin", str(remote))
        self.git(self.project_dir, "push", "origin", "main")
        self.runner = self.launch("webcodex-runner", ["--config", str(config)], self.env)
        self.wait_ready(self.project, self.owner)

    @staticmethod
    def git(cwd: Path, *args: str) -> str:
        return subprocess.run(["git", "-C", str(cwd), *args], check=True,
                              capture_output=True, text=True, timeout=30).stdout.strip()

    def probe(self) -> None:
        self.prepare()
        sentinel = self.project_dir / "unique-business-content.txt"
        sentinel.write_text("NEVER_DELETE_UNIQUE_CONTENT\n", encoding="utf-8")
        payload = {"project": self.project, "expected_revision": "sha256:" + "a" * 64}
        endpoint = "/api/admin/projects/native-closeout-admission"
        # A non-admin must not acquire a delete capability.
        # The generic fixture post() decodes only JSON and discards HTTP
        # status. Verify the real wire status here, so a 404 (stale binary)
        # cannot masquerade as the expected 403 authorization rejection.
        request = Request(self.url + endpoint, json.dumps(payload).encode(),
                          method="POST", headers={
                              "Authorization": "Bearer " + self.owner,
                              "Content-Type": "application/json",
                              "Accept": "application/json, text/event-stream",
                          })
        try:
            with self.opener.open(request, timeout=20) as response:
                rejected_status = response.status
                rejected = json.loads(response.read(2 * 1024 * 1024))
        except HTTPError as error:
            rejected_status = error.code
            rejected = json.loads(error.read(2 * 1024 * 1024))
        check(rejected_status == 403 and "error" in rejected,
              f"non-admin admission must return HTTP 403, got {rejected_status}")
        observed = self.post(endpoint, payload, self.bootstrap)
        check(observed.get("delete_authorized") is not True,
              "read-only admission advertised destructive authority")
        check(sentinel.read_text(encoding="utf-8") == "NEVER_DELETE_UNIQUE_CONTENT\n",
              "native closeout altered unique Project data")
        print("PASS: isolated Server/Runner closeout admission did not remove unique data")

        # Exercise the real trusted Session close event over Server HTTP
        # against an independently running Runner, not just admission.
        def tool(name: str, params: dict) -> dict:
            result = self.post("/api/tools/call",
                               {"tool": name, "params": params}, self.bootstrap)
            check(result.get("success") is True,
                  f"{name} failed: {result}")
            return result["output"]

        # Create a real managed child while the source is clean. The sentinel
        # is deliberately untracked in the source, so move its creation after
        # the worktree request and preserve it throughout subsequent restarts.
        sentinel.unlink()
        before = self.git(self.project_dir, "worktree", "list", "--porcelain")
        managed = tool("work_on_project", {
            "project": self.project, "mode": "worktree", "base_ref": "HEAD",
            "instruction": "isolated native closeout fixture",
        })
        child_session = managed["session_id"]
        check(managed.get("worktree", {}).get("managed") is True,
              "fixture did not create a managed worktree")
        after = self.git(self.project_dir, "worktree", "list", "--porcelain")
        check(before != after, "managed worktree was not physically created")

        def worktree_paths(porcelain: str) -> set[str]:
            return {line.removeprefix("worktree ") for line in porcelain.splitlines()
                    if line.startswith("worktree ")}

        new_paths = worktree_paths(after) - worktree_paths(before)
        check(len(new_paths) == 1, "expected one new isolated managed worktree")
        child_root = Path(next(iter(new_paths))).resolve()
        check(child_root.is_relative_to(self.root.resolve()),
              "refuse to touch a managed worktree outside the disposable fixture")
        child_unique = child_root / "unique-child-content.txt"
        child_ignored = child_root / "fixture-only.cache"
        child_unique.write_text("NEVER_DELETE_CHILD_UNTRACKED\n", encoding="utf-8")
        child_ignored.write_text("NEVER_DELETE_CHILD_IGNORED\n", encoding="utf-8")
        check("unique-child-content.txt" in
              self.git(child_root, "status", "--porcelain=v1", "--untracked-files=all"),
              "untracked child sentinel is not visible to Git")
        check("fixture-only.cache" in
              self.git(child_root, "ls-files", "--others", "--ignored", "--exclude-standard"),
              "ignored child sentinel is not visible to Git")

        def assert_child_preserved(stage: str) -> None:
            check(child_root.is_dir(), f"{stage}: managed child was removed")
            check(child_unique.read_text(encoding="utf-8") ==
                  "NEVER_DELETE_CHILD_UNTRACKED\n",
                  f"{stage}: untracked child content changed")
            check(child_ignored.read_text(encoding="utf-8") ==
                  "NEVER_DELETE_CHILD_IGNORED\n",
                  f"{stage}: ignored child content changed")
            check(self.git(self.project_dir, "worktree", "list", "--porcelain") == after,
                  f"{stage}: Git managed worktree registration changed")

        sentinel.write_text("NEVER_DELETE_UNIQUE_CONTENT\n", encoding="utf-8")
        child_closed = tool("close_session", {"session_id": child_session})
        check(child_closed.get("lifecycle") == "closed",
              "managed child Session did not durably close")
        assert_child_preserved("first child Session close")
        child_replay = tool("close_session", {"session_id": child_session})
        check(child_replay.get("already_closed") is True,
              "managed child repeated close was not idempotent")
        assert_child_preserved("repeated child Session close")
        print("PASS: managed child Session close preserved untracked and ignored content")

        started = tool("start_session", {
            "project": self.project,
            "title": "isolated-native-owner-wakeup",
        })
        session_id = started["session_id"]
        closed = tool("close_session", {"session_id": session_id})
        check(closed.get("lifecycle") == "closed"
              and closed.get("already_closed") is False,
              "first durable close did not complete")
        replay = tool("close_session", {"session_id": session_id})
        check(replay.get("already_closed") is True,
              "idempotent close replay did not hold")
        check(sentinel.read_text(encoding="utf-8") == "NEVER_DELETE_UNIQUE_CONTENT\n",
              "Session close wakeup deleted unique Project content")
        print("PASS: real Server Session close wakeup completed; idempotent; no delete")

        stop(self.server)
        self.server = None
        self.start_server()
        self.wait_ready(self.project, self.owner)
        check(sentinel.is_file(), "Server restart lost the unique file")
        assert_child_preserved("independent Server restart")
        persisted_child = tool("read_session_summary", {"session_id": child_session})
        check(persisted_child.get("lifecycle") == "closed",
              "Server restart lost the managed child durable Session closure")
        persisted = tool("read_session_summary", {"session_id": session_id})
        check(persisted.get("lifecycle") == "closed",
              "Server restart lost the durable closed Session")
        observed = self.post(endpoint, payload, self.bootstrap)
        check(observed.get("delete_authorized") is not True,
              "Server restart elevated read-only admission")
        print("PASS: independent Server restart retained fail-closed closeout boundary")

        stop(self.runner)
        self.runner = self.launch("webcodex-runner", ["--config", str(self.root / "runner.toml")], self.env)
        self.wait_ready(self.project, self.owner)
        check(sentinel.read_text(encoding="utf-8") == "NEVER_DELETE_UNIQUE_CONTENT\n",
              "Runner restart altered unique data")
        assert_child_preserved("independent Runner restart")
        observed = self.post(endpoint, payload, self.bootstrap)
        check(observed.get("delete_authorized") is not True,
              "Runner restart elevated read-only admission")
        print("PASS: independent Runner restart retained the unique file and delete gate")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="native-closeout-cross-process-") as root:
        smoke = CloseoutFenceSmoke(args.bin_dir.resolve(), Path(root))
        try:
            smoke.probe()
        finally:
            smoke.close()


if __name__ == "__main__":
    main()
