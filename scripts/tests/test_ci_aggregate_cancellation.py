"""Exercise checked-in aggregate scripts, not a second lane-policy implementation.

GitHub defines cancelled() as workflow cancellation, independently of each
needs.<job>.result. Tests pin the scheduler guard and run actual Bash bodies
against failed/cancelled/skipped children; they do not emulate hosted scheduling.
"""
from pathlib import Path
import os
import re
import shutil
import subprocess
import textwrap
import unittest

from scripts.tests.test_ci_contract_ownership import job

ROOT = Path(__file__).resolve().parents[2]
AGGREGATES = ("test", "test-macos", "test-windows", "test-native")


def aggregate(name: str) -> tuple[str, dict[str, str], str]:
    body = job((ROOT / ".github/workflows/ci.yml").read_text(), name)
    guard = re.search(r"^    if: (.+)$", body, re.MULTILINE)
    if guard is None:
        raise AssertionError(f"{name}: missing scheduler guard")
    env = dict(re.findall(r"^          ([A-Z_]+): \$\{\{ (needs\.[^\n]+) \}\}$", body, re.MULTILINE))
    script = re.search(r"^        run: \|\n((?:          [^\n]*\n|\n)+)", body, re.MULTILINE)
    if script is None:
        raise AssertionError(f"{name}: missing aggregate script")
    return guard.group(1), env, textwrap.dedent(script.group(1))


class AggregateCancellationTests(unittest.TestCase):
    def test_workflow_cancellation_guard_is_independent_of_child_results(self) -> None:
        for name in AGGREGATES:
            with self.subTest(name=name):
                guard, env, _ = aggregate(name)
                # Status function removes implicit success() gating, so failed
                # or skipped dependencies cannot suppress the aggregate.
                self.assertEqual(guard, "${{ !cancelled() }}")
                self.assertNotIn("needs.", guard)
                self.assertGreaterEqual(len(env), 4)
                self.assertNotIn("continue-on-error:", job((ROOT / ".github/workflows/ci.yml").read_text(), name))

    def run_gate(self, name: str, overrides: dict[str, str]) -> subprocess.CompletedProcess[str]:
        _, fields, script = aggregate(name)
        env = os.environ.copy()
        env.update({key: "true" if key.startswith("NEEDS_") else "success" for key in fields})
        if name == "test-macos":
            # Repository-wide decommission: both native Mac lanes must be skipped.
            env.update(NEEDS_CORE="false", NEEDS_DESKTOP="false",
                       CORE_RESULT="skipped", DESKTOP_RESULT="skipped")
        env.update(overrides)
        bash = shutil.which("bash")
        if bash is None:
            self.fail("Bash is required to validate Linux aggregate scripts")
        return subprocess.run([bash, "--noprofile", "--norc", "-c", script],
                              env=env, input="", text=True, capture_output=True, timeout=5)

    def test_required_child_failure_cancellation_or_skip_never_passes(self) -> None:
        for name in AGGREGATES:
            self.assertEqual(self.run_gate(name, {}).returncode, 0)
            _, fields, _ = aggregate(name)
            for lane in (key for key in fields if key.endswith("_RESULT")):
                rejected = ("failure", "cancelled", "") if name == "test-macos" and lane in (
                    "CORE_RESULT", "DESKTOP_RESULT") else ("failure", "cancelled", "skipped", "")
                for result in rejected:
                    with self.subTest(aggregate=name, lane=lane, result=result):
                        # Child cancellation is data, not workflow cancellation.
                        self.assertNotEqual(self.run_gate(name, {lane: result}).returncode, 0)

    def test_only_policy_optional_lanes_may_be_skipped(self) -> None:
        optional = {"test-macos": ("CORE", "DESKTOP"),
                    "test-windows": ("CORE", "RUNNER", "PACKAGE", "DESKTOP"),
                    "test-native": ("DOCKER",)}
        for name, lanes in optional.items():
            for lane in lanes:
                with self.subTest(aggregate=name, lane=lane):
                    self.assertEqual(self.run_gate(name, {f"NEEDS_{lane}": "false", f"{lane}_RESULT": "skipped"}).returncode, 0)
                    for result in ("failure", "cancelled", "success"):
                        self.assertNotEqual(self.run_gate(name, {f"NEEDS_{lane}": "false", f"{lane}_RESULT": result}).returncode, 0)


    def test_repo_wide_macos_execution_is_disabled_without_weakening_windows_linux(self) -> None:
        from scripts import collect_release_bundle, prepare_release_metadata
        workflow = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        extended = (ROOT / ".github/workflows/extended-native.yml").read_text(encoding="utf-8")
        release = (ROOT / ".github/workflows/release-build.yml").read_text(encoding="utf-8")
        standalone = (ROOT / ".github/workflows/release-desktop-darwin-x64.yml").read_text(encoding="utf-8")
        tunnel = (ROOT / ".github/workflows/tunnel-build.yml").read_text(encoding="utf-8")

        for name in ("test-macos-core", "test-macos-desktop"):
            with self.subTest(name=name):
                self.assertIn("if: ${{ false }}", job(workflow, name))
        macos = job(workflow, "test-macos")
        self.assertIn("NEEDS_CORE: 'false'", macos)
        self.assertIn("NEEDS_DESKTOP: 'false'", macos)
        self.assertEqual(self.run_gate("test-macos", {}).returncode, 0)
        for unexpected in ("success", "cancelled", "abandoned", "failure", ""):
            self.assertNotEqual(self.run_gate("test-macos", {
                "CORE_RESULT": unexpected,
            }).returncode, 0)

        self.assertIn("if: ${{ false }}", job(extended, "macos-intel"))
        self.assertIn('test "$MACOS_INTEL_RESULT" = skipped', job(extended, "summary"))
        self.assertIn("if: ${{ false }}", job(release, "macos"))
        self.assertNotIn("platform: darwin-", job(release, "unified-native"))
        self.assertNotIn("needs.macos.result", job(release, "assemble"))
        self.assertNotIn("darwin-", job(release, "assemble"))
        self.assertIn("if: ${{ false }}", job(standalone, "resolve"))
        self.assertNotIn("runner: macos-", job(tunnel, "tunnel"))
        self.assertTrue(all("darwin" not in p
                            for p in collect_release_bundle.PLATFORMS))
        self.assertTrue(all("darwin" not in p
                            for p in prepare_release_metadata.RUNTIME_PLATFORMS))
        # Native aggregate and Windows/Linux jobs remain mandatory.
        self.assertIn("MACOS_RESULT: ${{ needs.test-macos.result }}",
                      job(workflow, "test-native"))
        self.assertIn("WINDOWS_RESULT: ${{ needs.test-windows.result }}",
                      job(workflow, "test-native"))
        self.assertIn("needs.changes.outputs.needs_windows_runner == 'true'",
                      job(workflow, "test-windows-runner"))
        self.assertIn("  linux-arm64:", extended)
        self.assertIn("  windows-arm64:", extended)


    def test_every_workflow_macos_runner_job_is_explicitly_disabled(self) -> None:
        """Prevent new macOS lanes from bypassing the named retirement tests."""
        workflow_dir = ROOT / ".github" / "workflows"
        scanned = 0
        for path in sorted((*workflow_dir.glob("*.yml"), *workflow_dir.glob("*.yaml"))):
            document = path.read_text(encoding="utf-8")
            if "\njobs:\n" not in document:
                continue
            jobs = document.split("\njobs:\n", 1)[1]
            starts = list(re.finditer(r"(?m)^  ([A-Za-z0-9_-]+):\s*$", jobs))
            for index, item in enumerate(starts):
                body = jobs[item.end():starts[index + 1].start() if index + 1 < len(starts) else len(jobs)]
                allocates_mac = re.search(
                    r"(?im)^\s+(?:runs-on|runner|os):[^\n]*\bmacos(?:[-\w.]*)?", body
                )
                if allocates_mac is None:
                    continue
                scanned += 1
                with self.subTest(workflow=path.name, job=item.group(1)):
                    # It must be the job-level condition, not a skipped step.
                    self.assertRegex(body, r"(?m)^    if: \$\{\{ false \}\}\s*$")
        self.assertGreater(scanned, 0, "regression scan did not inspect a Mac runner job")


if __name__ == "__main__":
    unittest.main()
