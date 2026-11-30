# Native managed Worktree closeout: prelease evidence (2026-11-17)

## Identity and release boundary

- Identity: `ruoshui`; canonical governance repository: `luoshuling628-lab/ruoshui-ai-os`.
- Fresh-read Active Runtime: `RUNTIME-20261113-003`, exact SEALED bundle blob `a08a95e1c254dce87be5c487c257f3da9873a2bf`, verified.
- WebCodex candidate: PR #3 at baseline `7b402e97bdce93b864243248c125b1cbb47cdb3b` plus the test and this evidence note.
- Production native deletion is explicitly disabled in `crates/webcodex-runner/src/webcodex_runner/dispatch.rs` (`RELEASE_ADMITTED=false`).
- No production data deletion, live Runner restart, PR merge, or Runtime promotion was performed.

## Independently executed evidence

1. Built the candidate `webcodex-server` and `webcodex-runner` executable processes on Windows; both cargo builds exited 0.
2. Ran `python scripts/e2e_native_closeout_release_fence.py --bin-dir <isolated target/debug>` with actual isolated Server/Runner processes and temporary credentials, registry and Project:
   - PASS: ordinary Project credential cannot access admin-only closeout admission; sentinel containing unique content is preserved.
   - PASS: restart the Server process independently; no privilege escalation or sentinel deletion.
   - PASS: restart the Runner process independently; no privilege escalation or sentinel deletion.
   - The test is intentionally a **negative-path cross-process E2E**; it does **not** claim a native removal occurred.
3. Prior Runner real-Git fixture `native_closeout_full_runner_transaction_is_durable_and_idempotent` passed (1/1) with added fault injections at `git_removed` and `prepared` phases, unique-file blocking and exact receipt verification.
4. `bash scripts/release_check.sh --static-only` in Windows Git Bash: **FAIL at Stage 2**. A WindowsApps `python3` shim initially made tooling unavailable. Re-running with a bash-exported `python3` function bound to the installed Python 3.14.7 executed **888 Python tests: 16 failures, 158 errors, 64 skipped**. One observed error was `ModuleNotFoundError: No module named 'scripts'` from subprocess-based release tooling; this is a host-environment diagnostic, not grounds to waive the gate.
5. GitHub PR HEAD previously returned **zero associated Actions workflow runs** and **zero commit status checks**. PR #3 was Draft with **zero independent reviews**.

## Admission decision: NO-GO

The negative-path cross-process E2E and Runner crash-replay fixtures cannot substitute for the complete positive effect path. Before release:

- Establish independently verified trusted Owner issuance of the immutable deletion intent, including origin/ref reachability and exact Runner identity.
- Execute a complete **disposable-only** Server -> Runner native deletion -> Runner terminal journal -> Server receipt -> exact Registry CAS -> Session durable-lease release sequence with process restart, lost receipt, stale instance, and unique-content rejection.
- Prove no double execution and fail-closed behavior during mid-phase crashes using **actual independently launched Server and Runner processes**.
- Obtain complete independent CI Full Prelease and review evidence. Do not mark missing CI or reviews as PASS.
- Only after protected admission may code review, merge, controlled binary rollout, and fresh post-release Runtime validation proceed.

No change to `RELEASE_ADMITTED` or the production recovery opt-in setting is authorized by this evidence document.

## 2026-11-30 fresh-source Owner audit and release hold

This is a **source-locked read-only re-audit**, **not a production promotion** or authorization to enable native deletion. Current AI-OS Canonical Pointer is `RUNTIME-20261129-005` (exact SEALED bundle blob `a93e4395cf4c6527ba9dd03caaaafcca2298ba8c`), not the historical Runtime named in the 2026-11-17 evidence above.

- Exact Native Owner candidate PR #3 at re-audit: `0352d5bc2941ef4131b055fc996eabe7d8875484`. It contains an actual Server wakeup call from `src/tool_runtime/session_tools.rs` to `execute_native_closeout_from_durable_session_close`, Server-side Job+Session owner fencing in `src/admin_project_lifecycle.rs`, and the Runner-side `projects/native_closeout.rs` transaction (journal states `prepared -> git_removed -> unregistered`, terminal receipt and recovery checks). Code presence is **not** proof of deployment or production execution.
- **Exact fail-closed release switch verified in current source:** `crates/webcodex-runner/src/webcodex_runner/dispatch.rs`, lines 713–716: `const RELEASE_ADMITTED: bool = false;`, returning `native_closeout_release_not_admitted`. Do **not** flip this constant merely to advance PR status.
- Exact Runner native-closeout module Git blob `8278e31c36df12b7047aa1cacee7d749322b0ed3`; exact dispatch Git blob `e5f94370d500b56ad020f7fd0d40b443bb614755`. PR head had **zero associated Github check-runs** and **zero submitted independent reviews** at re-audit. Release profile and positive cross-process Server→Runner deletion E2E remain unproven.
- Current Windows production host reports WebCodex Runner build `a24c0c6ba8c0`, dirty=true, mismatched with Native Owner PR #3. No claim is made that candidate code was installed or auto-delete activated.
- On 2026-11-30, an **existing-Host-API orchestration** was executed end-to-end on a *disposable* Git worktree under `F:/00-若水-AI-OS/.ruoshui-managed-worktree-e2e-pr416-20261130`: WebCodex `register_project` → `work_on_project` Session `wc_sess_wY05zUIel2hUlGw0` → `close_session` (0 Active / 1 Closed) → revision-CAS `unregister_project` → Git `worktree remove` without force and exact filesystem cleanup. The final PowerShell receipt statement had a syntax error (exit 1); an **independent physical and WebCodex registry reread** verified root/worktree/Project absent. This test proves underlying installed APIs and Git can be orchestrated, **not** the native code's automatic Server→Runner consumer, held fences or persistent restart replay.
- AI-OS PR #346 is the **existing observer/Owner integration** candidate and contains fail-closed ignored-file/Git gates; AI-OS PR #416 is a separately unmerged **read-only audit** patch, not a release owner. Historical F worktrees remain out of automatic retirement scope.

**Actual next admission:** run exact-candidate comprehensive independent source CI and source-locked native *positive* cross-process Server→Runner transaction against disposable managed-worktree fixtures, including authentic Job/process/foreign lease checks, remote ref restoration, CAS, journal/restart replay and rejection of ignored-only unique files. Obtain independent review and guarded deployment authorization. Current state remains **RELEASE_HOLD / RELEASE_ADMITTED=false / NO PRODUCTION DELETE / NO RUNTIME PROMOTION**.
