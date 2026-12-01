# Agent Release Process Notes

Detailed release readiness lives in
[`RELEASE_CHECKLIST.md`](../RELEASE_CHECKLIST.md).

The optional Linux Runtime package flavor, explicit release selection, v2
installer manifest and retained legacy view are described in
[Linux Runtime packaging](../implementation/linux-runtime-packaging.md).

**Default agent policy** is defined in [`AGENTS.md`](../../AGENTS.md): external
changes, including deploys, require an explicit task and named destination. A
reviewed development build deployed only to named dogfood targets is distinct
from a release/publish rollout. This file expands that distinction; it does not
relax the default authorization rule.

---

## 1. Development dogfood deployments are not releases

An ordinary coding or review task never authorizes deployment or service
restart. When the user explicitly requests deployment of a reviewed development
commit to named dogfood targets, the operator may build/install/restart that
exact development build without starting the release process.

For iterative self-hosted deployment builds, prefer `cargo build --profile dogfood`
(and the resulting `target/dogfood/` binaries). This profile inherits release
runtime semantics while disabling LTO and enabling incremental compilation for
faster rebuilds. Formal release and publication artifacts continue to use the
`release` profile.

For that development deployment:

1. Change only the explicitly named targets. Do not create staging resources,
   deployment channels, or additional rollout state.
2. Record the requested source commit and verify the installed build with the
   existing build identity (`git_commit`, `git_dirty`, `built_at`). Do not invent
   a second build identity and do not mask or rewrite `git_dirty=true`.
3. Preserve the prior working build or another concrete rollback path before
   replacing or restarting the target.
4. Run focused post-deployment smoke appropriate to the changed Server, Runner,
   CLI or MCP surface.
5. Report the exact targets changed, build identity observed, smoke result, and
   rollback path.

A development dogfood deployment does **not** by itself authorize or require a
version bump, Git tag, GitHub Release, npm publication, release metadata, or
published release artifacts. If the task also requests release or publication,
the release contract below applies unchanged.

---

## 2. When release or publication operations are allowed

Only when **all** of the following hold:

1. The user **explicitly** requests a release, tag, push, GitHub Release, npm
   publish, or deployment of a published release.
2. The request names the **version**, **package**, **repository**, and
   **release target**.
3. The worktree is clean before the release starts, except for release files
   intentionally created during that task.
4. The agent verifies that the remote tag, GitHub Release, and npm package
   version do **not** already exist, unless an explicitly approved failed
   pre-publication tag has first been reclaimed through `release_operator.py
   reclaim-tag` under the bounded exception below.
5. No force-push, published-tag movement, published-commit amend, or release
   replacement. Reclaiming an eligible failed pre-publication tag is a distinct
   recovery operation, not permission to rewrite a published release identity.
6. Relevant release gates run; stop on the first failed gate.
7. Secrets, tokens, npm/GitHub tokens, `.env` contents, and credential files
   are never printed.
8. Any post-tag manifest/checksum commit is reported explicitly and must not
   move the release tag.
9. If the task conflicts with safety rules, stop and report before irreversible
   changes.

Who confirms: the **human requester** of the named release task. Agents do not
self-authorize releases.

What to record in the final report: version/target, gates run, tag/publish
results (if any), and any deferred checks.

---

### Failed pre-publication tag reclaim

A version tag may be reclaimed only when the human requester explicitly names that
version and authorizes the destructive recovery, and all of these facts hold at the
time of deletion:

- the checkout is clean, its Cargo/npm/Desktop/Tauri versions are the requested version, and its
  `HEAD` equals the selected remote release source ref (`main` or exactly `release/v<VERSION>`);
- the remote tag is an annotated commit tag;
- no GitHub Release exists for the tag and the npm version is absent;
- every matching authoritative `release-build` run is terminal and none concluded
  successfully.

Use `python3 scripts/release_operator.py reclaim-tag --version <VERSION> --source-ref
<SOURCE_REF> --confirm v<VERSION> --root <EXACT_SOURCE_WORKTREE>` rather than a naked `git push --delete`.
The operator fences the repository/source/version, scans bounded release-build
history, deletes the remote tag, reconciles the remote ref, and removes the matching
local tag. Its normal GitHub Release check is authenticated so draft releases are
visible. `--allow-public-release-check` is an explicit degraded mode for a public
repository only after the human operator separately confirms that no draft Release
exists; it is never an automatic fallback.

A successful authoritative release-build, any GitHub Release (including draft), or
an existing npm version closes this exception permanently for that version. Failed
historical workflow runs remain as audit evidence after a reclaim and are not
deleted or rewritten.

### Failed pre-publication build source-fix recovery

A failed authoritative `release-build` may expose a release-only build, packaging,
installer, provenance, or workflow-contract defect that pre-tag readiness does not
exercise. After that happens, the same version may take a bounded recovery path
without repeating readiness **only** when all of these conditions hold:

- at least one earlier readiness run for this release version/source line completed
  successfully before the failed authoritative build;
- the failed build is terminal and the diagnosed fix is confined to release/CI,
  packaging, installer, provenance, tests, or documentation surfaces rather than a
  product/runtime behavior change;
- the repaired exact `release/v<VERSION>` source passes its ordinary exact-source
  push CI and focused regression validation for the failed build contract;
- no GitHub Release exists for the tag, the npm version is absent, and no
  authoritative `release-build` for the version has succeeded;
- the human requester explicitly authorizes reclaiming and recreating the version
  tag at the repaired exact source.

In this recovery path, cancel or ignore any automatically started release-source
readiness evidence run. Use the guarded `reclaim-tag` operation, create a new
annotated tag only after the explicit tag authorization, then use a fresh durable
`build-start` / `build-status` state for the repaired tag. Do not resume a high-level
plan whose readiness/build state is bound to the superseded source, and do not
reuse artifacts from any earlier build attempt. A product/runtime source change
falls back to the normal readiness path.

## 3. Operator checklist pointer

Before tagging or publishing, follow sections in
[`RELEASE_CHECKLIST.md`](../RELEASE_CHECKLIST.md). For normal releases, cut `release/v<VERSION>` from the reviewed `main` commit chosen for the release before release prep, then target version/release-metadata work at that branch. For a hotfix, the release branch may instead start at the previous immutable release tag and carry only the required fix plus release prep. Once the branch is cut, unrelated PRs may keep merging into `main`; only the selected release source branch must remain stable through readiness and tag creation. Product fixes unique to the release branch are forward-ported to `main` separately, while release-only version metadata need not be merged back.

The final executable pre-tag gate is
`.github/workflows/release-readiness.yml`, observed through
Release-source CI remains the common correctness authority: it runs Linux Rust/tooling and path-aware Windows x64, Desktop, Docker, and Server-image checks. Native macOS Core/Desktop jobs retain stable skipped status only; their Mac runners are disabled. Scarce Linux ARM64 and Windows ARM64 validation remains in the explicit extended-native workflow.

For `release/v*`, pushing the exact source starts `release-readiness.yml` source-evidence mode. `extended-native.yml` supplies Linux ARM64 and Windows ARM64 production/runtime/Desktop checks, with its historical Mac Intel lane explicitly skipped. WebSocket/polling E2E and coding-loop compare eval run independently, and Linux AMD64/ARM64 disposable Server-image jobs validate health, non-root operation and digest-pinned bootstrap metadata. The source-evidence run has read-only repository/Actions authority, uploads no product artifacts, publishes nothing, and is not a formal release candidate.

After exact-source CI and source-evidence both succeed, `readiness-start` binds their exact run ids and attempts in durable local state. Its small operator-dispatched run re-fetches both immutable attempts with read-only Actions authority and fails closed unless workflow path, `push` event, source ref/SHA, repository, attempt, and terminal success all match. The expensive jobs are skipped in that dispatch instead of rebuilt. A release sourced directly from `main` has no precomputed source-evidence run; its dispatch retains the previous slow fallback and executes those expensive jobs itself, so ordinary main pushes do not consume scarce runners.

After immutable tagging, authoritative `release-build.yml` first runs the deterministic exact-tag preflight before any native build jobs. For v0.5+ that gate unlocks only Linux x64/ARM64 and Windows x64/ARM64 runtime/Desktop build targets; historical macOS jobs are hard-skipped. Failed YAML, shell or packaging contracts must still stop before building.

The core Release and optional unified installers remain separate. For v0.5+, `release-build.yml` creates four native runtime archives (Linux x64/ARM64 and Windows x64/ARM64), two Windows Desktop distributions, and same-run source-locked release metadata. `include_unified_installers=true` explicitly adds six Linux DEB/RPM and Windows EXE targets plus four source manifests; no macOS PKG is built. A skipped optional installer matrix cannot block a core-only release, and a present installer manifest must still be verified fail-closed.

Published v0.4.x releases retain their immutable six-archive and version-specific Mac Desktop contracts for historical read-only verification. Starting with the v0.5 release-source line, no macOS runtime archive, DMG, PKG, Apple signing or native Mac CI is part of the build/publication path. The `release-desktop-darwin-x64.yml` source and historical files are retained but the release trigger and Mac publish job are explicitly disabled. Post-publication identity and checksum checks for Linux/Windows remain authoritative.

For normal human operation, prefer `release_operator.py doctor` before the release window and one durable high-level `release-init` / `release-resume` plan during the release. The plan composes the same low-level readiness/build/collect/stage/verify primitives without weakening their exact-source correlation. It automatically advances only recoverable phases and returns explicit `needs_authorization` states before immutable tag creation, draft creation, and public GitHub/npm publication; it returns `needs_reconciliation` instead of deleting/repeating local outputs whose completion is uncertain. `release-status` is read-only, and every low-level operator command remains available for diagnosis or bounded recovery.

The lower-level topology separates release-source preflight, immutable tag authorization, authoritative tag-bound build, and public publication. The build must use the exact tagged source SHA, retain recovery state, and build the four v0.5+ Linux/Windows runtime archives plus two Windows Desktop candidates, optionally six unified installers. Both historical macOS release jobs and Mac-only signing requirements are disabled for this source line; never replace Linux/Windows evidence with a skipped Mac context. Previously published v0.4.x Mac release assets remain immutable, and their historical public verification stays version-specific.

New high-level release plans use schema 3 and persist
`require_unified_installers=true` and dispatch
`include_unified_installers=true`, opting into the workflow's unified extension.
Low-level `build-start --include-unified-installers` makes the same selection;
its default remains the ordinary core-only build. False omits the new dispatch
input for compatibility with older immutable workflows; true sends it explicitly.
Build state schema 2 records
that exact selection. Schema 1 build state migrates conservatively to false;
a strict plan rejects a reused false/unknown selection, including a previously
recorded successful phase, instead of treating core-only success as unified
success or redispatching an uncertain request. It is a caller-owned delivery requirement,
not an inference from whichever assets happen to remain in a bundle. Collection,
existing-bundle reconciliation, npm staging and draft verification all enforce the
eight installer targets, six source manifests and checksummed public `manifest.json`.
The native workflow uses an explicit Cargo target directory before Desktop
compilation. Metadata and upload verification require the complete unified
bundle only when the explicit workflow input is true; core-only bundles retain
normal validation. Public
verification remains a separate final gate and must use
`python3 scripts/verify_public_release.py <VERSION> --require-unified-installers`
for these plans. Existing schema 1/2 plans migrate with the legacy requirement
set to false; low-level historical verification retains its default compatibility.
Current low-level `collect`, `stage-npm`, `verify-draft` and metadata commands
must pass `--require-unified-installers` when used outside a new plan for a
supported unified delivery. Do not infer this requirement from a version threshold
or modify already published legacy releases.

The release control host collects the exact primary bundle with `release_operator.py collect` (locked run id, source SHA, and tag; GitHub artifact REST download, no `gh run download`) and stages npm from the retained runtime bytes without Cargo. Draft verification compares GitHub-provided asset digests and sizes against those retained bytes. Creating the immutable tag, making the GitHub Release public, and `npm publish` remain explicit human-authorized steps.

For newly published v0.5+ releases, `release-image.yml` remains the post-publication Server-image adapter with full digest and anonymous-availability checks. The legacy `release-desktop-darwin-x64.yml` Mac Intel adapter is hard-disabled and does not upload DMGs or gate public release. Previously published v0.4.x Mac assets retain their historical read-only digest/signature identity contract; no post-publication Mac backfill is part of the active v0.5+ path.
One trusted Linux host performs the public-byte verification for npm and the immutable GitHub Release assets. The verifier selects the historical v0.4.x six-platform/eight-installer/Mac Desktop contract for old public releases and the current v0.5+ four-platform/six-installer/two-Windows-Desktop contract for new releases. It checks manifest identity, hashes, archive members, foreign binary formats and Linux ABI without executing foreign binaries. Native Mac signing/smoke is not a v0.5+ release gate.

---

## 4. Non-goals for ordinary tasks

Ordinary development prompts do **not** authorize:

- `git tag` / annotated tags  
- `git push` / force-push  
- `npm publish`  
- GitHub Release creation  
- development or production deploy/restart

An explicit development deployment request authorizes only the named dogfood
targets and operations described in section 1; it does not imply release or
publication. An explicit release prompt may override only the default no-tag /
no-push / no-GitHub-Release / no-npm-publish defaults when the explicit delivery
rules in `AGENTS.md` are satisfied. It does **not** override no-force-push,
published-tag immutability, no-secrets, no-history-rewrite, or validation gates;
the only tag-reuse exception is the guarded failed pre-publication reclaim defined
above.
