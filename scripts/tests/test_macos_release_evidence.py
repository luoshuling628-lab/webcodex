"""Fail-closed checks for repository-wide macOS release decommission.

The historical signed-DMG verifier is intentionally absent from active
Linux/Windows candidate assembly. Mac code/history may remain, but no Mac
candidate is a release prerequisite or an executable publishing action.
"""
from __future__ import annotations

from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[2]


class MacosReleaseEvidenceTests(unittest.TestCase):
    def test_mac_release_job_is_hard_skipped(self) -> None:
        workflow = (ROOT / ".github/workflows/release-build.yml").read_text(encoding="utf-8")
        mac = workflow.split("  macos:\n", 1)[1].split("  windows:\n", 1)[0]
        self.assertIn("    if: ${{ false }}", mac)

    def test_no_mac_signing_or_dmg_evidence_in_active_assembly(self) -> None:
        workflow = (ROOT / ".github/workflows/release-build.yml").read_text(encoding="utf-8")
        assemble = workflow.split("  assemble:\n", 1)[1]
        self.assertNotIn("unexpected native macOS Desktop evidence schema", assemble)
        self.assertNotIn("MACOS_SIGNING_MODE", assemble)
        self.assertNotIn("DESKTOP_DARWIN_ARM64_FILENAME", assemble)
        self.assertNotIn("darwin-", assemble)
        self.assertIn("win32-x64", assemble)
        self.assertIn("win32-arm64", assemble)

    def test_supplemental_publisher_is_hard_skipped(self) -> None:
        workflow = (ROOT / ".github/workflows/release-desktop-darwin-x64.yml").read_text(encoding="utf-8")
        job = workflow.split("  resolve:\n", 1)[1].split("  build-and-publish:\n", 1)[0]
        self.assertIn("    if: ${{ false }}", job)

    def test_no_mac_release_assets_are_required(self) -> None:
        from scripts import collect_release_bundle, prepare_release_metadata
        for platforms in (
            collect_release_bundle.PLATFORMS,
            collect_release_bundle.DESKTOP_PLATFORMS,
            prepare_release_metadata.PLATFORMS,
        ):
            self.assertFalse(any("darwin" in item for item in platforms))


if __name__ == "__main__":
    unittest.main()
