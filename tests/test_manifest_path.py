"""Regression tests for the workflow's single build-manifest path."""

from __future__ import annotations

import importlib.util
import pathlib
import sys
import tempfile
import unittest


ROOT = pathlib.Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
sys.path.insert(0, str(SCRIPTS))
SPEC = importlib.util.spec_from_file_location(
    "create_build_manifest", SCRIPTS / "create-build-manifest.py"
)
create_manifest = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(create_manifest)


class ManifestPathTests(unittest.TestCase):
    def test_creator_uses_canonical_workspace_manifest_path(self):
        with tempfile.TemporaryDirectory() as directory:
            workspace = pathlib.Path(directory)
            configured = workspace / "build-manifest.json"
            self.assertEqual(
                create_manifest.manifest_destination(workspace, configured),
                configured,
            )

    def test_creator_rejects_a_divergent_manifest_path(self):
        with tempfile.TemporaryDirectory() as directory:
            workspace = pathlib.Path(directory)
            with self.assertRaisesRegex(SystemExit, "canonical workspace artifact path"):
                create_manifest.manifest_destination(
                    workspace, workspace / "elsewhere/build-manifest.json"
                )

    def test_workflow_shares_manifest_path_across_create_verify_and_artifact_steps(self):
        workflow = (ROOT / ".github/workflows/eclipse-linux-efi-build.yml").read_text(
            encoding="utf-8"
        )
        self.assertIn(
            "ECLIPSE_MANIFEST_PATH: ${{ github.workspace }}/build-manifest.json",
            workflow,
        )
        self.assertIn('manifest_path="$ECLIPSE_MANIFEST_PATH"', workflow)
        self.assertIn('--manifest "$manifest_path"', workflow)
        self.assertIn('"$ECLIPSE_MANIFEST_PATH"', workflow)
        self.assertEqual(workflow.count("${{ env.ECLIPSE_MANIFEST_PATH }}"), 3)
        self.assertIn(
            "steps.provenance_manifest.outputs.complete == 'true' && "
            "steps.artifact_preflight.outputs.complete == 'true'",
            workflow,
        )
        self.assertLess(
            workflow.index('if [ ! -f "$manifest_path" ]'),
            workflow.index('--manifest "$manifest_path"'),
        )


if __name__ == "__main__":
    unittest.main()
