"""Attestation status and artifact routing tests; no signatures are created."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import json
import unittest


ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import attestation_status  # noqa: E402
from attestation_status import classify_status  # noqa: E402


class AttestationStatusTests(unittest.TestCase):
    def classify(self, **updates):
        values = {
            "mode": "github",
            "manifest_verified": True,
            "preflight_complete": True,
            "generation_outcome": "success",
            "bundle_outcome": "success",
            "verification_outcome": "success",
            "unavailable_reason": "feature unavailable by repository policy",
        }
        values.update(updates)
        return classify_status(**values)

    def test_attestation_unavailable_is_explicit_and_reasoned(self):
        status, reason = self.classify(mode="unavailable", generation_outcome="skipped",
                                       bundle_outcome="skipped", verification_outcome="skipped")
        self.assertEqual(status, "unavailable")
        self.assertIn("feature unavailable", reason)

    def test_unavailable_cannot_hide_an_attempted_signing_failure(self):
        status, reason = self.classify(
            mode="unavailable", generation_outcome="failure",
            bundle_outcome="skipped", verification_outcome="skipped",
        )
        self.assertEqual(status, "failed")
        self.assertIn("cannot be hidden", reason)

    def test_attestation_command_failure_is_failed(self):
        status, _ = self.classify(generation_outcome="failure", bundle_outcome="skipped",
                                  verification_outcome="skipped")
        self.assertEqual(status, "failed")

    def test_missing_bundle_is_failed(self):
        status, reason = self.classify(bundle_outcome="skipped", verification_outcome="skipped")
        self.assertEqual(status, "failed")
        self.assertIn("bundle", reason)

    def test_success_requires_generation_bundle_and_cli_verification(self):
        self.assertEqual(self.classify()[0], "verified")

    def test_incorrect_verified_label_is_rejected_for_any_failed_stage(self):
        failures = (
            {"generation_outcome": "failure"},
            {"bundle_outcome": "failure"},
            {"verification_outcome": "failure"},
            {"mode": "unexpected"},
        )
        for updates in failures:
            with self.subTest(updates=updates):
                self.assertEqual(self.classify(**updates)[0], "failed")

    def test_integrity_only_status_does_not_claim_bundle_is_included_or_verified(self):
        with tempfile.TemporaryDirectory() as directory:
            output = pathlib.Path(directory) / "attestation-status.json"
            argv = [
                "attestation_status.py", "--output", str(output), "--mode", "github",
                "--manifest-verified", "true", "--preflight-complete", "true",
                "--generation-outcome", "success",
                "--bundle-outcome", "success", "--verification-outcome", "failure",
            ]
            from unittest import mock
            with mock.patch.object(sys, "argv", argv):
                self.assertEqual(attestation_status.main(), 0)
            record = json.loads(output.read_text(encoding="utf-8"))
            self.assertEqual(record["status"], "failed")
            self.assertTrue(record["bundle_generated"])
            self.assertFalse(record["bundle_included"])
            self.assertFalse(record["attestation_verified"])
            self.assertTrue(record["integrity_only"])

    def test_manifest_verification_failure_blocks_attestation_status(self):
        status, reason = self.classify(manifest_verified=False)
        self.assertEqual(status, "failed")
        self.assertIn("Manifest verification", reason)

    def test_preflight_failure_is_not_mislabeled_unavailable(self):
        status, reason = self.classify(
            mode="unavailable", preflight_complete=False,
            generation_outcome="skipped", bundle_outcome="skipped",
            verification_outcome="skipped",
        )
        self.assertEqual(status, "failed")
        self.assertIn("Artifact preflight", reason)

    def test_integrity_only_artifact_contains_image_manifest_and_no_attestation_files(self):
        workflow = (ROOT / ".github/workflows/eclipse-linux-efi-build.yml").read_text(
            encoding="utf-8"
        )
        start = workflow.index("- name: Upload integrity-only build artifact")
        end = workflow.index("- name: Upload diagnostics for unverified manifest", start)
        integrity_step = workflow[start:end]
        self.assertIn("steps.provenance_manifest.outputs.complete == 'true'", integrity_step)
        self.assertIn("/tmp/eclipse-linux-out/arch/arm64/boot/Image", integrity_step)
        self.assertIn("${{ env.ECLIPSE_MANIFEST_PATH }}", integrity_step)
        self.assertIn("${{ env.ECLIPSE_ATTESTATION_STATUS_PATH }}", integrity_step)
        self.assertNotIn("image-attestation.bundle.json", integrity_step)
        self.assertNotIn("image-attestation-predicate.json", integrity_step)

    def test_attested_upload_requires_verified_status_and_manifest(self):
        workflow = (ROOT / ".github/workflows/eclipse-linux-efi-build.yml").read_text(
            encoding="utf-8"
        )
        start = workflow.index("- name: Upload cryptographically verified build artifact")
        end = workflow.index("- name: Upload integrity-only build artifact", start)
        verified_step = workflow[start:end]
        self.assertIn("steps.provenance_manifest.outputs.complete == 'true'", verified_step)
        self.assertIn("steps.attestation_status.outputs.status == 'verified'", verified_step)
        self.assertIn("image-attestation.bundle.json", verified_step)

    def test_manifest_failure_blocks_both_complete_upload_paths(self):
        workflow = (ROOT / ".github/workflows/eclipse-linux-efi-build.yml").read_text(
            encoding="utf-8"
        )
        for step_name in (
            "Upload cryptographically verified build artifact",
            "Upload integrity-only build artifact",
        ):
            with self.subTest(step=step_name):
                start = workflow.index(f"- name: {step_name}")
                end = workflow.find("\n      - name:", start + 1)
                if end == -1:
                    end = len(workflow)
                step = workflow[start:end]
                self.assertIn("steps.provenance_manifest.outputs.complete == 'true'", step)


if __name__ == "__main__":
    unittest.main()
