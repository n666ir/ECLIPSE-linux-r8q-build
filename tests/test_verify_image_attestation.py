"""Policy tests with mocked gh JSON; these do not test signatures or bundles."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest
from unittest import mock


ROOT = pathlib.Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts/verify-image-attestation.py"
SPEC = importlib.util.spec_from_file_location("verify_image_attestation", SCRIPT)
verify = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(verify)


class VerifyImageAttestationPolicyTests(unittest.TestCase):
    """Exercise verifier policy only; mocked gh output is not cryptographic evidence."""

    MISSING = object()

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.image = pathlib.Path(self.temp.name) / "Image"
        self.image.write_bytes(b"local policy test image")
        self.digest = verify.hashlib.sha256(self.image.read_bytes()).hexdigest()
        self.trusted_sha = "a" * 40
        self.statement = {
            "predicateType": verify.PREDICATE_TYPE,
            "subject": [{"name": "Image", "digest": {"sha256": self.digest}}],
            "predicate": {
                "schema": verify.PREDICATE_SCHEMA,
                "repository": verify.REPOSITORY,
                "source": {"repository": verify.SOURCE_REPOSITORY,
                           "commit": verify.SOURCE_COMMIT},
                "workflow": {
                    "path": verify.WORKFLOW_PATH,
                    "ref": (f"{verify.REPOSITORY}/{verify.WORKFLOW_PATH}@"
                            f"{verify.APPROVED_WORKFLOW_REF}"),
                    "sha": self.trusted_sha,
                },
                "invocation": {
                    "run_id": 45, "run_attempt": 2,
                    "event": verify.EXPECTED_EVENT,
                    "ref": verify.APPROVED_WORKFLOW_REF,
                },
                "image": {"path": verify.IMAGE_PATH,
                          "size_bytes": self.image.stat().st_size,
                          "sha256": self.digest},
                "input_config_sha256": verify.INPUT_CONFIG_SHA256,
            },
        }

    def tearDown(self):
        self.temp.cleanup()

    def run_verifier(self, statement=None, *, records=None, anchor=MISSING,
                     response_error=None, stdout_override=None):
        argv = [str(SCRIPT), str(self.image)]
        if anchor is self.MISSING:
            anchor = self.trusted_sha
        if anchor is not None:
            argv.extend(("--trusted-workflow-sha", anchor))
        if statement is not None:
            records = [{"verificationResult": {"statement": statement}}]
        if response_error:
            mocked = mock.patch.object(verify.subprocess, "run", side_effect=response_error)
        else:
            output = stdout_override if stdout_override is not None else json.dumps(records or [])
            result = subprocess.CompletedProcess(["gh"], 0, stdout=output, stderr="")
            mocked = mock.patch.object(verify.subprocess, "run", return_value=result)
        output = io.StringIO()
        with mock.patch.object(sys, "argv", argv), mocked as gh_run:
            with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
                try:
                    result = verify.main()
                except SystemExit as error:
                    result = error.code
        return result, output.getvalue(), gh_run

    def test_approved_workflow_ref_and_sha_pass_policy(self):
        result, _, gh_run = self.run_verifier(self.statement)
        self.assertEqual(result, 0)
        command = gh_run.call_args.args[0]
        self.assertIn(("--signer-digest", self.trusted_sha),
                      list(zip(command, command[1:])))
        self.assertIn(("--cert-identity", verify.CERT_IDENTITY),
                      list(zip(command, command[1:])))

    def test_unapproved_workflow_ref_is_rejected(self):
        self.statement["predicate"]["workflow"]["ref"] = (
            f"{verify.REPOSITORY}/{verify.WORKFLOW_PATH}@refs/heads/attacker")
        result, _, _ = self.run_verifier(self.statement)
        self.assertNotEqual(result, 0)

    def test_unapproved_workflow_sha_is_rejected(self):
        self.statement["predicate"]["workflow"]["sha"] = "b" * 40
        result, _, _ = self.run_verifier(self.statement)
        self.assertNotEqual(result, 0)

    def test_unexpected_invocation_event_is_rejected(self):
        self.statement["predicate"]["invocation"]["event"] = "push"
        result, _, _ = self.run_verifier(self.statement)
        self.assertNotEqual(result, 0)

    def test_mismatched_invocation_ref_is_rejected(self):
        self.statement["predicate"]["invocation"]["ref"] = "refs/heads/attacker"
        result, _, _ = self.run_verifier(self.statement)
        self.assertNotEqual(result, 0)

    def test_invalid_trusted_workflow_sha_is_rejected_before_cli(self):
        result, _, gh_run = self.run_verifier(self.statement, anchor="not-a-sha")
        self.assertEqual(result, 2)
        gh_run.assert_not_called()

    def test_missing_trust_anchor_is_rejected_before_cli(self):
        result, _, gh_run = self.run_verifier(self.statement, anchor=None)
        self.assertEqual(result, 2)
        gh_run.assert_not_called()

    def test_boolean_run_id_and_run_attempt_are_rejected(self):
        for field in ("run_id", "run_attempt"):
            with self.subTest(field=field):
                self.statement["predicate"]["invocation"][field] = True
                result, _, _ = self.run_verifier(self.statement)
                self.assertNotEqual(result, 0)
                self.statement["predicate"]["invocation"][field] = 45 if field == "run_id" else 2

    def test_invalid_predicate_schema_is_rejected(self):
        self.statement["predicate"]["schema"] = "https://attacker.invalid/schema"
        result, _, _ = self.run_verifier(self.statement)
        self.assertNotEqual(result, 0)

    def test_incorrect_image_path_is_rejected(self):
        self.statement["predicate"]["image"]["path"] = "some-other-file"
        result, _, _ = self.run_verifier(self.statement)
        self.assertNotEqual(result, 0)

    def test_incorrect_image_size_is_rejected(self):
        self.statement["predicate"]["image"]["size_bytes"] += 1
        result, _, _ = self.run_verifier(self.statement)
        self.assertNotEqual(result, 0)

    def test_trust_anchor_rotation_requires_explicit_new_anchor(self):
        new_sha = "c" * 40
        self.statement["predicate"]["workflow"]["sha"] = new_sha
        result, _, gh_run = self.run_verifier(self.statement, anchor=new_sha)
        self.assertEqual(result, 0)
        self.assertIn(("--signer-digest", new_sha),
                      list(zip(gh_run.call_args.args[0], gh_run.call_args.args[0][1:])))
        old_anchor_result, _, _ = self.run_verifier(self.statement, anchor=self.trusted_sha)
        self.assertNotEqual(old_anchor_result, 0)

    def test_gh_verification_errors_and_empty_results_fail_closed(self):
        result, _, _ = self.run_verifier(
            response_error=subprocess.CalledProcessError(1, ["gh"], stderr="rejected"))
        self.assertNotEqual(result, 0)
        result, _, _ = self.run_verifier(records=[])
        self.assertNotEqual(result, 0)
        result, _, _ = self.run_verifier(stdout_override="not-json")
        self.assertNotEqual(result, 0)


if __name__ == "__main__":
    unittest.main()
