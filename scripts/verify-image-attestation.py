#!/usr/bin/env python3
"""Verify a GitHub Image attestation against an independently supplied workflow trust anchor.

The trusted workflow SHA is intentionally required from the verifier operator. It
must come from protected review/change-control metadata, never from the artifact,
predicate, or workflow run being verified.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import re
import subprocess
import sys


REPOSITORY = "n666ir/ECLIPSE-linux-r8q-build"
WORKFLOW_PATH = ".github/workflows/eclipse-linux-efi-build.yml"
WORKFLOW = REPOSITORY + "/" + WORKFLOW_PATH
APPROVED_WORKFLOW_REF = "refs/heads/main"
CERT_IDENTITY = f"https://github.com/{REPOSITORY}/{WORKFLOW_PATH}@{APPROVED_WORKFLOW_REF}"
SOURCE_REPOSITORY = "https://gitlab.com/vanadium-oss/sm8250/mainline/linux.git"
SOURCE_COMMIT = "41f3d5e9c3a99c9f7c3ec6e72e0df3449c798709"
INPUT_CONFIG_SHA256 = "a3f49fbd3593b6bc8ef60a080e239baa9de1ad0ce0b80e55aca84e1881b0c0a7"
PREDICATE_TYPE = "https://eclipse.example/attestation/image-build/v1"
PREDICATE_SCHEMA = "https://eclipse.example/attestation/image-build/v1"
IMAGE_PATH = "arch/arm64/boot/Image"
EXPECTED_EVENT = "workflow_dispatch"


def valid_commit_sha(value: str) -> str:
    if not re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", value):
        raise argparse.ArgumentTypeError("must be a lowercase full 40- or 64-character commit SHA")
    return value


def predicate_matches(statement: object, digest: str, image_size: int,
                      trusted_workflow_sha: str) -> tuple[bool, str]:
    if not isinstance(statement, dict):
        return False, "verified statement is not an object"
    if statement.get("predicateType") != PREDICATE_TYPE:
        return False, "verified statement has the wrong predicate type"
    predicate = statement.get("predicate")
    if not isinstance(predicate, dict):
        return False, "predicate must be an object"
    if predicate.get("schema") != PREDICATE_SCHEMA:
        return False, "predicate schema differs from policy"
    if predicate.get("repository") != REPOSITORY:
        return False, "predicate repository differs from policy"

    subjects = statement.get("subject")
    if not isinstance(subjects, list) or not any(
        isinstance(subject, dict)
        and isinstance(subject.get("digest"), dict)
        and subject["digest"].get("sha256") == digest
        for subject in subjects
    ):
        return False, "attestation subject does not bind the downloaded Image SHA-256"

    source = predicate.get("source")
    if (not isinstance(source, dict)
            or source.get("repository") != SOURCE_REPOSITORY
            or source.get("commit") != SOURCE_COMMIT):
        return False, "source repository or commit differs from policy"

    workflow = predicate.get("workflow")
    expected_workflow_ref = f"{REPOSITORY}/{WORKFLOW_PATH}@{APPROVED_WORKFLOW_REF}"
    if (not isinstance(workflow, dict)
            or workflow.get("path") != WORKFLOW_PATH
            or workflow.get("ref") != expected_workflow_ref
            or workflow.get("sha") != trusted_workflow_sha):
        return False, "workflow path, approved ref, or independently trusted SHA differs from policy"

    invocation = predicate.get("invocation")
    if not isinstance(invocation, dict):
        return False, "invocation must be an object"
    run_id = invocation.get("run_id")
    run_attempt = invocation.get("run_attempt")
    if type(run_id) is not int or run_id < 1:
        return False, "invocation.run_id must be a positive integer, not a boolean"
    if type(run_attempt) is not int or run_attempt < 1:
        return False, "invocation.run_attempt must be a positive integer, not a boolean"
    if invocation.get("event") != EXPECTED_EVENT:
        return False, "invocation event differs from workflow_dispatch policy"
    if invocation.get("ref") != APPROVED_WORKFLOW_REF:
        return False, "invocation ref differs from approved workflow ref"

    image_claim = predicate.get("image")
    if not isinstance(image_claim, dict):
        return False, "image claim must be an object"
    if image_claim.get("path") != IMAGE_PATH:
        return False, "image path differs from policy"
    size_bytes = image_claim.get("size_bytes")
    if type(size_bytes) is not int or size_bytes < 1 or size_bytes != image_size:
        return False, "image size claim is invalid or differs from downloaded Image"
    if image_claim.get("sha256") != digest:
        return False, "predicate Image SHA-256 differs from downloaded Image"
    if predicate.get("input_config_sha256") != INPUT_CONFIG_SHA256:
        return False, "input config digest differs from policy"
    return True, "verified signer identity and signed predicate claims match policy"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", type=pathlib.Path, help="the exact Image file to authenticate")
    parser.add_argument(
        "--trusted-workflow-sha", required=True, type=valid_commit_sha,
        help="full SHA supplied from independent protected review/change-control policy; never copy from the attestation",
    )
    parser.add_argument(
        "--bundle", type=pathlib.Path,
        help="saved Sigstore bundle; omitting it fetches the current repository association online",
    )
    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    image = args.image.resolve()
    if not image.is_file() or image.stat().st_size == 0:
        parser.error("Image must be a non-empty regular file")
    image_size = image.stat().st_size
    digest = hashlib.sha256(image.read_bytes()).hexdigest()
    command = [
        "gh", "attestation", "verify", str(image),
        "--repo", REPOSITORY,
        "--signer-workflow", WORKFLOW,
        "--signer-digest", args.trusted_workflow_sha,
        "--cert-identity", CERT_IDENTITY,
        "--cert-oidc-issuer", "https://token.actions.githubusercontent.com",
        "--predicate-type", PREDICATE_TYPE,
        "--format", "json",
    ]
    if args.bundle:
        command.extend(("--bundle", str(args.bundle.resolve())))
    try:
        result = subprocess.run(command, check=True, text=True,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        records = json.loads(result.stdout)
    except (OSError, subprocess.CalledProcessError, json.JSONDecodeError, TypeError) as error:
        detail = getattr(error, "stderr", "") or str(error)
        print(f"PROVENANCE AUTHENTICITY: FAIL — gh attestation verify failed: {detail.strip()}", file=sys.stderr)
        return 1

    if not isinstance(records, list):
        print("PROVENANCE AUTHENTICITY: FAIL — gh returned an unexpected verification result", file=sys.stderr)
        return 1
    reason = "gh returned no verified attestations"
    for record in records:
        verified = record.get("verificationResult", {}) if isinstance(record, dict) else {}
        statement = verified.get("statement", {}) if isinstance(verified, dict) else {}
        accepted, reason = predicate_matches(statement, digest, image_size,
                                              args.trusted_workflow_sha)
        if accepted:
            print("PROVENANCE AUTHENTICITY: PASS — GitHub CLI verified the pinned signer identity and policy claims")
            print(f"Verified Image SHA-256: {digest}")
            return 0

    print("PROVENANCE AUTHENTICITY: FAIL — " + reason, file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
