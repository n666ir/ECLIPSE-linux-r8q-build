#!/usr/bin/env python3
"""Write a machine-readable result for the attestation path."""

from __future__ import annotations

import argparse
import json
import pathlib


def classify_status(mode: str, manifest_verified: bool, preflight_complete: bool,
                    generation_outcome: str,
                    bundle_outcome: str, verification_outcome: str,
                    unavailable_reason: str) -> tuple[str, str]:
    if not manifest_verified:
        return "failed", "Manifest verification did not pass; attestation was not permitted."
    if not preflight_complete:
        return "failed", "Artifact preflight did not pass; attestation was not permitted."
    if mode == "unavailable":
        if (generation_outcome != "skipped" or bundle_outcome != "skipped"
                or verification_outcome != "skipped"):
            return (
                "failed",
                "Attestation mode is unavailable but an attestation step was attempted; "
                "the attempt cannot be hidden as unavailable.",
            )
        reason = unavailable_reason.strip()
        if not reason:
            return "failed", "Attestation mode is unavailable but no reason was configured."
        return "unavailable", reason
    if mode != "github":
        return "failed", f"Unsupported attestation mode: {mode!r}."
    if generation_outcome != "success":
        return (
            "failed",
            "GitHub attestation generation did not succeed; inspect the signing step log "
            "for the cause, including repository-plan feature availability.",
        )
    if bundle_outcome != "success":
        return "failed", "Attestation generation reported success but the bundle was not safely copied."
    if verification_outcome != "success":
        return "failed", "The generated attestation bundle did not pass local GitHub CLI verification."
    return (
        "verified",
        "GitHub CLI verified the bundle signature, certificate identity, workflow digest, predicate, and Image subject. "
        "Consumers must still apply their independently configured trusted workflow SHA policy.",
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=pathlib.Path, required=True)
    parser.add_argument("--github-output", type=pathlib.Path)
    parser.add_argument("--mode", required=True)
    parser.add_argument("--manifest-verified", choices=("true", "false"), required=True)
    parser.add_argument("--preflight-complete", choices=("true", "false"), required=True)
    parser.add_argument("--generation-outcome", required=True)
    parser.add_argument("--bundle-outcome", required=True)
    parser.add_argument("--verification-outcome", required=True)
    parser.add_argument("--unavailable-reason", default="")
    args = parser.parse_args()

    status, reason = classify_status(
        args.mode,
        args.manifest_verified == "true",
        args.preflight_complete == "true",
        args.generation_outcome,
        args.bundle_outcome,
        args.verification_outcome,
        args.unavailable_reason,
    )
    record = {
        "schema_version": 1,
        "status": status,
        "reason": reason,
        "attestation_verified": status == "verified",
        "bundle_generated": args.bundle_outcome == "success",
        "bundle_included": status == "verified",
        "integrity_only": status != "verified",
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(record, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if args.github_output:
        with args.github_output.open("a", encoding="utf-8") as stream:
            stream.write(f"status={status}\n")
    print(f"Attestation status: {status}")
    print(f"Attestation status reason: {reason}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
