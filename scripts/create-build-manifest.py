#!/usr/bin/env python3
"""Create a complete ECLIPSE Linux Image provenance manifest."""

import hashlib
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile

from deterministic_build_metadata import (
    TIMESTAMP_DERIVATION,
    timestamp_for_epoch,
    validate_deterministic_metadata,
)
from build_environment import effective_environment, validate_fingerprint


def fail(message):
    raise SystemExit(f"manifest generation failed: {message}")


def required_env(name):
    value = os.environ.get(name, "")
    if not value:
        fail(f"required environment value is empty: {name}")
    return value


def nonempty_file(path):
    if not path.is_file() or path.stat().st_size == 0:
        fail(f"required artifact is missing, non-regular, or empty: {path}")
    return path


def manifest_destination(workspace, configured_path):
    """Resolve the configured path and preserve the established artifact name."""
    workspace = pathlib.Path(workspace).resolve()
    expected = workspace / "build-manifest.json"
    destination = pathlib.Path(configured_path).resolve()
    if destination != expected:
        fail(
            "configured manifest path must be the canonical workspace artifact path: "
            f"configured={destination} expected={expected}"
        )
    return destination


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def first_version_line(command):
    try:
        return subprocess.check_output(command, text=True).splitlines()[0].strip()
    except (OSError, subprocess.CalledProcessError, IndexError) as error:
        fail(f"could not determine tool version for {command[0]}: {error}")


def main():
    workspace = pathlib.Path(required_env("GITHUB_WORKSPACE")).resolve()
    destination = manifest_destination(
        workspace, required_env("ECLIPSE_MANIFEST_PATH")
    )
    source_dir = pathlib.Path(required_env("SOURCE_DIR")).resolve()
    output_dir = pathlib.Path(required_env("OUTPUT_DIR")).resolve()
    expected_source = required_env("SOURCE_COMMIT").lower()
    expected_input_hash = required_env("CONFIG_SHA256").lower()

    image = nonempty_file(output_dir / "arch/arm64/boot/Image")
    resolved_config = nonempty_file(output_dir / ".config")
    input_config = nonempty_file(workspace / "config/r8q-efi.config")
    build_log = nonempty_file(workspace / "build.log")
    inspection_report = nonempty_file(workspace / "inspection-report.txt")
    build_environment_path = nonempty_file(workspace / "build-environment.json")
    try:
        build_environment = json.loads(build_environment_path.read_text(encoding="utf-8"))
        validate_fingerprint(build_environment)
    except (OSError, json.JSONDecodeError, ValueError) as error:
        fail(f"could not validate build environment fingerprint: {error}")
    if build_environment["effective_environment"] != effective_environment(dict(os.environ)):
        fail("build environment fingerprint differs from the effective manifest-step environment")
    build_environment_hash = sha256(build_environment_path)

    source_commit = subprocess.check_output(
        ["git", "-C", str(source_dir), "rev-parse", "HEAD"], text=True
    ).strip().lower()
    if source_commit != expected_source:
        fail(f"checked-out source commit {source_commit} differs from expected {expected_source}")

    try:
        commit_timestamp_epoch = int(subprocess.check_output(
            ["git", "-C", str(source_dir), "show", "-s", "--format=%ct", source_commit],
            text=True,
        ).strip(), 10)
        source_date_epoch = int(required_env("SOURCE_DATE_EPOCH"), 10)
        recorded_commit_epoch = int(required_env("ECLIPSE_SOURCE_COMMIT_TIMESTAMP_EPOCH"), 10)
        build_version = int(required_env("KBUILD_BUILD_VERSION"), 10)
    except (ValueError, subprocess.CalledProcessError) as error:
        fail(f"could not verify deterministic source/build metadata: {error}")

    deterministic_build = {
        "kbuild_build_user": required_env("KBUILD_BUILD_USER"),
        "kbuild_build_host": required_env("KBUILD_BUILD_HOST"),
        "kbuild_build_timestamp": required_env("KBUILD_BUILD_TIMESTAMP"),
        "kbuild_build_version": build_version,
        "source_date_epoch": source_date_epoch,
        "source_commit_timestamp_epoch": recorded_commit_epoch,
        "source_commit_timestamp_derivation": required_env(
            "ECLIPSE_SOURCE_COMMIT_TIMESTAMP_DERIVATION"
        ),
        "kernelrelease": required_env("ECLIPSE_KERNELRELEASE"),
        "output_directory_clean": required_env("ECLIPSE_BUILD_OUTPUT_CLEAN") == "true",
        "tz": required_env("TZ"),
        "lc_all": required_env("LC_ALL"),
    }
    try:
        validate_deterministic_metadata(deterministic_build)
    except ValueError as error:
        fail(str(error))
    if commit_timestamp_epoch != recorded_commit_epoch:
        fail(
            "recorded source commit timestamp does not match git show -s --format=%ct: "
            f"manifest={recorded_commit_epoch} git={commit_timestamp_epoch}"
        )

    input_hash = sha256(input_config)
    if input_hash != expected_input_hash:
        fail(f"input config hash {input_hash} differs from expected {expected_input_hash}")
    resolved_hash = sha256(resolved_config)
    image_hash = sha256(image)
    inspection_hash = sha256(inspection_report)
    build_log_hash = sha256(build_log)

    log_text = build_log.read_text(encoding="utf-8", errors="replace")
    report_text = inspection_report.read_text(encoding="utf-8", errors="replace")
    required_log_values = (
        f"Checked out source commit: {source_commit}",
        f"Input config SHA-256: {input_hash}",
        resolved_hash,
        image_hash,
        f"Pinned source commit committer timestamp epoch ({TIMESTAMP_DERIVATION}): {commit_timestamp_epoch}",
        f"KBUILD_BUILD_USER={deterministic_build['kbuild_build_user']}",
        f"KBUILD_BUILD_HOST={deterministic_build['kbuild_build_host']}",
        f"KBUILD_BUILD_TIMESTAMP={deterministic_build['kbuild_build_timestamp']}",
        f"KBUILD_BUILD_VERSION={deterministic_build['kbuild_build_version']}",
        f"SOURCE_DATE_EPOCH={deterministic_build['source_date_epoch']}",
        f"TZ={deterministic_build['tz']}",
        f"LC_ALL={deterministic_build['lc_all']}",
        f"Effective kernelrelease: {deterministic_build['kernelrelease']}",
        "Build output directory initially clean: true",
        "RESULT: PASS",
        f"Build environment JSON: {build_environment_path} SHA-256={build_environment_hash}",
    )
    for value in required_log_values:
        if value not in log_text:
            fail(f"build log does not contain expected successful-build evidence: {value}")
    if "RESULT: PASS" not in report_text or image_hash not in report_text:
        fail("inspection report does not attest to this Image hash and PASS result")

    command_path = nonempty_file(workspace / "build-command.json")
    try:
        build_command = json.loads(command_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        fail(f"could not read exact build argv: {error}")
    if not isinstance(build_command, list) or not build_command or any(
        not isinstance(item, str) or not item for item in build_command
    ):
        fail("build command must be a non-empty JSON array of non-empty argv strings")
    if build_command[0] != "make" or build_command[-1] != "Image":
        fail("recorded build argv does not identify the executed make Image command")
    if not all(arg in build_command for arg in ("ARCH=arm64", "CROSS_COMPILE=aarch64-linux-gnu-", "-j1")):
        fail("recorded build argv changed the ARM64 cross-build or fixed -j1 baseline")
    if f"Build command argv: {json.dumps(build_command)}" not in log_text:
        fail("build log does not contain the exact recorded build argv")

    timestamp_path = nonempty_file(workspace / "build-timestamp-utc.txt")
    build_timestamp = timestamp_path.read_text(encoding="utf-8").strip()
    if build_timestamp != timestamp_for_epoch(source_date_epoch):
        fail("build timestamp file does not match the deterministic KBUILD_BUILD_TIMESTAMP")

    run_id = required_env("ECLIPSE_GITHUB_RUN_ID")
    run_attempt = required_env("ECLIPSE_GITHUB_RUN_ATTEMPT")
    if not run_id.isdecimal() or int(run_id) < 1:
        fail("GitHub Actions run ID is not a positive integer")
    if not run_attempt.isdecimal() or int(run_attempt) < 1:
        fail("GitHub Actions run attempt is not a positive integer")

    workflow_sha = required_env("ECLIPSE_GITHUB_WORKFLOW_SHA").lower()
    if not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", workflow_sha):
        fail("GitHub workflow SHA is not a full 40- or 64-character commit ID")
    if not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", source_commit):
        fail("source commit is not a full 40- or 64-character commit ID")

    gcc_version = first_version_line(["aarch64-linux-gnu-gcc", "--version"])
    binutils_version = first_version_line(["aarch64-linux-gnu-ld", "--version"])
    if gcc_version not in log_text or binutils_version not in log_text:
        fail("build log does not contain the recorded GCC and binutils versions")

    manifest = {
        "schema_version": 2,
        "github": {
            "repository": required_env("ECLIPSE_GITHUB_REPOSITORY"),
            "run_id": int(run_id),
            "run_attempt": int(run_attempt),
            "workflow_name": required_env("ECLIPSE_GITHUB_WORKFLOW"),
            "workflow_ref": required_env("ECLIPSE_GITHUB_WORKFLOW_REF"),
            "workflow_sha": workflow_sha,
            "ref": required_env("ECLIPSE_GITHUB_REF"),
        },
        "source": {
            "repository": required_env("SOURCE_URL"),
            "ref": expected_source,
            "commit_sha": source_commit,
        },
        "input_config": {
            "path": str(input_config),
            "sha256": input_hash,
        },
        "resolved_config": {
            "path": str(resolved_config),
            "sha256": resolved_hash,
        },
        "image": {
            "path": str(image),
            "size_bytes": image.stat().st_size,
            "sha256": image_hash,
        },
        "inspection_report": {
            "path": str(inspection_report),
            "sha256": inspection_hash,
        },
        "build_log": {
            "path": str(build_log),
            "sha256": build_log_hash,
        },
        "build_command": build_command,
        "runner": {
            "os": required_env("ECLIPSE_RUNNER_OS"),
            "architecture": required_env("ECLIPSE_RUNNER_ARCH"),
        },
        "toolchain": {
            "gcc": gcc_version,
            "binutils": binutils_version,
        },
        "build_environment": {
            "path": str(build_environment_path),
            "sha256": build_environment_hash,
            "fingerprint": build_environment,
        },
        "deterministic_build": deterministic_build,
        "build_timestamp_utc": build_timestamp,
    }

    with tempfile.NamedTemporaryFile(
        mode="w", encoding="utf-8", dir=workspace, prefix=".build-manifest-", delete=False
    ) as temporary:
        json.dump(manifest, temporary, indent=2, sort_keys=True)
        temporary.write("\n")
        temporary_path = pathlib.Path(temporary.name)
    temporary_path.replace(destination)
    print(f"Resolved manifest path: {destination}")
    print(f"Generated complete provenance manifest: {destination}")
    print(f"Image SHA-256: {image_hash}")
    print(f"Resolved config SHA-256: {resolved_hash}")


if __name__ == "__main__":
    main()
