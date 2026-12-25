#!/usr/bin/env python3
"""Verify an ECLIPSE build manifest against files in an artifact tree."""

import argparse
import datetime
import hashlib
import json
import pathlib
import re
import sys


def fail(message):
    raise SystemExit(f"manifest verification failed: {message}")


def require_text(mapping, key, label):
    value = mapping.get(key)
    if not isinstance(value, str) or not value.strip():
        fail(f"{label}.{key} must be a non-empty string")
    return value


def require_hash(value, label):
    if not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{64}", value):
        fail(f"{label} must be a lowercase SHA-256 digest")
    return value


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def artifact_file(root, raw_path, label):
    if not isinstance(raw_path, str) or not raw_path.startswith("/"):
        fail(f"{label}.path must be an absolute build-runner path")
    relative = pathlib.PurePosixPath(raw_path).relative_to("/")
    if ".." in relative.parts:
        fail(f"{label}.path contains a parent traversal")
    resolved_root = root.resolve()
    candidate = (resolved_root / pathlib.Path(*relative.parts)).resolve()
    try:
        candidate.relative_to(resolved_root)
    except ValueError:
        fail(f"{label}.path escapes the artifact root")
    if not candidate.is_file() or candidate.stat().st_size == 0:
        fail(f"{label} is missing, not a regular file, or empty: {candidate}")
    return candidate


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifact-root", type=pathlib.Path, required=True,
                        help="directory that contains the extracted upload-artifact tree; use / in the build job")
    parser.add_argument("--manifest", type=pathlib.Path, required=True,
                        help="path to build-manifest.json")
    args = parser.parse_args()

    try:
        manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        fail(f"cannot read valid JSON manifest: {error}")
    schema_version = manifest.get("schema_version") if isinstance(manifest, dict) else None
    if isinstance(schema_version, bool) or schema_version != 1:
        fail("unsupported or missing schema_version (expected 1)")

    github = manifest.get("github")
    source = manifest.get("source")
    runner = manifest.get("runner")
    toolchain = manifest.get("toolchain")
    if not all(isinstance(item, dict) for item in (github, source, runner, toolchain)):
        fail("github, source, runner, and toolchain must be JSON objects")

    require_text(github, "repository", "github")
    for field in ("run_id", "run_attempt"):
        value = github.get(field)
        if isinstance(value, bool) or not isinstance(value, int) or value < 1:
            fail(f"github.{field} must be a positive integer")
    require_text(github, "workflow_name", "github")
    require_text(github, "workflow_ref", "github")
    workflow_sha = require_text(github, "workflow_sha", "github").lower()
    if not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", workflow_sha):
        fail("github.workflow_sha must be a full 40- or 64-character commit ID")
    require_text(github, "ref", "github")

    require_text(source, "repository", "source")
    source_ref = require_text(source, "ref", "source")
    source_sha = require_text(source, "commit_sha", "source").lower()
    if not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", source_sha):
        fail("source.commit_sha must be a full 40- or 64-character commit ID")
    if source_ref != source_sha:
        fail("source.ref must match source.commit_sha for the pinned commit checkout")

    for field in ("input_config", "resolved_config", "image", "inspection_report", "build_log"):
        if not isinstance(manifest.get(field), dict):
            fail(f"{field} must be a JSON object")
        require_text(manifest[field], "path", field)
        require_hash(manifest[field].get("sha256"), f"{field}.sha256")
    image_size = manifest["image"].get("size_bytes")
    if isinstance(image_size, bool) or not isinstance(image_size, int) or image_size < 1:
        fail("image.size_bytes must be a positive integer")

    command = manifest.get("build_command")
    if not isinstance(command, list) or not command or any(
        not isinstance(item, str) or not item.strip() for item in command
    ):
        fail("build_command must be a non-empty array of non-empty strings")
    if command[0] != "make" or command[-1] != "Image":
        fail("build_command does not identify the expected make Image target")
    require_text(runner, "os", "runner")
    require_text(runner, "architecture", "runner")
    require_text(toolchain, "gcc", "toolchain")
    require_text(toolchain, "binutils", "toolchain")

    timestamp = require_text(manifest, "build_timestamp_utc", "manifest")
    try:
        parsed = datetime.datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
    except ValueError as error:
        fail(f"build_timestamp_utc is not ISO-8601: {error}")
    if not timestamp.endswith("Z") or parsed.utcoffset() != datetime.timedelta(0):
        fail("build_timestamp_utc must use UTC and a trailing Z")

    for field in ("input_config", "resolved_config", "image", "inspection_report", "build_log"):
        path = artifact_file(args.artifact_root, manifest[field]["path"], field)
        actual_hash = sha256(path)
        if actual_hash != manifest[field]["sha256"]:
            fail(f"{field} SHA-256 mismatch: manifest={manifest[field]['sha256']} actual={actual_hash}")
        if field == "image" and path.stat().st_size != image_size:
            fail(f"image size mismatch: manifest={image_size} actual={path.stat().st_size}")
        print(f"Verified {field}: {actual_hash} ({path.stat().st_size} bytes)")

    log_path = artifact_file(args.artifact_root, manifest["build_log"]["path"], "build_log")
    report_path = artifact_file(args.artifact_root, manifest["inspection_report"]["path"], "inspection_report")
    log_text = log_path.read_text(encoding="utf-8", errors="replace")
    report_text = report_path.read_text(encoding="utf-8", errors="replace")
    expected_log_evidence = (
        f"Checked out source commit: {source_sha}",
        f"Input config SHA-256: {manifest['input_config']['sha256']}",
        manifest["resolved_config"]["sha256"],
        manifest["image"]["sha256"],
        f"Build command argv: {json.dumps(command)}",
        toolchain["gcc"],
        toolchain["binutils"],
        "RESULT: PASS",
    )
    for evidence in expected_log_evidence:
        if evidence not in log_text:
            fail(f"build log does not match manifest field/evidence: {evidence}")
    if "RESULT: PASS" not in report_text or manifest["image"]["sha256"] not in report_text:
        fail("inspection report does not match the manifest Image hash and PASS result")

    print("RESULT: PASS — manifest structure and packaged-file hashes verified")


if __name__ == "__main__":
    main()
