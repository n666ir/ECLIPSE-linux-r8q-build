#!/usr/bin/env python3
"""Verify an ECLIPSE build manifest and its packaged Linux EFI Image.

The constants in TRUSTED_POLICY are verifier policy. They are deliberately
separate from values read from the artifact-supplied manifest.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import re
import sys

from deterministic_build_metadata import TIMESTAMP_DERIVATION, validate_deterministic_metadata
from build_environment import validate_fingerprint


TRUSTED_POLICY = {
    "github_repository": "n666ir/ECLIPSE-linux-r8q-build",
    "workflow_name": "ECLIPSE Phase 3.5 Linux ARM64 EFI-Stub Image",
    "workflow_path": ".github/workflows/eclipse-linux-efi-build.yml",
    "source_repository": "https://gitlab.com/vanadium-oss/sm8250/mainline/linux.git",
    "source_commit": "41f3d5e9c3a99c9f7c3ec6e72e0df3449c798709",
    "input_config_sha256": "a3f49fbd3593b6bc8ef60a080e239baa9de1ad0ce0b80e55aca84e1881b0c0a7",
    "resolved_config_sha256": "ce5c3804020e8888c7e7d0767b20b2a74bb285e5c848432590378fcf58cbc927",
}
REQUIRED_EFI_CONFIG = (
    "CONFIG_ARM64=y",
    "CONFIG_EFI=y",
    "CONFIG_EFI_STUB=y",
    "CONFIG_EFI_GENERIC_STUB=y",
    "CONFIG_EFI_PARAMS_FROM_FDT=y",
    "CONFIG_EFI_RUNTIME_WRAPPERS=y",
    "CONFIG_EFI_ARMSTUB_DTB_LOADER=y",
)
EXPECTED_BUILD_COMMAND = (
    "make", "-C", "/tmp/eclipse-linux-src", "O=/tmp/eclipse-linux-out",
    "ARCH=arm64", "CROSS_COMPILE=aarch64-linux-gnu-", "-j1", "Image",
)
KERNEL_BANNER = re.compile(rb"Linux version ([^\x00\s()]+) ")


class VerificationError(ValueError):
    """A manifest or packaged artifact failed a verification rule."""


def fail(message: str) -> None:
    raise VerificationError(message)


def require_text(mapping: dict, key: str, label: str) -> str:
    value = mapping.get(key)
    if not isinstance(value, str) or not value.strip():
        fail(f"{label}.{key} must be a non-empty string")
    return value


def require_hash(value: object, label: str) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{64}", value):
        fail(f"{label} must be a lowercase SHA-256 digest")
    return value


def sha256(path: pathlib.Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def artifact_file(root: pathlib.Path, raw_path: object, label: str) -> pathlib.Path:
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


def validate_image(path: pathlib.Path, expected_kernelrelease: str) -> dict:
    """Validate the ARM64 Image header and its embedded EFI PE32+ image."""
    data = path.read_bytes()
    if len(data) < 0x40:
        fail("Image is too short for the ARM64 header")

    # Linux arch/arm64/include/asm/image.h: magic at 0x38, PE offset at 0x3c.
    arm_magic = int.from_bytes(data[0x38:0x3c], "little")
    if arm_magic != 0x644D5241:
        fail(f"invalid ARM64 Image magic: 0x{arm_magic:08x}")
    text_offset = int.from_bytes(data[0x08:0x10], "little")
    image_size = int.from_bytes(data[0x10:0x18], "little")
    flags = int.from_bytes(data[0x18:0x20], "little")
    pe_offset = int.from_bytes(data[0x3c:0x40], "little")
    if pe_offset < 0x40 or pe_offset + 24 > len(data):
        fail("ARM64 PE header offset is outside the file or overlaps the Image header")
    if data[pe_offset:pe_offset + 4] != b"PE\0\0":
        fail("PE signature is missing or invalid")

    coff = pe_offset + 4
    machine = int.from_bytes(data[coff:coff + 2], "little")
    section_count = int.from_bytes(data[coff + 2:coff + 4], "little")
    optional_size = int.from_bytes(data[coff + 16:coff + 18], "little")
    if machine != 0xAA64:
        fail(f"wrong PE COFF machine: 0x{machine:04x}; expected AArch64 (0xaa64)")
    if not 1 <= section_count <= 96:
        fail(f"invalid PE section count: {section_count}")
    optional = pe_offset + 24
    if optional_size < 72 or optional + optional_size > len(data):
        fail("PE optional header is too short or extends beyond the file")
    optional_magic = int.from_bytes(data[optional:optional + 2], "little")
    if optional_magic != 0x20B:
        fail(f"invalid PE optional-header magic: 0x{optional_magic:04x}; expected PE32+")
    entry_point = int.from_bytes(data[optional + 16:optional + 20], "little")
    section_alignment = int.from_bytes(data[optional + 32:optional + 36], "little")
    file_alignment = int.from_bytes(data[optional + 36:optional + 40], "little")
    pe_image_size = int.from_bytes(data[optional + 56:optional + 60], "little")
    size_of_headers = int.from_bytes(data[optional + 60:optional + 64], "little")
    subsystem = int.from_bytes(data[optional + 68:optional + 70], "little")
    if subsystem != 10:
        fail(f"wrong PE subsystem: {subsystem}; expected EFI application (10)")
    if not pe_image_size:
        fail("PE SizeOfImage is zero")
    if not section_alignment or section_alignment & (section_alignment - 1):
        fail("PE SectionAlignment is not a nonzero power of two")
    if not file_alignment or file_alignment & (file_alignment - 1):
        fail("PE FileAlignment is not a nonzero power of two")

    table = optional + optional_size
    table_end = table + section_count * 40
    if table_end > len(data):
        fail("PE section table extends beyond the file")
    if size_of_headers < table_end or size_of_headers > len(data):
        fail("PE SizeOfHeaders does not cover the section table or exceeds the file")

    sections = []
    virtual_ranges = []
    raw_ranges = []
    entry_is_executable = False
    for index in range(section_count):
        offset = table + index * 40
        name = data[offset:offset + 8].split(b"\0", 1)[0].decode("ascii", "replace")
        virtual_size = int.from_bytes(data[offset + 8:offset + 12], "little")
        virtual_address = int.from_bytes(data[offset + 12:offset + 16], "little")
        raw_size = int.from_bytes(data[offset + 16:offset + 20], "little")
        raw_pointer = int.from_bytes(data[offset + 20:offset + 24], "little")
        characteristics = int.from_bytes(data[offset + 36:offset + 40], "little")
        mapped_size = max(virtual_size, raw_size)
        if virtual_address + mapped_size > pe_image_size:
            fail(f"section {name!r} virtual range exceeds PE SizeOfImage")
        if raw_size:
            if raw_pointer < size_of_headers or raw_pointer + raw_size > len(data):
                fail(f"section {name!r} raw data is outside the file or overlaps PE headers")
            raw_ranges.append((raw_pointer, raw_pointer + raw_size, name))
        if mapped_size:
            virtual_ranges.append((virtual_address, virtual_address + mapped_size, name))
        executable = bool(characteristics & 0x20000000)
        if executable and virtual_address <= entry_point < virtual_address + mapped_size:
            entry_is_executable = True
        sections.append({
            "name": name,
            "virtual_address": virtual_address,
            "virtual_size": virtual_size,
            "raw_offset": raw_pointer,
            "raw_size": raw_size,
            "characteristics": characteristics,
            "executable": executable,
        })

    for ranges, kind in ((virtual_ranges, "virtual"), (raw_ranges, "raw")):
        ordered = sorted(ranges)
        for previous, current in zip(ordered, ordered[1:]):
            if current[0] < previous[1]:
                fail(f"overlapping PE {kind} sections: {previous[2]!r} and {current[2]!r}")
    if not entry_is_executable:
        fail(f"AddressOfEntryPoint RVA 0x{entry_point:x} is not in an executable section")

    banner_matches = list(KERNEL_BANNER.finditer(data))
    try:
        releases = {match.group(1).decode("ascii", "strict") for match in banner_matches}
    except UnicodeDecodeError:
        fail("embedded Linux kernel release banner is not ASCII")
    if len(releases) != 1:
        fail("embedded Linux kernel release banner is missing or ambiguous")
    kernelrelease = releases.pop()
    if kernelrelease != expected_kernelrelease:
        fail(
            "embedded Linux kernel release differs from manifest: "
            f"image={kernelrelease!r} manifest={expected_kernelrelease!r}"
        )

    return {
        "size_bytes": len(data),
        "sha256": sha256(path),
        "arm64_magic": arm_magic,
        "text_offset": text_offset,
        "image_size": image_size,
        "flags": flags,
        "pe_offset": pe_offset,
        "machine": machine,
        "optional_magic": optional_magic,
        "subsystem": subsystem,
        "entry_point": entry_point,
        "pe_image_size": pe_image_size,
        "sections": sections,
        "kernelrelease": kernelrelease,
    }


def validate_build_command(command: object) -> None:
    if not isinstance(command, list) or any(not isinstance(item, str) for item in command):
        fail("build_command must be a JSON array of strings")
    if tuple(command) != EXPECTED_BUILD_COMMAND:
        fail("build_command differs from the exact trusted ARM64 Image command")


def verify_manifest(manifest: object, artifact_root: pathlib.Path,
                    trusted_policy: dict = TRUSTED_POLICY) -> dict:
    if not isinstance(manifest, dict):
        fail("manifest root must be a JSON object")
    if "attestation" in manifest:
        evidence = manifest["attestation"]
        if not isinstance(evidence, dict) or not evidence:
            fail("attestation evidence is malformed or unsigned")
        if not isinstance(evidence.get("signature"), str) or not evidence["signature"].strip():
            fail("attestation evidence is unsigned")
        fail("attestation claims require independent cryptographic verification; this verifier does not authenticate them")
    if isinstance(manifest.get("schema_version"), bool) or manifest.get("schema_version") != 2:
        fail("unsupported or missing schema_version (expected 2)")

    github = manifest.get("github")
    source = manifest.get("source")
    runner = manifest.get("runner")
    toolchain = manifest.get("toolchain")
    if not all(isinstance(item, dict) for item in (github, source, runner, toolchain)):
        fail("github, source, runner, and toolchain must be JSON objects")

    if require_text(github, "repository", "github") != trusted_policy["github_repository"]:
        fail("github.repository differs from trusted repository policy")
    for field in ("run_id", "run_attempt"):
        value = github.get(field)
        if isinstance(value, bool) or not isinstance(value, int) or value < 1:
            fail(f"github.{field} must be a positive integer")
    if require_text(github, "workflow_name", "github") != trusted_policy["workflow_name"]:
        fail("github.workflow_name differs from trusted workflow policy")
    workflow_ref = require_text(github, "workflow_ref", "github")
    workflow_sha = require_text(github, "workflow_sha", "github").lower()
    if not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", workflow_sha):
        fail("github.workflow_sha must be a full 40- or 64-character commit ID")
    github_ref = require_text(github, "ref", "github")
    if not github_ref.startswith(("refs/heads/", "refs/tags/")):
        fail("github.ref is not a full branch or tag reference")
    expected_workflow_ref = (
        f"{trusted_policy['github_repository']}/{trusted_policy['workflow_path']}@{github_ref}"
    )
    if workflow_ref != expected_workflow_ref:
        fail("github.workflow_ref disagrees with the trusted workflow path/ref")

    source_repository = require_text(source, "repository", "source")
    source_ref = require_text(source, "ref", "source").lower()
    source_sha = require_text(source, "commit_sha", "source").lower()
    if source_repository != trusted_policy["source_repository"]:
        fail("source.repository differs from trusted repository policy")
    if source_sha != trusted_policy["source_commit"] or source_ref != trusted_policy["source_commit"]:
        fail("source ref/commit differs from trusted pinned commit")

    for field in ("input_config", "resolved_config", "image", "inspection_report", "build_log"):
        if not isinstance(manifest.get(field), dict):
            fail(f"{field} must be a JSON object")
        require_text(manifest[field], "path", field)
        require_hash(manifest[field].get("sha256"), f"{field}.sha256")
    if manifest["input_config"]["sha256"] != trusted_policy["input_config_sha256"]:
        fail("input_config SHA-256 differs from trusted baseline")
    if manifest["resolved_config"]["sha256"] != trusted_policy["resolved_config_sha256"]:
        fail("resolved_config SHA-256 differs from trusted baseline")
    build_environment = manifest.get("build_environment")
    if not isinstance(build_environment, dict):
        fail("build_environment must be a JSON object")
    require_text(build_environment, "path", "build_environment")
    require_hash(build_environment.get("sha256"), "build_environment.sha256")
    try:
        validate_fingerprint(build_environment.get("fingerprint"))
    except ValueError as error:
        fail(str(error))
    image_size = manifest["image"].get("size_bytes")
    if isinstance(image_size, bool) or not isinstance(image_size, int) or image_size < 1:
        fail("image.size_bytes must be a positive integer")
    validate_build_command(manifest.get("build_command"))

    try:
        deterministic = validate_deterministic_metadata(manifest.get("deterministic_build"))
    except ValueError as error:
        fail(str(error))
    if manifest.get("build_timestamp_utc") != deterministic["kbuild_build_timestamp"]:
        fail("build_timestamp_utc differs from deterministic KBUILD_BUILD_TIMESTAMP")
    effective = build_environment["fingerprint"]["effective_environment"]
    deterministic_environment = {
        "KBUILD_BUILD_USER": deterministic["kbuild_build_user"],
        "KBUILD_BUILD_HOST": deterministic["kbuild_build_host"],
        "KBUILD_BUILD_VERSION": str(deterministic["kbuild_build_version"]),
        "KBUILD_BUILD_TIMESTAMP": deterministic["kbuild_build_timestamp"],
        "SOURCE_DATE_EPOCH": str(deterministic["source_date_epoch"]),
        "TZ": deterministic["tz"],
        "LC_ALL": deterministic["lc_all"],
    }
    for name, value in deterministic_environment.items():
        if effective.get(name) != value:
            fail(f"deterministic_build.{name} differs from recorded effective environment")
    for field in ("os", "architecture"):
        require_text(runner, field, "runner")
    for field in ("gcc", "binutils"):
        require_text(toolchain, field, "toolchain")
    environment_runner = build_environment["fingerprint"]["runner"]
    if runner["os"] != environment_runner["os"] or runner["architecture"] != environment_runner["architecture"]:
        fail("runner fields disagree with the build environment fingerprint")
    fingerprint_tools = {tool["name"]: tool for tool in build_environment["fingerprint"]["toolchain"]}
    if (toolchain["gcc"] != fingerprint_tools["aarch64-linux-gnu-gcc"]["version"].splitlines()[0]
            or toolchain["binutils"] != fingerprint_tools["aarch64-linux-gnu-ld"]["version"].splitlines()[0]):
        fail("legacy toolchain version fields disagree with binary fingerprints")

    files = {}
    for field in ("input_config", "resolved_config", "image", "inspection_report", "build_log"):
        path = artifact_file(artifact_root, manifest[field]["path"], field)
        actual_hash = sha256(path)
        if actual_hash != manifest[field]["sha256"]:
            fail(f"{field} SHA-256 mismatch: manifest={manifest[field]['sha256']} actual={actual_hash}")
        if field == "image" and path.stat().st_size != image_size:
            fail(f"image size mismatch: manifest={image_size} actual={path.stat().st_size}")
        files[field] = path
    environment_path = artifact_file(artifact_root, build_environment["path"], "build_environment")
    environment_hash = sha256(environment_path)
    if environment_hash != build_environment["sha256"]:
        fail("build environment fingerprint file SHA-256 mismatch")
    try:
        environment_file = json.loads(environment_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        fail(f"build environment fingerprint file is invalid JSON: {error}")
    if environment_file != build_environment["fingerprint"]:
        fail("manifest build environment does not match packaged fingerprint file")
    files["build_environment"] = environment_path

    if sha256(files["input_config"]) != trusted_policy["input_config_sha256"]:
        fail("packaged input config does not match trusted baseline")
    if sha256(files["resolved_config"]) != trusted_policy["resolved_config_sha256"]:
        fail("packaged resolved .config does not match trusted baseline")
    try:
        config_text = files["resolved_config"].read_text(encoding="utf-8", errors="strict")
    except UnicodeDecodeError:
        fail("resolved .config is not valid UTF-8 text")
    config_lines = set(config_text.splitlines())
    missing_symbols = [symbol for symbol in REQUIRED_EFI_CONFIG if symbol not in config_lines]
    if missing_symbols:
        fail("resolved .config lacks required EFI symbols: " + ", ".join(missing_symbols))

    image_info = validate_image(files["image"], deterministic["kernelrelease"])
    log_text = files["build_log"].read_text(encoding="utf-8", errors="replace")
    report_text = files["inspection_report"].read_text(encoding="utf-8", errors="replace")
    expected_log_evidence = (
        f"Checked out source commit: {source_sha}",
        f"Input config SHA-256: {trusted_policy['input_config_sha256']}",
        trusted_policy["resolved_config_sha256"],
        image_info["sha256"],
        f"Build command argv: {json.dumps(EXPECTED_BUILD_COMMAND)}",
        toolchain["gcc"], toolchain["binutils"],
        f"Pinned source commit committer timestamp epoch ({TIMESTAMP_DERIVATION}): "
        f"{deterministic['source_commit_timestamp_epoch']}",
        f"KBUILD_BUILD_USER={deterministic['kbuild_build_user']}",
        f"KBUILD_BUILD_HOST={deterministic['kbuild_build_host']}",
        f"KBUILD_BUILD_TIMESTAMP={deterministic['kbuild_build_timestamp']}",
        f"KBUILD_BUILD_VERSION={deterministic['kbuild_build_version']}",
        f"SOURCE_DATE_EPOCH={deterministic['source_date_epoch']}",
        f"TZ={deterministic['tz']}", f"LC_ALL={deterministic['lc_all']}",
        f"Effective kernelrelease: {deterministic['kernelrelease']}",
        "Build output directory initially clean: true", "RESULT: PASS",
        f"Build environment JSON: {build_environment['path']} SHA-256={build_environment['sha256']}",
    )
    for evidence in expected_log_evidence:
        if evidence not in log_text:
            fail(f"build log lacks required field/evidence: {evidence}")
    if any(marker in log_text for marker in ("make: ***", "No space left on device")):
        fail("build log contains a known failed-build marker")

    expected_report_evidence = (
        "RESULT: PASS", image_info["sha256"],
        "ARM64 magic: 0x644d5241", "PE signature: PE\\0\\0",
        "COFF machine: 0xaa64", "PE optional-header magic: 0x020b",
        "EFI subsystem: 10", f"AddressOfEntryPoint RVA: 0x{image_info['entry_point']:x}",
    )
    for evidence in expected_report_evidence:
        if evidence not in report_text:
            fail(f"inspection report lacks required evidence: {evidence}")

    return {"files": files, "image": image_info, "deterministic_build": deterministic}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifact-root", type=pathlib.Path, required=True,
                        help="directory that contains the extracted upload-artifact tree; use / in the build job")
    parser.add_argument("--manifest", type=pathlib.Path, required=True,
                        help="path to build-manifest.json")
    args = parser.parse_args()
    try:
        manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
        result = verify_manifest(manifest, args.artifact_root)
    except (OSError, json.JSONDecodeError, VerificationError) as error:
        print(f"manifest verification failed: {error}", file=sys.stderr)
        return 1

    for field, path in result["files"].items():
        print(f"Verified {field}: {sha256(path)} ({path.stat().st_size} bytes)")
    print("Verified Image structure: ARM64 magic, PE32+, AArch64, EFI application, "
          f"entry point and {len(result['image']['sections'])} sections; "
          f"kernelrelease={result['image']['kernelrelease']}")
    print("RESULT: PASS — trusted baseline, packaged files, Image structure, and manifest consistency verified")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
