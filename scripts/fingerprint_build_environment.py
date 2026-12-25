#!/usr/bin/env python3
"""Validate and fingerprint the allowlisted GitHub Linux build environment."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import platform
import re
import shlex
import shutil
import subprocess
import sys
import tempfile

from build_environment import (
    EXPECTED_ACTIONS,
    EXPECTED_ENVIRONMENT,
    EXPECTED_WORKFLOW_USES,
    COMPILER_COMPONENTS,
    POLICY_ID,
    POLICY_VERSION,
    REQUIRED_PACKAGES,
    TOOL_SPECS,
    compare_live_fingerprint,
    validate_effective_environment,
    validate_fingerprint,
)


WORKFLOW_PATH = pathlib.Path(".github/workflows/eclipse-linux-efi-build.yml")
ACTION_LINE = re.compile(r"^\s+uses:\s*([^\s#]+)\s*$")


def hash_file(path: pathlib.Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def collect_action_references(workflow_path: pathlib.Path) -> list[dict]:
    references = []
    for line in workflow_path.read_text(encoding="utf-8").splitlines():
        match = ACTION_LINE.match(line)
        if match:
            references.append(match.group(1))
    unique_references = tuple(dict.fromkeys(references))
    if unique_references != EXPECTED_WORKFLOW_USES:
        raise ValueError("workflow external action references differ from the recorded action policy")
    return [dict(action) for action in EXPECTED_ACTIONS]


def package_record(package_name: str, dpkg_query: str) -> dict:
    result = subprocess.run(
        [dpkg_query, "-W", "-f=${db:Status-Abbrev}|${Version}", package_name],
        text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False,
    )
    if result.returncode != 0:
        raise ValueError(f"installed package provenance unavailable for {package_name}")
    status, separator, version = result.stdout.partition("|")
    if not separator or not status.startswith("ii") or not version.strip():
        raise ValueError(f"package is not installed or has no version: {package_name}")
    return {"name": package_name, "version": version.strip()}


def package_owners(resolved_path: pathlib.Path, dpkg_query: str) -> list[str]:
    result = subprocess.run(
        [dpkg_query, "-S", str(resolved_path)],
        text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False,
    )
    if result.returncode != 0:
        return []
    owners = sorted({line.split(": ", 1)[0] for line in result.stdout.splitlines() if ": " in line})
    return owners


def collect_tool(name: str, version_args: tuple[str, ...], dpkg_query: str,
                 which=shutil.which, owner_lookup=package_owners,
                 package_lookup=package_record) -> dict:
    command_path = which(name)
    if command_path is None:
        raise ValueError(f"required tool binary is missing: {name}")
    path = pathlib.Path(command_path)
    if not path.is_file() or not os.access(path, os.X_OK):
        raise ValueError(f"required tool is not an executable regular file: {name}")
    resolved = path.resolve(strict=True)
    version_result = subprocess.run(
        [str(path), *version_args], text=True, stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT, check=False,
    )
    version = version_result.stdout.strip()
    if version_result.returncode != 0 or not version:
        raise ValueError(f"tool version query failed: {name}")
    owners = owner_lookup(resolved, dpkg_query)
    return {
        "name": name,
        "command": name,
        "path": str(path),
        "resolved_path": str(resolved),
        "sha256": hash_file(resolved),
        "version": version,
        "package_ownership": "available" if owners else "unavailable",
        "packages": [package_lookup(owner, dpkg_query) for owner in owners],
    }


def collect_compiler_component(compiler: dict, program: str, dpkg_query: str) -> dict:
    result = subprocess.run(
        [compiler["path"], f"-print-prog-name={program}"],
        text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False,
    )
    reported_path = result.stdout.strip()
    if result.returncode != 0 or not reported_path:
        raise ValueError(f"compiler did not resolve its {program} executable: {compiler['name']}")
    candidate = pathlib.Path(reported_path)
    if not candidate.is_absolute():
        found = shutil.which(reported_path)
        if found is None:
            raise ValueError(
                f"compiler-reported {program} cannot be resolved through PATH: {compiler['name']}"
            )
        candidate = pathlib.Path(found)
    if not candidate.is_file() or not os.access(candidate, os.X_OK):
        raise ValueError(f"compiler-reported {program} is not executable: {candidate}")
    resolved = candidate.resolve(strict=True)
    owners = package_owners(resolved, dpkg_query)
    return {
        "compiler": compiler["name"],
        "program": program,
        "path": str(candidate),
        "resolved_path": str(resolved),
        "sha256": hash_file(resolved),
        "package_ownership": "available" if owners else "unavailable",
        "packages": [package_record(owner, dpkg_query) for owner in owners],
    }


def read_os_release(path: pathlib.Path = pathlib.Path("/etc/os-release")) -> dict:
    record = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if "=" not in line or line.startswith("#"):
            continue
        key, raw_value = line.split("=", 1)
        values = shlex.split(raw_value, posix=True)
        record[key] = values[0] if values else ""
    return {key: record[key] for key in ("ID", "VERSION_ID", "PRETTY_NAME", "VERSION_CODENAME")
            if key in record}


def effective_environment(environment: dict[str, str]) -> dict[str, str]:
    validate_effective_environment(environment)
    return {
        **EXPECTED_ENVIRONMENT,
        "KBUILD_BUILD_TIMESTAMP": environment["KBUILD_BUILD_TIMESTAMP"],
        "SOURCE_DATE_EPOCH": environment["SOURCE_DATE_EPOCH"],
        "PATH": environment["PATH"],
        "HOME": environment["HOME"],
    }


def collect_fingerprint(environment: dict[str, str] | None = None,
                        workflow_path: pathlib.Path = WORKFLOW_PATH) -> dict:
    environment = dict(os.environ if environment is None else environment)
    effective = effective_environment(environment)
    dpkg_query_path = shutil.which("dpkg-query")
    if dpkg_query_path is None:
        raise ValueError("required tool binary is missing: dpkg-query")

    tools = [collect_tool(name, version_args, dpkg_query_path)
             for name, version_args in TOOL_SPECS]
    tool_map = {tool["name"]: tool for tool in tools}
    components = [
        collect_compiler_component(tool_map[compiler], program, dpkg_query_path)
        for compiler, program in COMPILER_COMPONENTS
    ]
    package_names = set(REQUIRED_PACKAGES)
    for tool in tools:
        package_names.update(package["name"] for package in tool["packages"])
    for component in components:
        package_names.update(package["name"] for package in component["packages"])
    packages = [package_record(name, dpkg_query_path) for name in sorted(package_names)]

    runner_os = environment.get("RUNNER_OS")
    runner_arch = environment.get("RUNNER_ARCH")
    if not runner_os or not runner_arch:
        raise ValueError("GitHub runner OS/architecture context is unavailable")
    fingerprint = {
        "policy_id": POLICY_ID,
        "policy_version": POLICY_VERSION,
        "effective_environment": effective,
        "toolchain": tools,
        "compiler_components": components,
        "runner": {
            "os": runner_os,
            "architecture": runner_arch,
            "host_architecture": platform.machine(),
            "kernel": platform.release(),
            "os_release": read_os_release(),
            "image_os": environment.get("ImageOS"),
            "image_version": environment.get("ImageVersion"),
        },
        "packages": packages,
        "external_actions": collect_action_references(workflow_path),
    }
    validate_fingerprint(fingerprint)
    return fingerprint


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=pathlib.Path)
    parser.add_argument("--check-only", action="store_true",
                        help="validate current environment and, with --fingerprint, live tool binaries")
    parser.add_argument("--fingerprint", type=pathlib.Path,
                        help="existing fingerprint JSON to compare against the live runner")
    args = parser.parse_args()
    try:
        effective_environment(dict(os.environ))
        if args.check_only:
            if args.fingerprint is None:
                parser.error("--fingerprint is required with --check-only")
            expected = json.loads(args.fingerprint.read_text(encoding="utf-8"))
            validate_fingerprint(expected)
            current = collect_fingerprint()
            compare_live_fingerprint(expected, current)
            print(f"Build environment and live tool binaries match {POLICY_ID} v{POLICY_VERSION}")
            return 0
        if args.output is None:
            parser.error("--output is required unless --check-only is used")
        fingerprint = collect_fingerprint()
        args.output.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=args.output.parent,
            prefix=".build-environment-", delete=False,
        ) as stream:
            json.dump(fingerprint, stream, indent=2, sort_keys=True)
            stream.write("\n")
            temporary = pathlib.Path(stream.name)
        temporary.replace(args.output)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print(f"Build environment fingerprint failed: {error}", file=sys.stderr)
        return 1

    print(f"Environment policy: {POLICY_ID} v{POLICY_VERSION}")
    for name, value in fingerprint["effective_environment"].items():
        print(f"Effective {name}={value}")
    print(f"Runner: {fingerprint['runner']['os']} {fingerprint['runner']['architecture']} "
          f"({fingerprint['runner']['host_architecture']}); kernel {fingerprint['runner']['kernel']}")
    print(f"Runner image metadata: OS={fingerprint['runner']['image_os']!r} "
          f"version={fingerprint['runner']['image_version']!r}")
    for tool in fingerprint["toolchain"]:
        print(f"Tool {tool['name']}: {tool['resolved_path']} SHA-256={tool['sha256']}")
    for action in fingerprint["external_actions"]:
        print(f"External action: {action['ref']} immutable={action['immutable']}")
    print(f"Build environment JSON: {args.output} SHA-256={hash_file(args.output)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
