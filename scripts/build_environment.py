#!/usr/bin/env python3
"""Environment policy and schema checks shared by fingerprinting and verifier."""

from __future__ import annotations

import re

from deterministic_build_metadata import timestamp_for_epoch


POLICY_ID = "eclipse-linux-arm64-efi-build-environment"
POLICY_VERSION = 1
EXPECTED_ENVIRONMENT = {
    "ARCH": "arm64",
    "CROSS_COMPILE": "aarch64-linux-gnu-",
    "LOCALVERSION": "",
    "MAKEFLAGS": "",
    "MFLAGS": "",
    "GNUMAKEFLAGS": "",
    "KCFLAGS": "",
    "KAFLAGS": "",
    "KCPPFLAGS": "",
    "HOSTCFLAGS": "",
    "HOSTCXXFLAGS": "",
    "HOSTLDFLAGS": "",
    "LLVM": "",
    "KBUILD_BUILD_USER": "eclipse-builder",
    "KBUILD_BUILD_HOST": "eclipse-r8q",
    "KBUILD_BUILD_VERSION": "1",
    "TZ": "UTC",
    "LANG": "C",
    "LC_ALL": "C",
}
DYNAMIC_ENVIRONMENT = ("KBUILD_BUILD_TIMESTAMP", "SOURCE_DATE_EPOCH")
ALLOWED_KBUILD_ENVIRONMENT = {
    "KBUILD_BUILD_USER", "KBUILD_BUILD_HOST", "KBUILD_BUILD_VERSION", "KBUILD_BUILD_TIMESTAMP",
}
REJECT_NONEMPTY_ENVIRONMENT = (
    "CC", "LD", "AS", "AR", "NM", "STRIP", "OBJCOPY", "HOSTCC", "HOSTCXX", "HOSTLD",
    "CFLAGS", "LDFLAGS", "KBUILD_OUTPUT", "KCONFIG_CONFIG", "KBUILD_EXTMOD",
    "KBUILD_EXTRA_SYMBOLS", "KBUILD_SIGN_PIN", "PYTHONPATH", "PERL5LIB", "LD_LIBRARY_PATH",
    "CPATH", "C_INCLUDE_PATH", "CPLUS_INCLUDE_PATH", "COMPILER_PATH", "GCC_EXEC_PREFIX",
    "PKG_CONFIG_PATH", "PKG_CONFIG_LIBDIR", "PKG_CONFIG_SYSROOT_DIR", "ARFLAGS", "ASFLAGS",
    "KBUILD_VERBOSE", "KBUILD_ABS_SRCTREE", "CONFIG_SHELL", "LLVM_IAS", "CCACHE_PREFIX",
    "DISTCC_HOSTS",
)

# Each command is fingerprinted as an executable, with its full version output.
TOOL_SPECS = (
    ("aarch64-linux-gnu-gcc", ("--version",)),
    ("aarch64-linux-gnu-ld", ("--version",)),
    ("aarch64-linux-gnu-as", ("--version",)),
    ("aarch64-linux-gnu-objcopy", ("--version",)),
    ("aarch64-linux-gnu-strip", ("--version",)),
    ("aarch64-linux-gnu-ar", ("--version",)),
    ("aarch64-linux-gnu-nm", ("--version",)),
    ("aarch64-linux-gnu-ranlib", ("--version",)),
    ("gcc", ("--version",)),
    ("as", ("--version",)),
    ("ld", ("--version",)),
    ("python3", ("--version",)),
    ("make", ("--version",)),
    ("perl", ("--version",)),
    ("bash", ("--version",)),
    ("git", ("--version",)),
    ("awk", ("-W", "version")),
    ("sed", ("--version",)),
    ("grep", ("--version",)),
    ("sha256sum", ("--version",)),
    ("df", ("--version",)),
    ("file", ("--version",)),
    ("date", ("--version",)),
    ("find", ("--version",)),
    ("cp", ("--version",)),
    ("tee", ("--version",)),
    ("stat", ("--version",)),
    ("rm", ("--version",)),
    ("mkdir", ("--version",)),
    ("cat", ("--version",)),
    ("nproc", ("--version",)),
    ("bc", ("--version",)),
    ("bison", ("--version",)),
    ("pahole", ("--version",)),
    ("flex", ("--version",)),
    ("pkg-config", ("--version",)),
    ("rsync", ("--version",)),
    ("openssl", ("version",)),
    ("dpkg-query", ("--version",)),
    ("apt-get", ("--version",)),
    ("sudo", ("--version",)),
)
REQUIRED_TOOL_NAMES = tuple(name for name, _ in TOOL_SPECS)
COMPILER_COMPONENTS = (
    ("aarch64-linux-gnu-gcc", "cc1"),
    ("aarch64-linux-gnu-gcc", "collect2"),
    ("aarch64-linux-gnu-gcc", "as"),
    ("aarch64-linux-gnu-gcc", "ld"),
    ("gcc", "cc1"),
    ("gcc", "collect2"),
    ("gcc", "as"),
    ("gcc", "ld"),
)
REQUIRED_PACKAGES = (
    "bc", "bison", "dwarves", "file", "flex", "gcc-aarch64-linux-gnu", "libelf-dev",
    "libncurses-dev", "libssl-dev", "make", "pkg-config", "python3", "rsync",
)
EXPECTED_ACTIONS = (
    {"name": "actions/checkout", "ref": "actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683", "immutable": True, "commit_sha": "11bd71901bbe5b1630ceea73d27597364c9af683"},
    {"name": "actions/attest", "ref": "actions/attest@1e69f48acb82d1966a394da916b4c1698aa569d6", "immutable": True, "commit_sha": "1e69f48acb82d1966a394da916b4c1698aa569d6"},
    {"name": "actions/upload-artifact", "ref": "actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02", "immutable": True, "commit_sha": "ea165f8d65b6e75b540449e92b4886f43607fa02"},
)
EXPECTED_WORKFLOW_USES = tuple(action["ref"] for action in EXPECTED_ACTIONS)
ACTION_REF_PATTERN = re.compile(r"^actions/[A-Za-z0-9_.-]+@(?:v[0-9]+(?:\.[0-9]+(?:\.[0-9]+)?)?|[0-9a-f]{40})$")


def validate_effective_environment(environment: dict) -> dict:
    """Check fixed values, dynamic timestamp pairing, and unexpected overrides."""
    if not isinstance(environment, dict):
        raise ValueError("effective environment must be an object")
    for name, expected in EXPECTED_ENVIRONMENT.items():
        if environment.get(name) != expected:
            raise ValueError(f"effective environment {name} differs from policy")
    for name in DYNAMIC_ENVIRONMENT:
        if name not in environment or not isinstance(environment[name], str) or not environment[name]:
            raise ValueError(f"effective environment is missing required {name}")
    epoch = environment["SOURCE_DATE_EPOCH"]
    if not epoch.isdecimal():
        raise ValueError("SOURCE_DATE_EPOCH must be a decimal integer")
    try:
        expected_timestamp = timestamp_for_epoch(int(epoch, 10))
    except ValueError as error:
        raise ValueError(f"invalid SOURCE_DATE_EPOCH: {error}") from error
    if environment["KBUILD_BUILD_TIMESTAMP"] != expected_timestamp:
        raise ValueError("KBUILD_BUILD_TIMESTAMP does not correspond to SOURCE_DATE_EPOCH")
    for name in ("PATH", "HOME"):
        if not isinstance(environment.get(name), str) or not environment[name]:
            raise ValueError(f"effective environment is missing required {name}")
    unexpected = sorted(name for name in REJECT_NONEMPTY_ENVIRONMENT if environment.get(name))
    unexpected.extend(sorted(
        name for name, value in environment.items()
        if value and name.startswith("KBUILD_") and name not in ALLOWED_KBUILD_ENVIRONMENT
        and name not in unexpected
    ))
    unexpected.extend(sorted(
        name for name, value in environment.items()
        if value and name.startswith("KCONFIG_") and name not in unexpected
    ))
    unexpected.extend(sorted(
        name for name, value in environment.items()
        if value and (name.startswith("CCACHE_") or name.startswith("DISTCC_"))
        and name not in unexpected
    ))
    if unexpected:
        raise ValueError("unexpected non-empty build overrides: " + ", ".join(sorted(set(unexpected))))
    return environment


def effective_environment(environment: dict[str, str]) -> dict[str, str]:
    """Return the allowlisted build environment after policy validation."""
    validate_effective_environment(environment)
    return {
        **EXPECTED_ENVIRONMENT,
        "KBUILD_BUILD_TIMESTAMP": environment["KBUILD_BUILD_TIMESTAMP"],
        "SOURCE_DATE_EPOCH": environment["SOURCE_DATE_EPOCH"],
        "PATH": environment["PATH"],
        "HOME": environment["HOME"],
    }


def validate_tool_fingerprint(tool: object) -> dict:
    if not isinstance(tool, dict):
        raise ValueError("toolchain entry must be an object")
    for field in ("name", "command", "path", "resolved_path", "version"):
        if not isinstance(tool.get(field), str) or not tool[field].strip():
            raise ValueError(f"toolchain entry has missing/invalid {field}")
    if tool["command"] != tool["name"]:
        raise ValueError(f"toolchain command/name substitution for {tool['name']}")
    if not tool["path"].startswith("/") or not tool["resolved_path"].startswith("/"):
        raise ValueError(f"toolchain executable paths must be absolute for {tool['name']}")
    if not re.fullmatch(r"[0-9a-f]{64}", tool.get("sha256", "")):
        raise ValueError("toolchain entry has invalid executable SHA-256")
    packages = tool.get("packages")
    ownership = tool.get("package_ownership")
    if not isinstance(packages, list):
        raise ValueError(f"toolchain entry {tool['name']} has malformed package provenance")
    if ownership == "available" and not packages:
        raise ValueError(f"toolchain entry {tool['name']} lacks available package provenance")
    if ownership == "unavailable" and packages:
        raise ValueError(f"toolchain entry {tool['name']} has packages marked unavailable")
    if ownership not in ("available", "unavailable"):
        raise ValueError(f"toolchain entry {tool['name']} has invalid package ownership status")
    package_names = []
    for package in packages:
        if not isinstance(package, dict) or not all(
            isinstance(package.get(field), str) and package[field].strip()
            for field in ("name", "version")
        ):
            raise ValueError(f"toolchain entry {tool['name']} has malformed package provenance")
        package_names.append(package["name"])
    if len(package_names) != len(set(package_names)):
        raise ValueError(f"toolchain entry {tool['name']} has duplicate package provenance")
    return tool


def validate_fingerprint(fingerprint: object) -> dict:
    if not isinstance(fingerprint, dict):
        raise ValueError("build environment fingerprint must be an object")
    if fingerprint.get("policy_id") != POLICY_ID or fingerprint.get("policy_version") != POLICY_VERSION:
        raise ValueError("build environment policy ID/version is unsupported")
    recorded_environment = fingerprint.get("effective_environment")
    validate_effective_environment(recorded_environment)
    allowed_environment_names = set(EXPECTED_ENVIRONMENT) | set(DYNAMIC_ENVIRONMENT) | {"PATH", "HOME"}
    if set(recorded_environment) != allowed_environment_names:
        raise ValueError("recorded effective environment differs from the explicit allowlist")

    toolchain = fingerprint.get("toolchain")
    if not isinstance(toolchain, list):
        raise ValueError("toolchain must be an array")
    names = []
    commands = []
    resolved_paths = []
    for tool in toolchain:
        validate_tool_fingerprint(tool)
        names.append(tool["name"])
        commands.append(tool["command"])
        resolved_paths.append(tool["resolved_path"])
    if (len(names) != len(set(names)) or len(commands) != len(set(commands))
            or len(resolved_paths) != len(set(resolved_paths))):
        raise ValueError("toolchain contains duplicate entries")
    if tuple(names) != REQUIRED_TOOL_NAMES:
        raise ValueError("toolchain inventory is missing, reordered, or adds required tools")

    components = fingerprint.get("compiler_components")
    if not isinstance(components, list) or len(components) != len(COMPILER_COMPONENTS):
        raise ValueError("compiler internal executable inventory is missing or malformed")
    tool_map = {tool["name"]: tool for tool in toolchain}
    component_keys = []
    for component, expected in zip(components, COMPILER_COMPONENTS):
        if not isinstance(component, dict):
            raise ValueError("compiler component entry must be an object")
        key = (component.get("compiler"), component.get("program"))
        if key != expected:
            raise ValueError("compiler component inventory is missing, duplicated, or reordered")
        component_keys.append(key)
        for field in ("path", "resolved_path"):
            if not isinstance(component.get(field), str) or not component[field].strip():
                raise ValueError(f"compiler component has missing/invalid {field}")
            if not component[field].startswith("/"):
                raise ValueError(f"compiler component path is not absolute: {field}")
        if not re.fullmatch(r"[0-9a-f]{64}", component.get("sha256", "")):
            raise ValueError("compiler component has invalid executable SHA-256")
        packages = component.get("packages")
        ownership = component.get("package_ownership")
        if not isinstance(packages, list) or ownership not in ("available", "unavailable"):
            raise ValueError("compiler component package provenance is malformed")
        if (ownership == "available") != bool(packages):
            raise ValueError("compiler component package ownership status is inconsistent")
        component_package_names = []
        for package in packages:
            if not isinstance(package, dict) or not all(
                isinstance(package.get(field), str) and package[field].strip()
                for field in ("name", "version")
            ):
                raise ValueError("compiler component package provenance is malformed")
            component_package_names.append(package["name"])
        if len(component_package_names) != len(set(component_package_names)):
            raise ValueError("compiler component has duplicate package ownership records")
        direct_tool_name = {
            ("aarch64-linux-gnu-gcc", "as"): "aarch64-linux-gnu-as",
            ("aarch64-linux-gnu-gcc", "ld"): "aarch64-linux-gnu-ld",
            ("gcc", "as"): "as",
            ("gcc", "ld"): "ld",
        }.get(key)
        if direct_tool_name:
            direct_tool = tool_map[direct_tool_name]
            if (component["resolved_path"] != direct_tool["resolved_path"]
                    or component["sha256"] != direct_tool["sha256"]):
                raise ValueError(f"compiler-invoked {key[1]} differs from toolchain record {direct_tool_name}")

    package_inventory = fingerprint.get("packages")
    if not isinstance(package_inventory, list) or not package_inventory:
        raise ValueError("runner package provenance is missing")
    package_map = {}
    for package in package_inventory:
        if not isinstance(package, dict) or not all(
            isinstance(package.get(field), str) and package[field].strip()
            for field in ("name", "version")
        ):
            raise ValueError("malformed runner package provenance")
        if package["name"] in package_map:
            raise ValueError("duplicate runner package provenance entry")
        package_map[package["name"]] = package["version"]
    missing_packages = [name for name in REQUIRED_PACKAGES if name not in package_map]
    if missing_packages:
        raise ValueError("runner package inventory is missing: " + ", ".join(missing_packages))
    for tool_or_component in [*toolchain, *components]:
        for package in tool_or_component["packages"]:
            if package_map.get(package["name"]) != package["version"]:
                raise ValueError(f"toolchain/package version mismatch for {package['name']}")

    runner = fingerprint.get("runner")
    if not isinstance(runner, dict):
        raise ValueError("runner provenance must be an object")
    for field in ("os", "architecture", "host_architecture", "kernel"):
        if not isinstance(runner.get(field), str) or not runner[field].strip():
            raise ValueError(f"runner provenance has missing/invalid {field}")
    if not isinstance(runner.get("os_release"), dict) or not runner["os_release"]:
        raise ValueError("runner os_release provenance is missing")
    for field in ("image_os", "image_version"):
        if runner.get(field) is not None and not isinstance(runner[field], str):
            raise ValueError(f"runner provenance {field} must be a string or null")

    actions = fingerprint.get("external_actions")
    if not isinstance(actions, list) or len(actions) != len(EXPECTED_ACTIONS):
        raise ValueError("external action reference inventory is missing or malformed")
    seen = set()
    for action, expected in zip(actions, EXPECTED_ACTIONS):
        if not isinstance(action, dict):
            raise ValueError("external action reference must be an object")
        if action.get("name") in seen:
            raise ValueError("duplicate external action reference")
        seen.add(action.get("name"))
        if action != expected or not ACTION_REF_PATTERN.fullmatch(str(action.get("ref", ""))):
            raise ValueError("external action reference differs from locally verified workflow reference")
    return fingerprint


def compare_live_fingerprint(expected: dict, current: dict) -> None:
    """Fail if a previously fingerprinted executable or runner input changed."""
    validate_fingerprint(expected)
    validate_fingerprint(current)
    for field in (
        "effective_environment", "toolchain", "compiler_components", "packages", "runner",
        "external_actions",
    ):
        if expected[field] != current[field]:
            raise ValueError(f"live {field} fingerprint differs from the pre-build snapshot")
