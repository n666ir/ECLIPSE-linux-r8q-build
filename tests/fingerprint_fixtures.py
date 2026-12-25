"""Synthetic build environment objects used only by unit tests."""

from build_environment import (
    EXPECTED_ACTIONS,
    EXPECTED_ENVIRONMENT,
    POLICY_ID,
    POLICY_VERSION,
    COMPILER_COMPONENTS,
    REQUIRED_PACKAGES,
    REQUIRED_TOOL_NAMES,
)


def fingerprint_test_fixture() -> dict:
    tools = []
    package_records = {name: "test-version" for name in REQUIRED_PACKAGES}
    for index, name in enumerate(REQUIRED_TOOL_NAMES):
        package_name = f"synthetic-tool-package-{index}"
        package_records[package_name] = "test-version"
        tools.append({
            "name": name,
            "command": name,
            "path": f"/usr/bin/{name}",
            "resolved_path": f"/usr/bin/{name}",
            "sha256": f"{index + 1:064x}",
            "version": f"{name} synthetic version",
            "package_ownership": "available",
            "packages": [{"name": package_name, "version": "test-version"}],
        })
    tool_map = {tool["name"]: tool for tool in tools}
    direct_names = {
        ("aarch64-linux-gnu-gcc", "as"): "aarch64-linux-gnu-as",
        ("aarch64-linux-gnu-gcc", "ld"): "aarch64-linux-gnu-ld",
        ("gcc", "as"): "as",
        ("gcc", "ld"): "ld",
    }
    components = []
    for index, (compiler, program) in enumerate(COMPILER_COMPONENTS):
        direct_name = direct_names.get((compiler, program))
        if direct_name:
            direct = tool_map[direct_name]
            path = direct["path"]
            resolved_path = direct["resolved_path"]
            executable_hash = direct["sha256"]
            ownership = direct["package_ownership"]
            packages = direct["packages"]
        else:
            package_name = f"synthetic-component-package-{index}"
            package_records[package_name] = "test-version"
            path = resolved_path = f"/usr/lib/test/{compiler}/{program}"
            executable_hash = f"{index + 100:064x}"
            ownership = "available"
            packages = [{"name": package_name, "version": "test-version"}]
        components.append({
            "compiler": compiler,
            "program": program,
            "path": path,
            "resolved_path": resolved_path,
            "sha256": executable_hash,
            "package_ownership": ownership,
            "packages": packages,
        })
    return {
        "policy_id": POLICY_ID,
        "policy_version": POLICY_VERSION,
        "effective_environment": {
            **EXPECTED_ENVIRONMENT,
            "KBUILD_BUILD_TIMESTAMP": "2026-12-23T23:32:15Z",
            "SOURCE_DATE_EPOCH": "1798068735",
            "PATH": "/usr/bin:/bin",
            "HOME": "/home/runner",
        },
        "toolchain": tools,
        "compiler_components": components,
        "runner": {
            "os": "Linux", "architecture": "X64", "host_architecture": "x86_64",
            "kernel": "test-kernel", "os_release": {"ID": "ubuntu", "VERSION_ID": "24.04"},
            "image_os": None, "image_version": None,
        },
        "packages": [{"name": name, "version": version}
                     for name, version in sorted(package_records.items())],
        "external_actions": [dict(action) for action in EXPECTED_ACTIONS],
    }
