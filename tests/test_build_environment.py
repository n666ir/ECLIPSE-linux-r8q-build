#!/usr/bin/env python3
"""Tests for environment policy and toolchain fingerprint validation."""

import copy
import pathlib
import sys
import tempfile
import unittest

SCRIPTS = pathlib.Path(__file__).resolve().parents[1] / "scripts"
sys.path.insert(0, str(SCRIPTS))

from build_environment import (  # noqa: E402
    EXPECTED_WORKFLOW_USES,
    EXPECTED_ENVIRONMENT,
    REQUIRED_TOOL_NAMES,
    compare_live_fingerprint,
    validate_effective_environment,
    validate_fingerprint,
)
from fingerprint_fixtures import fingerprint_test_fixture  # noqa: E402
from fingerprint_build_environment import (  # noqa: E402
    WORKFLOW_PATH,
    collect_action_references,
    collect_tool,
)


class BuildEnvironmentTests(unittest.TestCase):
    def environment(self):
        return {
            **EXPECTED_ENVIRONMENT,
            "KBUILD_BUILD_TIMESTAMP": "2026-12-23T23:32:15Z",
            "SOURCE_DATE_EPOCH": "1798068735",
            "PATH": "/usr/bin:/bin",
            "HOME": "/home/runner",
        }

    def test_rejects_missing_toolchain_binary(self):
        with self.assertRaisesRegex(ValueError, "required tool binary is missing"):
            collect_tool("missing-tool", ("--version",), "dpkg-query", which=lambda _: None)

    def test_changed_executable_bytes_change_fingerprint_hash(self):
        with tempfile.TemporaryDirectory() as directory:
            executable = pathlib.Path(directory) / "tool"
            executable.write_text("#!/bin/sh\nprintf 'tool version 1\\n'\n")
            executable.chmod(0o755)
            kwargs = {
                "which": lambda _: str(executable),
                "owner_lookup": lambda _path, _dpkg: ["fixture-package"],
                "package_lookup": lambda name, _dpkg: {"name": name, "version": "1"},
            }
            first = collect_tool("tool", ("--version",), "dpkg-query", **kwargs)
            executable.write_text("#!/bin/sh\nprintf 'tool version 2\\n'\n")
            executable.chmod(0o755)
            second = collect_tool("tool", ("--version",), "dpkg-query", **kwargs)
            self.assertNotEqual(first["sha256"], second["sha256"])

    def test_rejects_unexpected_environment_override(self):
        environment = self.environment()
        environment["KCFLAGS"] = "-DUNEXPECTED"
        with self.assertRaisesRegex(ValueError, "KCFLAGS differs from policy"):
            validate_effective_environment(environment)
        environment = self.environment()
        environment["CC"] = "clang"
        with self.assertRaisesRegex(ValueError, "unexpected non-empty build overrides: CC"):
            validate_effective_environment(environment)
        environment = self.environment()
        environment["KBUILD_BUILD_SALT"] = "unexpected"
        with self.assertRaisesRegex(ValueError, "KBUILD_BUILD_SALT"):
            validate_effective_environment(environment)

    def test_rejects_missing_required_environment_value(self):
        environment = self.environment()
        del environment["KBUILD_BUILD_TIMESTAMP"]
        with self.assertRaisesRegex(ValueError, "missing required KBUILD_BUILD_TIMESTAMP"):
            validate_effective_environment(environment)

    def test_rejects_malformed_fingerprint_record(self):
        fingerprint = fingerprint_test_fixture()
        fingerprint["toolchain"][0]["sha256"] = "bad"
        with self.assertRaisesRegex(ValueError, "invalid executable SHA-256"):
            validate_fingerprint(fingerprint)

    def test_rejects_unallowlisted_environment_field(self):
        fingerprint = fingerprint_test_fixture()
        fingerprint["effective_environment"]["TOKEN_VALUE"] = "must-not-be-recorded"
        with self.assertRaisesRegex(ValueError, "explicit allowlist"):
            validate_fingerprint(fingerprint)

    def test_rejects_duplicate_toolchain_entries(self):
        fingerprint = fingerprint_test_fixture()
        fingerprint["toolchain"][1]["name"] = fingerprint["toolchain"][0]["name"]
        fingerprint["toolchain"][1]["command"] = fingerprint["toolchain"][0]["command"]
        with self.assertRaisesRegex(ValueError, "duplicate entries"):
            validate_fingerprint(fingerprint)

    def test_rejects_duplicate_executable_paths(self):
        fingerprint = fingerprint_test_fixture()
        fingerprint["toolchain"][1]["resolved_path"] = fingerprint["toolchain"][0]["resolved_path"]
        with self.assertRaisesRegex(ValueError, "duplicate entries"):
            validate_fingerprint(fingerprint)

    def test_rejects_missing_tool_record(self):
        fingerprint = fingerprint_test_fixture()
        del fingerprint["toolchain"][0]
        with self.assertRaisesRegex(ValueError, "inventory is missing"):
            validate_fingerprint(fingerprint)

    def test_rejects_live_fingerprint_substitution_and_binary_hash_change(self):
        expected = fingerprint_test_fixture()
        current = copy.deepcopy(expected)
        current["toolchain"][0]["path"] = "/tmp/substituted/gcc"
        with self.assertRaisesRegex(ValueError, "toolchain fingerprint differs"):
            compare_live_fingerprint(expected, current)
        current = copy.deepcopy(expected)
        current["toolchain"][0]["sha256"] = "f" * 64
        with self.assertRaisesRegex(ValueError, "toolchain fingerprint differs"):
            compare_live_fingerprint(expected, current)

    def test_rejects_package_ownership_version_mismatch(self):
        fingerprint = fingerprint_test_fixture()
        fingerprint["toolchain"][0]["packages"][0]["version"] = "other-version"
        with self.assertRaisesRegex(ValueError, "package version mismatch"):
            validate_fingerprint(fingerprint)

    def test_rejects_package_ownership_name_mismatch(self):
        fingerprint = fingerprint_test_fixture()
        fingerprint["toolchain"][0]["packages"][0]["name"] = "unowned-package"
        with self.assertRaisesRegex(ValueError, "package version mismatch"):
            validate_fingerprint(fingerprint)

    def test_rejects_missing_package_provenance(self):
        fingerprint = fingerprint_test_fixture()
        fingerprint["toolchain"][0]["packages"] = []
        with self.assertRaisesRegex(ValueError, "lacks available package provenance"):
            validate_fingerprint(fingerprint)

    def test_rejects_invalid_external_action_reference(self):
        fingerprint = fingerprint_test_fixture()
        fingerprint["external_actions"][0]["ref"] = "actions/checkout@latest"
        with self.assertRaisesRegex(ValueError, "external action reference differs"):
            validate_fingerprint(fingerprint)

    def test_rejects_claim_that_mutable_action_tag_is_immutable(self):
        fingerprint = fingerprint_test_fixture()
        fingerprint["external_actions"][0]["immutable"] = True
        fingerprint["external_actions"][0]["commit_sha"] = "a" * 40
        with self.assertRaisesRegex(ValueError, "reference differs"):
            validate_fingerprint(fingerprint)

    def test_workflow_action_references_are_exact_and_deduplicated(self):
        self.assertEqual(
            tuple(action["ref"] for action in collect_action_references(WORKFLOW_PATH)),
            EXPECTED_WORKFLOW_USES,
        )
        with tempfile.TemporaryDirectory() as directory:
            workflow = pathlib.Path(directory) / "workflow.yml"
            workflow.write_text("steps:\n  - uses: actions/checkout@v4\n  - uses: actions/checkout@v3\n")
            with self.assertRaisesRegex(ValueError, "references differ"):
                collect_action_references(workflow)

    def test_accepts_complete_synthetic_fingerprint(self):
        fingerprint = fingerprint_test_fixture()
        self.assertIs(validate_fingerprint(fingerprint), fingerprint)
        self.assertEqual(len(fingerprint["toolchain"]), len(REQUIRED_TOOL_NAMES))


if __name__ == "__main__":
    unittest.main()
