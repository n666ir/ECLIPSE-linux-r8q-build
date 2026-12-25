#!/usr/bin/env python3
"""Adversarial tests for manifest and Linux EFI Image verification."""

import copy
import hashlib
import importlib.util
import json
import pathlib
import struct
import sys
import tempfile
import unittest

REPOSITORY = pathlib.Path(__file__).resolve().parents[1]
SCRIPTS = REPOSITORY / "scripts"
sys.path.insert(0, str(SCRIPTS))

from deterministic_build_metadata import (  # noqa: E402
    BUILD_HOST,
    BUILD_USER,
    BUILD_VERSION,
    LOCALE,
    TIMESTAMP_DERIVATION,
    TIMEZONE,
    timestamp_for_epoch,
)
from fingerprint_fixtures import fingerprint_test_fixture  # noqa: E402

spec = importlib.util.spec_from_file_location(
    "verify_build_manifest", SCRIPTS / "verify-build-manifest.py"
)
verifier = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = verifier
spec.loader.exec_module(verifier)


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def make_image(kernelrelease: str = "7.4.0-g41f3d5e9c3a9") -> bytes:
    """Build a small, structurally valid PE32+ ARM64 Image test fixture."""
    image = bytearray(0x500)
    struct.pack_into("<QQQ", image, 0x08, 0x80000, 0x400, 0)
    struct.pack_into("<I", image, 0x38, 0x644D5241)
    pe_offset = 0x40
    struct.pack_into("<I", image, 0x3c, pe_offset)
    image[pe_offset:pe_offset + 4] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", image, pe_offset + 4,
                     0xAA64, 2, 0, 0, 0, 0xF0, 0x2022)
    optional = pe_offset + 24
    struct.pack_into("<H", image, optional, 0x20B)
    struct.pack_into("<I", image, optional + 16, 0x1000)
    struct.pack_into("<II", image, optional + 32, 0x1000, 0x200)
    struct.pack_into("<I", image, optional + 56, 0x3000)
    struct.pack_into("<I", image, optional + 60, 0x200)
    struct.pack_into("<H", image, optional + 68, 10)
    table = optional + 0xF0
    image[table:table + 8] = b".text\0\0\0"
    struct.pack_into("<IIII", image, table + 8, 0x100, 0x1000, 0x100, 0x200)
    struct.pack_into("<I", image, table + 36, 0x60000020)
    data_section = table + 40
    image[data_section:data_section + 8] = b".data\0\0\0"
    struct.pack_into("<IIII", image, data_section + 8, 0x100, 0x2000, 0x100, 0x300)
    struct.pack_into("<I", image, data_section + 36, 0xC0000040)
    banner = f"Linux version {kernelrelease} (eclipse-builder@eclipse-r8q)\0".encode()
    image[0x400:0x400 + len(banner)] = banner
    return bytes(image)


def put_file(root: pathlib.Path, runner_path: str, data: bytes) -> pathlib.Path:
    destination = root / runner_path.lstrip("/")
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_bytes(data)
    return destination


class ManifestVerifierAdversarialTests(unittest.TestCase):
    def fixture(self, root: pathlib.Path, *, config_symbols=True):
        image = make_image()
        input_config = b"CONFIG_INPUT=y\n"
        symbols = verifier.REQUIRED_EFI_CONFIG if config_symbols else verifier.REQUIRED_EFI_CONFIG[:-1]
        resolved_config = ("\n".join(symbols) + "\n").encode()
        source_commit = verifier.TRUSTED_POLICY["source_commit"]
        command = list(verifier.EXPECTED_BUILD_COMMAND)
        metadata = {
            "kbuild_build_user": BUILD_USER,
            "kbuild_build_host": BUILD_HOST,
            "kbuild_build_timestamp": timestamp_for_epoch(1798068735),
            "kbuild_build_version": BUILD_VERSION,
            "source_date_epoch": 1798068735,
            "source_commit_timestamp_epoch": 1798068735,
            "source_commit_timestamp_derivation": TIMESTAMP_DERIVATION,
            "kernelrelease": "7.4.0-g41f3d5e9c3a9",
            "output_directory_clean": True,
            "tz": TIMEZONE,
            "lc_all": LOCALE,
        }

        paths = {
            "image": "/tmp/eclipse-linux-out/arch/arm64/boot/Image",
            "resolved_config": "/tmp/eclipse-linux-out/.config",
            "input_config": "/home/runner/work/ECLIPSE-linux-r8q-build/ECLIPSE-linux-r8q-build/config/r8q-efi.config",
            "inspection_report": "/home/runner/work/ECLIPSE-linux-r8q-build/ECLIPSE-linux-r8q-build/inspection-report.txt",
            "build_log": "/home/runner/work/ECLIPSE-linux-r8q-build/ECLIPSE-linux-r8q-build/build.log",
            "build_environment": "/home/runner/work/ECLIPSE-linux-r8q-build/ECLIPSE-linux-r8q-build/build-environment.json",
        }
        file_data = {
            "image": image,
            "resolved_config": resolved_config,
            "input_config": input_config,
        }
        info = {
            "sha256": digest(image),
            "entry": 0x1000,
        }
        report = (
            f"RESULT: PASS\nImage SHA-256: {info['sha256']}\n"
            "ARM64 magic: 0x644d5241\nPE signature: PE\\0\\0\n"
            "COFF machine: 0xaa64\nPE optional-header magic: 0x020b\n"
            "EFI subsystem: 10\nAddressOfEntryPoint RVA: 0x1000\n"
        ).encode()
        log = (
            f"Checked out source commit: {source_commit}\n"
            f"Input config SHA-256: {digest(input_config)}\n{digest(resolved_config)}\n"
            f"{info['sha256']}\nBuild command argv: {json.dumps(command)}\n"
            "aarch64-linux-gnu-gcc synthetic version\n"
            "aarch64-linux-gnu-ld synthetic version\n"
            f"Pinned source commit committer timestamp epoch ({TIMESTAMP_DERIVATION}): 1798068735\n"
            f"KBUILD_BUILD_USER={BUILD_USER}\nKBUILD_BUILD_HOST={BUILD_HOST}\n"
            f"KBUILD_BUILD_TIMESTAMP={metadata['kbuild_build_timestamp']}\n"
            f"KBUILD_BUILD_VERSION={BUILD_VERSION}\nSOURCE_DATE_EPOCH=1798068735\n"
            "TZ=UTC\nLC_ALL=C\n"
            f"Effective kernelrelease: {metadata['kernelrelease']}\n"
            "Build output directory initially clean: true\nRESULT: PASS\n"
        ).encode()
        fingerprint = fingerprint_test_fixture()
        environment_data = (json.dumps(fingerprint, indent=2, sort_keys=True) + "\n").encode()
        environment_hash = digest(environment_data)
        log += (f"Build environment JSON: {paths['build_environment']} SHA-256={environment_hash}\n").encode()
        file_data["inspection_report"] = report
        file_data["build_log"] = log
        file_data["build_environment"] = environment_data
        for label, data in file_data.items():
            put_file(root, paths[label], data)

        manifest = {
            "schema_version": 2,
            "github": {
                "repository": verifier.TRUSTED_POLICY["github_repository"],
                "run_id": 23,
                "run_attempt": 1,
                "workflow_name": verifier.TRUSTED_POLICY["workflow_name"],
                "workflow_ref": (
                    f"{verifier.TRUSTED_POLICY['github_repository']}/"
                    f"{verifier.TRUSTED_POLICY['workflow_path']}@refs/heads/main"
                ),
                "workflow_sha": "a" * 40,
                "ref": "refs/heads/main",
            },
            "source": {
                "repository": verifier.TRUSTED_POLICY["source_repository"],
                "ref": source_commit,
                "commit_sha": source_commit,
            },
            "input_config": {"path": paths["input_config"], "sha256": digest(input_config)},
            "resolved_config": {"path": paths["resolved_config"], "sha256": digest(resolved_config)},
            "image": {"path": paths["image"], "size_bytes": len(image), "sha256": digest(image)},
            "inspection_report": {"path": paths["inspection_report"], "sha256": digest(report)},
            "build_log": {"path": paths["build_log"], "sha256": digest(log)},
            "build_command": command,
            "runner": {"os": "Linux", "architecture": "X64"},
            "toolchain": {
                "gcc": fingerprint["toolchain"][0]["version"].splitlines()[0],
                "binutils": fingerprint["toolchain"][1]["version"].splitlines()[0],
            },
            "build_environment": {
                "path": paths["build_environment"],
                "sha256": environment_hash,
                "fingerprint": fingerprint,
            },
            "deterministic_build": metadata,
            "build_timestamp_utc": metadata["kbuild_build_timestamp"],
        }
        policy = {
            "github_repository": verifier.TRUSTED_POLICY["github_repository"],
            "workflow_name": verifier.TRUSTED_POLICY["workflow_name"],
            "workflow_path": verifier.TRUSTED_POLICY["workflow_path"],
            "source_repository": verifier.TRUSTED_POLICY["source_repository"],
            "source_commit": verifier.TRUSTED_POLICY["source_commit"],
            "input_config_sha256": digest(input_config),
            "resolved_config_sha256": digest(resolved_config),
        }
        return manifest, policy, paths

    def refresh_image_hash_evidence(self, root, manifest, paths):
        image_path = root / paths["image"].lstrip("/")
        image_hash = digest(image_path.read_bytes())
        manifest["image"].update(size_bytes=image_path.stat().st_size, sha256=image_hash)
        report_path = root / paths["inspection_report"].lstrip("/")
        report = report_path.read_text()
        report = re_sub_hash(report, image_hash)
        report_path.write_text(report)
        manifest["inspection_report"]["sha256"] = digest(report.encode())
        log_path = root / paths["build_log"].lstrip("/")
        log = log_path.read_text()
        log = re_sub_hash(log, image_hash)
        log_path.write_text(log)
        manifest["build_log"]["sha256"] = digest(log.encode())

    def verify(self, root, manifest, policy):
        return verifier.verify_manifest(manifest, root, trusted_policy=policy)

    def test_accepts_valid_structural_fixture(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            manifest, policy, _ = self.fixture(root)
            result = self.verify(root, manifest, policy)
            self.assertEqual(result["image"]["machine"], 0xAA64)
            self.assertEqual(result["image"]["kernelrelease"], "7.4.0-g41f3d5e9c3a9")

    def test_rejects_manifest_environment_mismatch(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            manifest, policy, _ = self.fixture(root)
            manifest["build_environment"]["fingerprint"]["runner"]["kernel"] = "fabricated"
            with self.assertRaisesRegex(verifier.VerificationError, "does not match packaged fingerprint"):
                self.verify(root, manifest, policy)

    def test_rejects_changed_toolchain_fingerprint_hash(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            manifest, policy, _ = self.fixture(root)
            manifest["build_environment"]["fingerprint"]["toolchain"][0]["sha256"] = "f" * 64
            with self.assertRaisesRegex(verifier.VerificationError, "does not match packaged fingerprint"):
                self.verify(root, manifest, policy)

    def test_rejects_deterministic_metadata_environment_mismatch(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            manifest, policy, _ = self.fixture(root)
            manifest["deterministic_build"]["source_date_epoch"] += 1
            manifest["deterministic_build"]["source_commit_timestamp_epoch"] += 1
            manifest["deterministic_build"]["kbuild_build_timestamp"] = timestamp_for_epoch(1798068736)
            manifest["build_timestamp_utc"] = timestamp_for_epoch(1798068736)
            with self.assertRaisesRegex(verifier.VerificationError, "differs from recorded effective environment"):
                self.verify(root, manifest, policy)

    def test_rejects_arbitrary_image_bytes(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            manifest, policy, paths = self.fixture(root)
            (root / paths["image"].lstrip("/")).write_bytes(b"not a kernel")
            self.refresh_image_hash_evidence(root, manifest, paths)
            with self.assertRaisesRegex(verifier.VerificationError, "too short|magic"):
                self.verify(root, manifest, policy)

    def test_rejects_invalid_pe_signature(self):
        self.assert_image_rejected("signature", lambda data: data.__setitem__(slice(0x40, 0x44), b"NOPE"))

    def test_rejects_invalid_pe32_plus_magic(self):
        self.assert_image_rejected(
            "optional-header magic",
            lambda data: struct.pack_into("<H", data, 0x40 + 24, 0x10B),
        )

    def test_rejects_invalid_arm64_magic(self):
        self.assert_image_rejected(
            "ARM64 Image magic",
            lambda data: struct.pack_into("<I", data, 0x38, 0),
        )

    def test_rejects_wrong_architecture(self):
        self.assert_image_rejected("COFF machine", lambda data: struct.pack_into("<H", data, 0x44, 0x8664))

    def test_rejects_wrong_efi_subsystem(self):
        self.assert_image_rejected("subsystem", lambda data: struct.pack_into("<H", data, 0x40 + 24 + 68, 3))

    def test_rejects_out_of_bounds_section(self):
        self.assert_image_rejected("raw data", lambda data: struct.pack_into("<I", data, 0x40 + 24 + 0xF0 + 20, 0x4F0))

    def test_rejects_entry_point_outside_executable_sections(self):
        self.assert_image_rejected(
            "not in an executable section",
            lambda data: struct.pack_into("<I", data, 0x40 + 24 + 16, 0x2fff),
        )

    def assert_image_rejected(self, text, mutate):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            manifest, policy, paths = self.fixture(root)
            image_path = root / paths["image"].lstrip("/")
            altered = bytearray(image_path.read_bytes())
            mutate(altered)
            image_path.write_bytes(altered)
            self.refresh_image_hash_evidence(root, manifest, paths)
            with self.assertRaisesRegex(verifier.VerificationError, text):
                self.verify(root, manifest, policy)

    def test_rejects_fabricated_log_without_build_evidence(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            manifest, policy, paths = self.fixture(root)
            log_path = root / paths["build_log"].lstrip("/")
            log_path.write_text("RESULT: PASS\nBuild complete\n")
            manifest["build_log"]["sha256"] = digest(log_path.read_bytes())
            with self.assertRaisesRegex(verifier.VerificationError, "build log lacks required"):
                self.verify(root, manifest, policy)

    def test_rejects_fabricated_inspection_report_without_structural_evidence(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            manifest, policy, paths = self.fixture(root)
            report_path = root / paths["inspection_report"].lstrip("/")
            report_path.write_text("RESULT: PASS\nImage SHA-256: " + manifest["image"]["sha256"] + "\n")
            manifest["inspection_report"]["sha256"] = digest(report_path.read_bytes())
            with self.assertRaisesRegex(verifier.VerificationError, "inspection report lacks"):
                self.verify(root, manifest, policy)

    def test_rejects_wrong_source_repository_and_commit(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            manifest, policy, _ = self.fixture(root)
            wrong_url = copy.deepcopy(manifest)
            wrong_url["source"]["repository"] = "https://example.invalid/linux.git"
            with self.assertRaisesRegex(verifier.VerificationError, "source.repository"):
                self.verify(root, wrong_url, policy)
            wrong_commit = copy.deepcopy(manifest)
            wrong_commit["source"]["commit_sha"] = "0" * 40
            wrong_commit["source"]["ref"] = "0" * 40
            with self.assertRaisesRegex(verifier.VerificationError, "pinned commit"):
                self.verify(root, wrong_commit, policy)

    def test_rejects_workflow_identity_mismatch(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            manifest, policy, _ = self.fixture(root)
            manifest["github"]["workflow_ref"] = "n666ir/ECLIPSE-linux-r8q-build/.github/workflows/other.yml@refs/heads/main"
            with self.assertRaisesRegex(verifier.VerificationError, "workflow_ref disagrees"):
                self.verify(root, manifest, policy)
            manifest["github"]["workflow_ref"] = (
                f"{policy['github_repository']}/{policy['workflow_path']}@refs/heads/main"
            )
            manifest["github"]["workflow_name"] = "unrelated workflow"
            with self.assertRaisesRegex(verifier.VerificationError, "workflow_name"):
                self.verify(root, manifest, policy)

    def test_rejects_artifact_digest_mismatch(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            manifest, policy, paths = self.fixture(root)
            image_path = root / paths["image"].lstrip("/")
            image_path.write_bytes(image_path.read_bytes()[:-1] + b"X")
            with self.assertRaisesRegex(verifier.VerificationError, "image SHA-256 mismatch"):
                self.verify(root, manifest, policy)

    def test_rejects_unsigned_or_unverified_attestation_claim(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            manifest, policy, _ = self.fixture(root)
            manifest["attestation"] = {"signature": "", "verified": False}
            with self.assertRaisesRegex(verifier.VerificationError, "unsigned"):
                self.verify(root, manifest, policy)
            manifest["attestation"] = {
                "signature": "synthetic-invalid-signature",
                "verified": True,
                "issuer": "untrusted",
            }
            with self.assertRaisesRegex(verifier.VerificationError, "independent cryptographic verification"):
                self.verify(root, manifest, policy)

    def test_rejects_modified_config_hashes(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            manifest, policy, _ = self.fixture(root)
            changed = copy.deepcopy(manifest)
            changed["input_config"]["sha256"] = "0" * 64
            with self.assertRaisesRegex(verifier.VerificationError, "input_config SHA-256"):
                self.verify(root, changed, policy)
            changed = copy.deepcopy(manifest)
            changed["resolved_config"]["sha256"] = "0" * 64
            with self.assertRaisesRegex(verifier.VerificationError, "resolved_config SHA-256"):
                self.verify(root, changed, policy)

    def test_rejects_missing_efi_config_symbol(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            manifest, policy, _ = self.fixture(root, config_symbols=False)
            with self.assertRaisesRegex(verifier.VerificationError, "lacks required EFI symbols"):
                self.verify(root, manifest, policy)

    def test_rejects_duplicate_flags_extra_targets_and_changed_paths(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            manifest, policy, _ = self.fixture(root)
            for command in (
                verifier.EXPECTED_BUILD_COMMAND[:-1] + ("-j1", "Image"),
                verifier.EXPECTED_BUILD_COMMAND + ("modules",),
                ("make", "-C", "/tmp/other-src") + verifier.EXPECTED_BUILD_COMMAND[3:],
            ):
                changed = copy.deepcopy(manifest)
                changed["build_command"] = list(command)
                with self.assertRaisesRegex(verifier.VerificationError, "exact trusted"):
                    self.verify(root, changed, policy)

    def test_rejects_parent_traversal(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            manifest, policy, _ = self.fixture(root)
            manifest["image"]["path"] = "/tmp/../outside/Image"
            with self.assertRaisesRegex(verifier.VerificationError, "parent traversal"):
                self.verify(root, manifest, policy)


def re_sub_hash(text: str, new_hash: str) -> str:
    """Replace the Image digest occurrences in the test log/report strings."""
    import re
    return re.sub(r"(?<![0-9a-f])[0-9a-f]{64}(?![0-9a-f])", new_hash, text)


if __name__ == "__main__":
    unittest.main()
