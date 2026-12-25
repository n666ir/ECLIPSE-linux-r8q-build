#!/usr/bin/env python3
"""Tests for deterministic timestamp derivation and manifest enforcement."""

import pathlib
import subprocess
import sys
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
    validate_deterministic_metadata,
)


class DeterministicMetadataTests(unittest.TestCase):
    def test_commit_epoch_derives_canonical_utc_timestamp(self):
        epoch = 1798068735
        timestamp = timestamp_for_epoch(epoch)
        self.assertEqual(timestamp, "2026-12-23T23:32:15Z")
        parsed = subprocess.check_output(
            ["date", "-d" + timestamp, "+%s"], text=True
        ).strip()
        self.assertEqual(parsed, str(epoch))

    def test_timestamp_cli_uses_same_derivation(self):
        result = subprocess.check_output(
            [sys.executable, str(SCRIPTS / "deterministic_build_metadata.py"),
             "timestamp", "1798068735"], text=True
        ).strip()
        self.assertEqual(result, "2026-12-23T23:32:15Z")

    def valid_metadata(self):
        epoch = 1798068735
        return {
            "kbuild_build_user": BUILD_USER,
            "kbuild_build_host": BUILD_HOST,
            "kbuild_build_timestamp": timestamp_for_epoch(epoch),
            "kbuild_build_version": BUILD_VERSION,
            "source_date_epoch": epoch,
            "source_commit_timestamp_epoch": epoch,
            "source_commit_timestamp_derivation": TIMESTAMP_DERIVATION,
            "kernelrelease": "7.4.0-g41f3d5e9c3a9",
            "output_directory_clean": True,
            "tz": TIMEZONE,
            "lc_all": LOCALE,
        }

    def test_validator_accepts_consistent_metadata(self):
        metadata = self.valid_metadata()
        self.assertIs(validate_deterministic_metadata(metadata), metadata)

    def test_validator_rejects_missing_metadata(self):
        metadata = self.valid_metadata()
        del metadata["kbuild_build_host"]
        with self.assertRaisesRegex(ValueError, "missing: kbuild_build_host"):
            validate_deterministic_metadata(metadata)

    def test_validator_rejects_epoch_timestamp_mismatch(self):
        metadata = self.valid_metadata()
        metadata["kbuild_build_timestamp"] = "2026-12-24T00:00:00Z"
        with self.assertRaisesRegex(ValueError, "does not correspond"):
            validate_deterministic_metadata(metadata)

    def test_validator_rejects_nonclean_or_wrong_version(self):
        metadata = self.valid_metadata()
        metadata["output_directory_clean"] = False
        with self.assertRaisesRegex(ValueError, "not verified clean"):
            validate_deterministic_metadata(metadata)
        metadata = self.valid_metadata()
        metadata["kbuild_build_version"] = 2
        with self.assertRaisesRegex(ValueError, "clean-build value 1"):
            validate_deterministic_metadata(metadata)
        metadata["kbuild_build_version"] = 1.0
        with self.assertRaisesRegex(ValueError, "clean-build value 1"):
            validate_deterministic_metadata(metadata)

if __name__ == "__main__":
    unittest.main()
