#!/usr/bin/env python3
"""Shared deterministic metadata rules for the ECLIPSE Linux build."""

from __future__ import annotations

import datetime
import sys

BUILD_USER = "eclipse-builder"
BUILD_HOST = "eclipse-r8q"
BUILD_VERSION = 1
TIMEZONE = "UTC"
LOCALE = "C"
TIMESTAMP_DERIVATION = "git-show-committer-epoch:%ct"


def timestamp_for_epoch(epoch: int) -> str:
    """Return the canonical Kbuild/gen_init_cpio timestamp for an epoch."""
    if isinstance(epoch, bool) or not isinstance(epoch, int) or not 0 <= epoch <= 0xFFFFFFFF:
        raise ValueError("source commit timestamp must fit the 32-bit cpio mtime field")
    value = datetime.datetime.fromtimestamp(epoch, datetime.timezone.utc)
    return value.strftime("%Y-%m-%dT%H:%M:%SZ")


def validate_deterministic_metadata(value: object) -> dict:
    """Validate required deterministic fields and return the original object."""
    if not isinstance(value, dict):
        raise ValueError("deterministic_build must be a JSON object")

    required = (
        "kbuild_build_user", "kbuild_build_host", "kbuild_build_timestamp",
        "kbuild_build_version", "source_date_epoch", "source_commit_timestamp_epoch",
        "source_commit_timestamp_derivation", "kernelrelease", "output_directory_clean",
        "tz", "lc_all",
    )
    missing = [field for field in required if field not in value]
    if missing:
        raise ValueError("deterministic_build is missing: " + ", ".join(missing))

    if value["kbuild_build_user"] != BUILD_USER:
        raise ValueError("kbuild_build_user does not match the deterministic value")
    if value["kbuild_build_host"] != BUILD_HOST:
        raise ValueError("kbuild_build_host does not match the deterministic value")
    if (isinstance(value["kbuild_build_version"], bool)
            or not isinstance(value["kbuild_build_version"], int)
            or value["kbuild_build_version"] != BUILD_VERSION):
        raise ValueError("kbuild_build_version must be the clean-build value 1")
    if value["tz"] != TIMEZONE or value["lc_all"] != LOCALE:
        raise ValueError("timezone/locale do not match the deterministic values UTC/C")
    if value["output_directory_clean"] is not True:
        raise ValueError("build output directory was not verified clean")
    if value["source_commit_timestamp_derivation"] != TIMESTAMP_DERIVATION:
        raise ValueError("source commit timestamp derivation is missing or inconsistent")

    epoch = value["source_date_epoch"]
    commit_epoch = value["source_commit_timestamp_epoch"]
    for field, item in (("source_date_epoch", epoch),
                        ("source_commit_timestamp_epoch", commit_epoch)):
        if isinstance(item, bool) or not isinstance(item, int):
            raise ValueError(f"{field} must be an integer")
        # timestamp_for_epoch enforces the cpio field's supported range.
        timestamp_for_epoch(item)
    if epoch != commit_epoch:
        raise ValueError("SOURCE_DATE_EPOCH differs from the pinned source commit timestamp")

    expected_timestamp = timestamp_for_epoch(epoch)
    if value["kbuild_build_timestamp"] != expected_timestamp:
        raise ValueError("KBUILD_BUILD_TIMESTAMP does not correspond to SOURCE_DATE_EPOCH")
    kernelrelease = value["kernelrelease"]
    if not isinstance(kernelrelease, str) or not kernelrelease.strip() or any(ch.isspace() for ch in kernelrelease):
        raise ValueError("kernelrelease must be a non-empty single token")
    return value


def main(argv: list[str]) -> int:
    if len(argv) != 2 or argv[0] != "timestamp":
        print("usage: deterministic_build_metadata.py timestamp <source-commit-epoch>", file=sys.stderr)
        return 2
    try:
        epoch = int(argv[1], 10)
        print(timestamp_for_epoch(epoch))
    except (ValueError, OverflowError) as error:
        print(f"invalid source commit epoch: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
