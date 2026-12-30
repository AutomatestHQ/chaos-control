#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""CLI wrapper for ChaosControl commit-derived CalVer versioning."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import plistlib
import re
import sys
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from core import safe_fs, version_resolver  # noqa: E402
from core.version import APP_VERSION_CODE  # noqa: E402

_XCODE_MACRO_RE = re.compile(r"\$\([^)]+\)")


def _assert_no_plist_macros(obj: Any, path_prefix: str = "") -> None:
    if isinstance(obj, str):
        if _XCODE_MACRO_RE.search(obj):
            raise ValueError(f"Info.plist key {path_prefix or '<root>'} contains forbidden Xcode macro: {obj!r}")
    elif isinstance(obj, dict):
        for k, v in obj.items():
            _assert_no_plist_macros(v, f"{path_prefix}.{k}" if path_prefix else str(k))
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            _assert_no_plist_macros(item, f"{path_prefix}[{idx}]")


def stamp_ios_info_plist(
    plist_path: Path,
    *,
    version: str | None = None,
    repo_root: Path = REPO_ROOT,
) -> dict[str, Any]:
    """Deterministically stamp CalVer CFBundleShortVersionString and invertible CFBundleVersion into Info.xtool.plist."""
    if safe_fs.is_link_or_junction(plist_path):
        raise ValueError(f"Refusing symlink iOS plist path: {plist_path}")
    raw = safe_fs.read_regular_file(plist_path, limit=262_144)
    if raw is None:
        raise ValueError(f"Unreadable, oversized, or non-regular iOS plist: {plist_path}")
    plist_data = plistlib.loads(raw)
    if not isinstance(plist_data, dict):
        raise ValueError(f"iOS plist root must be a dict: {plist_path}")
    if "CFBundleExecutable" in plist_data:
        raise ValueError("Info.xtool.plist must omit CFBundleExecutable (auto-populated by xtool)")
    if plist_data.get("DTPlatformName") != "iphoneos":
        raise ValueError(
            f"Info.xtool.plist must declare DTPlatformName='iphoneos', got {plist_data.get('DTPlatformName')!r}"
        )
    if version is not None:
        clean_ver = version.strip().removeprefix("v")
        if not version_resolver.COMMIT_VERSION_RE.fullmatch(clean_ver):
            raise ValueError(f"Invalid CalVer version {version!r}; expected [v]<MAJOR>.<YYYYMMDD>.<INDEX>")
        version_resolver.parse_commit_version(clean_ver)
        vc = version_resolver.version_to_android_code(clean_ver)
    else:
        meta = version_resolver.derive_from_git(repo_root.resolve())
        clean_ver = str(meta["version"])
        vc = int(meta["android_version_code"])

    plist_data["CFBundleShortVersionString"] = clean_ver
    plist_data["CFBundleVersion"] = str(vc)
    _assert_no_plist_macros(plist_data)
    encoded = plistlib.dumps(plist_data, fmt=plistlib.FMT_XML, sort_keys=True)
    safe_fs.atomic_write_regular_file(plist_path, encoded, mode=0o644)
    return {
        "plist_path": str(plist_path),
        "version": clean_ver,
        "cf_bundle_short_version_string": clean_ver,
        "cf_bundle_version": str(vc),
        "dt_platform_name": plist_data["DTPlatformName"],
    }


def verify_release_meta_file(path: Path) -> dict[str, Any]:
    """Read RELEASE_META.json safely (O_NOFOLLOW) and verify CalVer <-> versionCode bijection."""
    data = version_resolver._read_regular_json_nofollow(path)
    if data is None:
        raise ValueError(f"Unreadable, oversized, or non-regular RELEASE_META.json: {path}")
    ver = data.get("version")
    if not isinstance(ver, str) or ver != ver.strip() or ver.startswith("v"):
        raise ValueError(f"RELEASE_META.json 'version' must be canonical <MAJOR>.<YYYYMMDD>.<INDEX>, got {ver!r}")
    version_resolver.parse_commit_version(ver)
    vc = data.get("android_version_code")
    if isinstance(vc, bool) or not isinstance(vc, int):
        raise ValueError(f"RELEASE_META.json 'android_version_code' must be int, got {vc!r}")
    expected_vc = version_resolver.version_to_android_code(ver)
    if vc != expected_vc:
        raise ValueError(f"versionCode mismatch for {ver}: {vc} != {expected_vc}")
    if version_resolver.android_code_to_version(vc) != ver:
        raise ValueError(f"bijection failed for {ver} <-> {vc}")
    tag = data.get("release_tag")
    if not isinstance(tag, str) or tag != f"v{ver}":
        raise ValueError(f"release_tag missing or mismatch for {ver}: {tag!r}")
    sha = data.get("commit_sha")
    if not isinstance(sha, str) or not version_resolver.COMMIT_SHA_RE.fullmatch(sha):
        raise ValueError(f"Missing or invalid canonical commit_sha in RELEASE_META.json: {sha!r}")
    schema_ver = data.get("schema_version")
    if isinstance(schema_ver, bool) or schema_ver != 1:
        raise ValueError(f"Invalid or missing schema_version in RELEASE_META.json: {schema_ver!r}")
    return data


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="ChaosControl commit-derived CalVer helper.")
    p.add_argument("--repo-root", type=Path, default=REPO_ROOT)
    p.add_argument("--version", type=str, default=None, help="Explicit CalVer override for --stamp-ios-plist")
    mode = p.add_mutually_exclusive_group(required=True)
    mode.add_argument("--derive-from-git", action="store_true")
    mode.add_argument("--write-release-meta", type=Path)
    mode.add_argument("--verify-release-meta", type=Path)
    mode.add_argument("--stamp-ios-plist", type=Path)
    mode.add_argument("--to-version-code", type=str)
    mode.add_argument("--from-version-code", type=int)
    mode.add_argument("--check", action="store_true")
    args = p.parse_args(argv)
    try:
        if args.derive_from_git:
            res: Any = version_resolver.derive_from_git(args.repo_root.resolve())
        elif args.check:
            meta = version_resolver.derive_from_git(args.repo_root.resolve())
            vc = int(meta["android_version_code"])
            if vc <= APP_VERSION_CODE:
                raise ValueError(
                    f"Derived Android versionCode {vc} is not greater than fallback {APP_VERSION_CODE}."
                )
            if version_resolver.android_code_to_version(vc) != meta["version"]:
                raise ValueError(f"Bijection check failed for {meta['version']} <-> {vc}")
            res = meta
        elif args.write_release_meta is not None:
            if safe_fs.is_link_or_junction(args.write_release_meta):
                raise ValueError(f"Refusing symlink output path: {args.write_release_meta}")
            meta = version_resolver.derive_from_git(args.repo_root.resolve())
            payload = (json.dumps(meta, indent=2, sort_keys=True) + "\n").encode("utf-8")
            safe_fs.atomic_write_regular_file(args.write_release_meta, payload, mode=0o644)
            res = meta
        elif args.verify_release_meta is not None:
            res = verify_release_meta_file(args.verify_release_meta)
        elif args.stamp_ios_plist is not None:
            res = stamp_ios_info_plist(
                args.stamp_ios_plist,
                version=args.version,
                repo_root=args.repo_root.resolve(),
            )
        elif args.to_version_code is not None:
            res = {
                "version": args.to_version_code,
                "android_version_code": version_resolver.version_to_android_code(args.to_version_code),
            }
        else:
            res = {
                "android_version_code": args.from_version_code,
                "version": version_resolver.android_code_to_version(args.from_version_code),
            }
    except Exception as exc:
        print(f"[cc-version] ERROR: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(res, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
