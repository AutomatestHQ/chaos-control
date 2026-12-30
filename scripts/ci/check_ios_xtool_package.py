#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Fast Linux structural & Caliber v2.1 CI gate for ios-app/ xtool SwiftPM package (#372)."""

from __future__ import annotations

import argparse
import plistlib
import re
import struct
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from core import version_resolver  # noqa: E402

_XCODE_MACRO_RE = re.compile(r"\$\([^)]+\)")
_FORBIDDEN_HEX_BLUE = "0055" + "96"
_FORBIDDEN_PROD_STRINGS = (
    "dial" + "kit",
    "__caliber_" + "tuner__",
    "impeccable." + "style",
)


def _walk_plist_strings(obj: object, prefix: str = "") -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    if isinstance(obj, str):
        out.append((prefix or "<root>", obj))
    elif isinstance(obj, dict):
        for k, v in obj.items():
            out.extend(_walk_plist_strings(v, f"{prefix}.{k}" if prefix else str(k)))
    elif isinstance(obj, list):
        for i, item in enumerate(obj):
            out.extend(_walk_plist_strings(item, f"{prefix}[{i}]"))
    return out


def _parse_simple_yaml_kv(text: str) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line or ":" not in line:
            continue
        key, val = line.split(":", 1)
        parsed[key.strip()] = val.strip().strip('"').strip("'")
    return parsed


def audit_ios_xtool_package(repo_root: Path) -> list[str]:
    errors: list[str] = []
    ios_dir = repo_root / "ios-app"
    if not ios_dir.is_dir():
        return [f"Missing ios-app/ directory at {ios_dir}"]

    # 1. Validate xtool.yml
    xtool_yml = ios_dir / "xtool.yml"
    if not xtool_yml.is_file():
        errors.append("Missing ios-app/xtool.yml")
        kv: dict[str, str] = {}
    else:
        kv = _parse_simple_yaml_kv(xtool_yml.read_text(encoding="utf-8"))
        if kv.get("version") != "1":
            errors.append(f"ios-app/xtool.yml must set version: 1 (got {kv.get('version')!r})")
        if kv.get("bundleID") != "org.automatest.chaoscontrol":
            errors.append(
                f"ios-app/xtool.yml must set bundleID: org.automatest.chaoscontrol (got {kv.get('bundleID')!r})"
            )
        if kv.get("product") != "ChaosControlApp":
            errors.append(f"ios-app/xtool.yml must set product: ChaosControlApp (got {kv.get('product')!r})")
        if kv.get("infoPath") != "Support/Info.xtool.plist":
            errors.append(
                f"ios-app/xtool.yml must set infoPath: Support/Info.xtool.plist (got {kv.get('infoPath')!r})"
            )
        icon_rel = kv.get("iconPath", "")
        if icon_rel != "Support/AppIcon.png":
            errors.append(f"ios-app/xtool.yml must set iconPath: Support/AppIcon.png (got {icon_rel!r})")
        icon_path = ios_dir / (icon_rel or "Support/AppIcon.png")
        if not icon_path.is_file():
            errors.append(f"Missing icon file referenced by xtool.yml: {icon_path}")
        else:
            raw_icon = icon_path.read_bytes()
            if len(raw_icon) < 24 or raw_icon[:8] != b"\x89PNG\r\n\x1a\n":
                errors.append(f"{icon_path} is not a valid PNG image")
            else:
                w, h = struct.unpack(">II", raw_icon[16:24])
                if w < 120 or h < 120 or w != h:
                    errors.append(f"{icon_path} must be a square >=120x120 PNG (got {w}x{h})")

    # 2. Validate Package.swift
    pkg_swift = ios_dir / "Package.swift"
    if not pkg_swift.is_file():
        errors.append("Missing ios-app/Package.swift")
    else:
        pkg_text = pkg_swift.read_text(encoding="utf-8")
        if not pkg_text.lstrip().startswith("// swift-tools-version: 6.0"):
            errors.append("ios-app/Package.swift must declare `// swift-tools-version: 6.0`")
        if ".iOS(.v17)" not in pkg_text:
            errors.append("ios-app/Package.swift must target .iOS(.v17)")
        if ".executable(" in pkg_text:
            errors.append("ios-app/Package.swift must NOT expose .executable(...) products (xtool requires automatic .library)")
        app_lib_re = re.compile(
            r'\.library\s*\(\s*name\s*:\s*"ChaosControlApp"\s*,\s*targets\s*:\s*\[\s*"ChaosControlApp"\s*\]\s*\)',
            re.S,
        )
        if not app_lib_re.search(pkg_text):
            errors.append(
                'ios-app/Package.swift must expose automatic .library(name: "ChaosControlApp", targets: ["ChaosControlApp"])'
            )
        if 'name: "ChaosControlCore"' not in pkg_text:
            errors.append('ios-app/Package.swift must define ChaosControlCore library/target')
        if 'name: "ChaosControlCoreTests"' not in pkg_text or ".testTarget(" not in pkg_text:
            errors.append('ios-app/Package.swift must define .testTarget(name: "ChaosControlCoreTests", ...)')

    # 3. Validate Support/Info.xtool.plist
    plist_path = ios_dir / "Support" / "Info.xtool.plist"
    if not plist_path.is_file():
        errors.append("Missing ios-app/Support/Info.xtool.plist")
    else:
        try:
            plist_data = plistlib.loads(plist_path.read_bytes())
        except Exception as exc:
            errors.append(f"Invalid XML plist {plist_path}: {exc}")
            plist_data = None
        if isinstance(plist_data, dict):
            for key_path, val in _walk_plist_strings(plist_data):
                if _XCODE_MACRO_RE.search(val):
                    errors.append(f"ios-app/Support/Info.xtool.plist {key_path} contains Xcode macro: {val!r}")
            if "CFBundleExecutable" in plist_data:
                errors.append("ios-app/Support/Info.xtool.plist must omit CFBundleExecutable (auto-populated by xtool)")
            if plist_data.get("DTPlatformName") != "iphoneos":
                errors.append(
                    f"ios-app/Support/Info.xtool.plist must set DTPlatformName=iphoneos (got {plist_data.get('DTPlatformName')!r})"
                )
            if plist_data.get("CFBundleDisplayName") != "Chaos Control":
                errors.append("ios-app/Support/Info.xtool.plist must set CFBundleDisplayName='Chaos Control'")
            if plist_data.get("CFBundleIdentifier") != "org.automatest.chaoscontrol":
                errors.append("ios-app/Support/Info.xtool.plist must set CFBundleIdentifier='org.automatest.chaoscontrol'")
            if plist_data.get("CADisableMinimumFrameDurationOnPhone") is not True:
                errors.append("ios-app/Support/Info.xtool.plist must enable CADisableMinimumFrameDurationOnPhone=true")
            ats = plist_data.get("NSAppTransportSecurity")
            if not isinstance(ats, dict) or ats.get("NSAllowsArbitraryLoads") is not False:
                errors.append("ios-app/Support/Info.xtool.plist must set NSAppTransportSecurity.NSAllowsArbitraryLoads=false")
            if not isinstance(plist_data.get("NSCameraUsageDescription"), str) or not plist_data["NSCameraUsageDescription"].strip():
                errors.append("ios-app/Support/Info.xtool.plist must set non-empty NSCameraUsageDescription")
            short_ver = plist_data.get("CFBundleShortVersionString")
            bundle_ver = plist_data.get("CFBundleVersion")
            if not isinstance(short_ver, str) or not version_resolver.COMMIT_VERSION_RE.fullmatch(short_ver):
                errors.append(f"CFBundleShortVersionString must be concrete CalVer 4.<YYYYMMDD>.<INDEX>, got {short_ver!r}")
            else:
                try:
                    expected_vc = str(version_resolver.version_to_android_code(short_ver))
                    if str(bundle_ver) != expected_vc:
                        errors.append(
                            f"CFBundleVersion {bundle_ver!r} does not match invertible CalVer code {expected_vc!r} for {short_ver!r}"
                        )
                except ValueError as exc:
                    errors.append(f"Invalid CalVer in Info.xtool.plist: {exc}")

    # 4. Validate Swift sources, @main App entrypoint, Caliber v2.1 tokens, and Single-Approval Law
    app_swift = ios_dir / "Sources" / "ChaosControlApp" / "ChaosControlApp.swift"
    tokens_swift = ios_dir / "Sources" / "ChaosControlCore" / "CaliberDesignTokens.swift"
    contracts_swift = ios_dir / "Sources" / "ChaosControlCore" / "ChaosControlContracts.swift"
    ext_contracts_swift = ios_dir / "Sources" / "ChaosControlCore" / "ChaosAppleExtensionContracts.swift"
    tests_swift = ios_dir / "Tests" / "ChaosControlCoreTests" / "ChaosControlCoreTests.swift"
    ext_tests_swift = ios_dir / "Tests" / "ChaosControlCoreTests" / "ChaosAppleExtensionContractsTests.swift"

    for req_file in (app_swift, tokens_swift, contracts_swift, ext_contracts_swift, tests_swift, ext_tests_swift):
        if not req_file.is_file():
            errors.append(f"Missing required Swift file: {req_file.relative_to(repo_root)}")

    if app_swift.is_file():
        app_txt = app_swift.read_text(encoding="utf-8")
        if "@main" not in app_txt or "struct ChaosControlApp: App" not in app_txt:
            errors.append("ChaosControlApp.swift must declare `@main ... struct ChaosControlApp: App`")
        if "Open Chaos Terminal" in app_txt or "openURL" in app_txt:
            errors.append("ChaosControlApp.swift must NOT include ChaosTerminal launcher button (#381 boundary)")
        for ui_tok in ('Text("✕")', "Advanced ▸", "iosFittsMinPt", "accessibilityReduceMotion"):
            if ui_tok not in app_txt:
                errors.append(f"ChaosControlApp.swift missing Caliber v2.1 UI parity token: {ui_tok}")

    if ext_contracts_swift.is_file():
        ext_txt = ext_contracts_swift.read_text(encoding="utf-8")
        for ext_tok in (
            "ChaosBroadcastUploadExt",
            "ChaosLiveActivityExt",
            "hardJetsamBytes",
            "safeWorkingCeilingBytes",
            "maxPayloadBytes",
            "USER_TAKEOVER_EPOCH_REVOKED",
        ):
            if ext_tok not in ext_txt:
                errors.append(f"ChaosAppleExtensionContracts.swift missing required contract token: {ext_tok}")

    if tokens_swift.is_file():
        tok_txt = tokens_swift.read_text(encoding="utf-8")
        for required_tok in (
            '"Chaos Control"',
            "0x0F172A",
            "0x162033",
            "0x64748B",
            "0xFFFFFF",
            "0xC4162A",
            "0xE11D48",
            "iosFittsMinPt: Double = 48.0",
            "maxPrimaryCTAs: Int = 1",
            "productionTunerEnabled: Bool = false",
        ):
            if required_tok not in tok_txt:
                errors.append(f"CaliberDesignTokens.swift missing required Caliber v2.1 token: {required_tok}")

    if contracts_swift.is_file():
        c_txt = contracts_swift.read_text(encoding="utf-8")
        for required_law in (
            "maxApprovals: Int = 1",
            "midRunApprovalsAllowed: Int = 0",
            "postRunApprovalsAllowed: Int = 0",
            "chaosterm://local",
        ):
            if required_law not in c_txt:
                errors.append(f"ChaosControlContracts.swift missing required invariant: {required_law}")

    rfc1918_re = re.compile(r"\b(?:192\.168\.\d+\.\d+|10\.\d+\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+)\b")
    for swift_file in sorted(ios_dir.rglob("*.swift")):
        txt = swift_file.read_text(encoding="utf-8")
        low = txt.lower()
        rel = swift_file.relative_to(repo_root)
        if _FORBIDDEN_HEX_BLUE.lower() in low:
            errors.append(f"Caliber v2.1 violation: forbidden legacy blue hex in {rel}")
        if swift_file.parent.name != "ChaosControlCoreTests" and rfc1918_re.search(txt):
            errors.append(f"RFC 1918 placeholder forbidden in {rel}")
        for bad in _FORBIDDEN_PROD_STRINGS:
            if bad in low:
                errors.append(f"Caliber v2.1 violation: forbidden prod string {bad!r} in {rel}")

    return errors


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Chaos Control ios-app/ xtool structural & Caliber v2.1 gate")
    ap.add_argument("--repo-root", type=Path, default=REPO_ROOT)
    args = ap.parse_args(argv)
    errs = audit_ios_xtool_package(args.repo_root.resolve())
    if errs:
        for e in errs:
            print(f"[FAIL] {e}", file=sys.stderr)
        return 1
    print("[PASS] ios-app/ xtool SwiftPM structure, Info.xtool.plist (DTPlatformName=iphoneos, zero macros, CalVer), and Caliber v2.1 verified.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
