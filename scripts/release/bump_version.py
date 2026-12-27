#!/usr/bin/env python3
"""Monotonic release version checker & bumper for ChaosControl.

Single source of truth:
  - core/version.py: APP_VERSION (SemVer MAJOR.MINOR.PATCH), APP_VERSION_CODE (int),
    and RELEASE_HISTORY (strictly ascending tuple of prior (version, code) pairs).
  - android-app/src/main/AndroidManifest.xml: android:versionName & android:versionCode.
"""

from __future__ import annotations

import argparse
import ast
import json
from pathlib import Path
import re
import subprocess
import sys
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
SEMVER_RE = re.compile(r"^(\d+)\.(\d+)\.(\d+)$")
CALVER_TAG_RE = re.compile(r"^[1-9]\d*\.\d{8}\.(?:0|[1-9]\d*)$")
MANIFEST_VN_RE = re.compile(r'(android:versionName\s*=\s*")([^"]+)(")')
MANIFEST_VC_RE = re.compile(r'(android:versionCode\s*=\s*")([^"]+)(")')
STALE_CC_VER_RE = re.compile(r"""["']version["']\s*:\s*["']3\.2(?:\.0)?["']""")
STALE_SL_VER_RE = re.compile(r"""version\s*:\s*str\s*=\s*["']4\.0\.0["']""")
MIN_TRACKED_TAG = (3, 2, 0)


def _is_calver_version(raw: str) -> bool:
    if not isinstance(raw, str) or not CALVER_TAG_RE.fullmatch(raw):
        return False
    _, date_part, idx_part = raw.split(".")
    if int(idx_part) > 999:
        return False
    try:
        from datetime import datetime

        datetime.strptime(date_part, "%Y%m%d")
        return True
    except ValueError:
        return False


def parse_semver(value: str) -> tuple[int, int, int]:
    """Parse strict MAJOR.MINOR.PATCH SemVer string into a 3-tuple of ints."""
    if not isinstance(value, str):
        raise ValueError(f"SemVer must be a string, got {type(value).__name__}")
    m = SEMVER_RE.match(value.strip())
    if not m:
        raise ValueError(f"Invalid SemVer (expected MAJOR.MINOR.PATCH): {value!r}")
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)))


def _atomic_write(path: Path, content: str) -> None:
    try:
        if str(REPO_ROOT) not in sys.path:
            sys.path.insert(0, str(REPO_ROOT))
        from core.safe_fs import atomic_write_regular_file

        atomic_write_regular_file(path, content.encode("utf-8"))
        return
    except Exception:
        pass
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(content, encoding="utf-8")
    tmp.replace(path)


def read_version_state(root: Path | None = None) -> dict[str, Any]:
    """Read APP_VERSION, APP_VERSION_CODE, and RELEASE_HISTORY via AST from core/version.py."""
    base = Path(root) if root is not None else REPO_ROOT
    version_file = base / "core" / "version.py"
    if not version_file.is_file():
        raise FileNotFoundError(f"Missing version file: {version_file}")
    tree = ast.parse(version_file.read_text(encoding="utf-8"), filename=str(version_file))
    values: dict[str, Any] = {}
    for node in tree.body:
        target_name: str | None = None
        value_node = None
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            target_name = node.targets[0].id
            value_node = node.value
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.value is not None:
            target_name = node.target.id
            value_node = node.value
        if target_name in ("APP_VERSION", "APP_VERSION_CODE", "RELEASE_HISTORY") and value_node is not None:
            values[target_name] = ast.literal_eval(value_node)
    if "APP_VERSION" not in values or "APP_VERSION_CODE" not in values:
        raise ValueError("core/version.py must define literal APP_VERSION and APP_VERSION_CODE")
    return {
        "app_version": values["APP_VERSION"],
        "app_version_code": values["APP_VERSION_CODE"],
        "release_history": tuple(values.get("RELEASE_HISTORY", ())),
    }


def _git_version_tags(root: Path) -> list[str]:
    if not (root / ".git").exists():
        return []
    proc = subprocess.run(
        ["git", "tag", "-l", "v[0-9]*"],
        cwd=str(root),
        text=True,
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        return []
    return [line.strip() for line in proc.stdout.splitlines() if line.strip()]


def _git_tag_exists(root: Path, tag: str) -> bool:
    if not (root / ".git").exists():
        return False
    proc = subprocess.run(
        ["git", "rev-parse", "-q", "--verify", f"refs/tags/{tag}"],
        cwd=str(root),
        text=True,
        capture_output=True,
        check=False,
    )
    return proc.returncode == 0


def check_version_parity(
    root: Path | None = None,
    *,
    require_unreleased: bool = False,
    check_git_tags: bool = True,
) -> list[str]:
    """Return a list of version/parity violations (empty list means healthy)."""
    base = Path(root) if root is not None else REPO_ROOT
    errors: list[str] = []
    try:
        state = read_version_state(base)
    except Exception as exc:
        return [f"Failed to read core/version.py: {exc}"]

    app_version = state["app_version"]
    app_version_code = state["app_version_code"]
    history = state["release_history"]

    cur_semver: tuple[int, int, int] | None = None
    try:
        cur_semver = parse_semver(app_version)
    except ValueError as exc:
        errors.append(str(exc))

    if not isinstance(app_version_code, int) or isinstance(app_version_code, bool):
        errors.append(f"APP_VERSION_CODE must be an int, got {type(app_version_code).__name__}")

    # Manifest parity
    manifest_path = base / "android-app" / "src" / "main" / "AndroidManifest.xml"
    if manifest_path.is_file():
        m_text = manifest_path.read_text(encoding="utf-8")
        m_vn = MANIFEST_VN_RE.search(m_text)
        m_vc = MANIFEST_VC_RE.search(m_text)
        if not m_vn:
            errors.append("AndroidManifest.xml missing android:versionName")
        elif m_vn.group(2) != app_version:
            errors.append(
                f"AndroidManifest.xml versionName {m_vn.group(2)!r} != APP_VERSION {app_version!r}"
            )
        if not m_vc:
            errors.append("AndroidManifest.xml missing android:versionCode")
        else:
            try:
                if int(m_vc.group(2)) != app_version_code:
                    errors.append(
                        f"AndroidManifest.xml versionCode {m_vc.group(2)!r} != APP_VERSION_CODE {app_version_code!r}"
                    )
            except ValueError:
                errors.append(f"AndroidManifest.xml versionCode is not an int: {m_vc.group(2)!r}")

    # RELEASE_HISTORY monotonic validation
    if not history:
        errors.append("RELEASE_HISTORY in core/version.py must be non-empty")
    else:
        prev_sv: tuple[int, int, int] | None = None
        prev_code: int | None = None
        for idx, entry in enumerate(history):
            if not (isinstance(entry, tuple) and len(entry) == 2):
                errors.append(f"RELEASE_HISTORY[{idx}] must be a (version, code) 2-tuple")
                continue
            ev, ec = entry
            try:
                esv = parse_semver(ev)
            except ValueError as exc:
                errors.append(f"RELEASE_HISTORY[{idx}]: {exc}")
                continue
            if not isinstance(ec, int) or isinstance(ec, bool):
                errors.append(f"RELEASE_HISTORY[{idx}] versionCode must be int, got {ec!r}")
                continue
            if prev_sv is not None and esv <= prev_sv:
                errors.append(f"RELEASE_HISTORY SemVer not strictly ascending at index {idx}: {ev} <= {prev_sv}")
            if prev_code is not None and ec <= prev_code:
                errors.append(f"RELEASE_HISTORY versionCode not strictly ascending at index {idx}: {ec} <= {prev_code}")
            prev_sv = esv
            prev_code = ec

        if cur_semver is not None and prev_sv is not None and cur_semver <= prev_sv:
            errors.append(
                f"APP_VERSION {app_version!r} must be strictly greater than RELEASE_HISTORY[-1] {prev_sv}"
            )
        if (
            isinstance(app_version_code, int)
            and not isinstance(app_version_code, bool)
            and prev_code is not None
            and app_version_code <= prev_code
        ):
            errors.append(
                f"APP_VERSION_CODE {app_version_code} must be strictly greater than RELEASE_HISTORY[-1] {prev_code}"
            )

    # Git tag checks
    if check_git_tags and (base / ".git").exists() and cur_semver is not None:
        tags = _git_version_tags(base)
        parsed_tags: list[tuple[str, tuple[int, int, int]]] = []
        for t in tags:
            raw = t[1:] if t.startswith("v") else t
            if _is_calver_version(raw):
                continue
            try:
                parsed_tags.append((t, parse_semver(raw)))
            except ValueError:
                continue
        if parsed_tags:
            max_sv = max(sv for _, sv in parsed_tags)
            if cur_semver < max_sv:
                errors.append(f"APP_VERSION {app_version!r} is behind highest git tag {max_sv}")
            if history:
                try:
                    last_hist_sv = parse_semver(history[-1][0])
                except Exception:
                    last_hist_sv = None
                if last_hist_sv is not None:
                    for tag_name, sv in parsed_tags:
                        if sv >= MIN_TRACKED_TAG and tag_name != f"v{app_version}" and sv > last_hist_sv:
                            errors.append(
                                f"Git tag {tag_name} (> {history[-1][0]}) is missing from RELEASE_HISTORY"
                            )

    if require_unreleased and isinstance(app_version, str):
        tag_name = f"v{app_version}"
        if _git_tag_exists(base, tag_name):
            errors.append(f"Tag {tag_name} already exists; bump APP_VERSION before releasing")

    # Stale hardcoded version drift guards
    cc_py = base / "scripts" / "chaos_control.py"
    if cc_py.is_file():
        cc_text = cc_py.read_text(encoding="utf-8")
        if STALE_CC_VER_RE.search(cc_text):
            errors.append('scripts/chaos_control.py contains stale hardcoded "version": "3.2"')

    sl_py = base / "core" / "session_lock.py"
    if sl_py.is_file():
        sl_text = sl_py.read_text(encoding="utf-8")
        if STALE_SL_VER_RE.search(sl_text):
            errors.append('core/session_lock.py contains stale hardcoded version: str = "4.0.0"')

    return errors


def _format_version_py(
    existing: str,
    new_version: str,
    new_code: int,
    new_history: tuple[tuple[str, int], ...],
) -> str:
    hist_items = ",\n    ".join(f'("{v}", {c})' for v, c in new_history)
    hist_literal = (
        f"RELEASE_HISTORY: tuple[tuple[str, int], ...] = (\n"
        f"    {hist_items},\n"
        f")"
    )

    text = re.sub(
        r'^APP_VERSION(?:\s*:\s*str)?\s*=\s*"[^"]+"',
        f'APP_VERSION = "{new_version}"',
        existing,
        count=1,
        flags=re.M,
    )
    text = re.sub(
        r"^APP_VERSION_CODE(?:\s*:\s*int)?\s*=\s*\d+",
        f"APP_VERSION_CODE = {new_code}",
        text,
        count=1,
        flags=re.M,
    )
    if re.search(r"^RELEASE_HISTORY\b", text, flags=re.M):
        text = re.sub(
            r"^RELEASE_HISTORY\b.*?\)\s*$",
            hist_literal,
            text,
            count=1,
            flags=re.M | re.S,
        )
    else:
        text = text.rstrip() + "\n\n" + hist_literal + "\n"
    if not text.endswith("\n"):
        text += "\n"
    return text


def _sync_companion_version_mentions(base: Path, old_v: str, old_c: int, next_v: str, next_c: int) -> None:
    """Keep Android fallback banner and bundled skill baseline labels in lockstep on bumps."""
    main_act = base / "android-app/src/main/java/org/automatest/chaoscontrol/MainActivity.java"
    if main_act.is_file():
        src = main_act.read_text(encoding="utf-8")
        updated = src.replace(
            f"ChaosControl Diagnostic Fallback (v{old_v}):",
            f"ChaosControl Diagnostic Fallback (v{next_v}):",
        )
        if updated != src:
            _atomic_write(main_act, updated)

    for rel in (
        "skills/chaos-control/SKILL.md",
        "skills/chaos-control/references/chaos-control-multidevice-v3.md",
    ):
        doc_path = base / rel
        if doc_path.is_file():
            src = doc_path.read_text(encoding="utf-8")
            updated = (
                src.replace(f'APP_VERSION="{old_v}"', f'APP_VERSION="{next_v}"')
                .replace(f"APP_VERSION_CODE={old_c}", f"APP_VERSION_CODE={next_c}")
                .replace(f"versionCode={old_c}", f"versionCode={next_c}")
                .replace(f"Android `v{old_v}`", f"Android `v{next_v}`")
                .replace(f"Android v{old_v} Primitives", f"Android v{next_v} Primitives")
                .replace(f"baseline: `{old_v}`", f"baseline: `{next_v}`")
            )
            if updated != src:
                _atomic_write(doc_path, updated)


def bump_release_version(
    root: Path | None = None,
    *,
    bump: str | None = None,
    set_version: str | None = None,
    version_code: int | None = None,
) -> dict[str, Any]:
    """Atomically bump APP_VERSION, APP_VERSION_CODE, RELEASE_HISTORY, and AndroidManifest.xml."""
    base = Path(root) if root is not None else REPO_ROOT
    state = read_version_state(base)
    cur_v = state["app_version"]
    cur_c = state["app_version_code"]
    cur_sv = parse_semver(cur_v)
    history = list(state["release_history"])

    max_sv = cur_sv
    for t in _git_version_tags(base):
        raw = t[1:] if t.startswith("v") else t
        if _is_calver_version(raw):
            continue
        try:
            sv = parse_semver(raw)
            if sv > max_sv:
                max_sv = sv
        except ValueError:
            continue

    if set_version is not None:
        next_sv = parse_semver(set_version)
        if next_sv <= max_sv:
            raise ValueError(f"New version {set_version} must be strictly greater than {max_sv}")
    elif bump in ("patch", "minor", "major"):
        maj, minor, patch = max_sv
        if bump == "patch":
            next_sv = (maj, minor, patch + 1)
        elif bump == "minor":
            next_sv = (maj, minor + 1, 0)
        else:
            next_sv = (maj + 1, 0, 0)
    else:
        raise ValueError("Provide either bump in {'patch','minor','major'} or set_version")

    next_v = f"{next_sv[0]}.{next_sv[1]}.{next_sv[2]}"
    next_c = version_code if version_code is not None else cur_c + 1
    if next_c <= cur_c:
        raise ValueError(f"New versionCode {next_c} must be strictly greater than {cur_c}")

    if not history or history[-1] != (cur_v, cur_c):
        history.append((cur_v, cur_c))

    version_path = base / "core" / "version.py"
    new_v_content = _format_version_py(version_path.read_text(encoding="utf-8"), next_v, next_c, tuple(history))
    _atomic_write(version_path, new_v_content)

    manifest_path = base / "android-app" / "src" / "main" / "AndroidManifest.xml"
    if manifest_path.is_file():
        m_text = manifest_path.read_text(encoding="utf-8")
        m_text = MANIFEST_VN_RE.sub(lambda m: f"{m.group(1)}{next_v}{m.group(3)}", m_text, count=1)
        m_text = MANIFEST_VC_RE.sub(lambda m: f"{m.group(1)}{next_c}{m.group(3)}", m_text, count=1)
        _atomic_write(manifest_path, m_text)

    _sync_companion_version_mentions(base, cur_v, cur_c, next_v, next_c)

    return {
        "previous_version": cur_v,
        "previous_version_code": cur_c,
        "app_version": next_v,
        "app_version_code": next_c,
        "release_history": [list(item) for item in history],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="ChaosControl monotonic version manager")
    parser.add_argument("--root", type=Path, default=REPO_ROOT)
    parser.add_argument("--check", action="store_true", help="Verify version parity and monotonicity")
    parser.add_argument(
        "--check-unreleased",
        action="store_true",
        help="Verify parity, monotonicity, and that tag v{APP_VERSION} does not exist",
    )
    parser.add_argument("--bump", choices=("patch", "minor", "major"), default=None)
    parser.add_argument("--set", dest="set_version", default=None)
    parser.add_argument("--version-code", type=int, default=None)
    parser.add_argument(
        "--derive-from-git",
        action="store_true",
        help="Derive ChaosEngine <MAJOR>.<YYYYMMDD>.<INDEX> version from git history",
    )
    parser.add_argument(
        "--write-release-meta",
        type=Path,
        default=None,
        help="Write derived RELEASE_META.json to path without dirtying tracked files",
    )
    parser.add_argument("--json", action="store_true", help="Emit JSON output")
    args = parser.parse_args(argv)

    if args.derive_from_git or args.write_release_meta is not None:
        if args.bump or args.set_version or args.version_code is not None or args.check or args.check_unreleased:
            parser.error(
                "--derive-from-git/--write-release-meta cannot be combined with --bump/--set/--version-code/--check/--check-unreleased"
            )
        if str(REPO_ROOT) not in sys.path:
            sys.path.insert(0, str(REPO_ROOT))
        from core import safe_fs, version_resolver  # noqa: PLC0415

        meta = version_resolver.derive_from_git(args.root.resolve())
        if args.write_release_meta is not None:
            if safe_fs.is_link_or_junction(args.write_release_meta):
                raise ValueError(f"Refusing symlink --write-release-meta path: {args.write_release_meta}")
            payload = (json.dumps(meta, indent=2, sort_keys=True) + "\n").encode("utf-8")
            safe_fs.atomic_write_regular_file(args.write_release_meta, payload, mode=0o644)
        print(json.dumps(meta, indent=2, sort_keys=True))
        return 0

    if args.bump or args.set_version:
        result = bump_release_version(
            args.root,
            bump=args.bump,
            set_version=args.set_version,
            version_code=args.version_code,
        )
        if args.json:
            print(json.dumps(result, sort_keys=True))
        else:
            print(
                f"Bumped {result['previous_version']} ({result['previous_version_code']}) -> "
                f"{result['app_version']} ({result['app_version_code']})"
            )
        return 0

    errors = check_version_parity(
        args.root,
        require_unreleased=bool(args.check_unreleased),
        check_git_tags=True,
    )
    state = read_version_state(args.root)
    if args.json:
        print(
            json.dumps(
                {
                    "ok": not errors,
                    "app_version": state["app_version"],
                    "app_version_code": state["app_version_code"],
                    "errors": errors,
                },
                sort_keys=True,
            )
        )
        return 1 if errors else 0
    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1
    print(f"OK: APP_VERSION={state['app_version']} APP_VERSION_CODE={state['app_version_code']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
