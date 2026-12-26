"""Zero-cloud vector motion export lease, symlink-safe dotLottie v2 / CWE-95 guard, and Android A11y settle budget.

Provenance: Clean-room ChaosControl v4.0.3 (versionCode=38, MAX_APPROVALS = 1) security guard
mitigating hosted Creator MCP 5-min OAuth popups, 15-min bearer URL leaks, dotLottie v2.0 ZIP-slip/bombs,
remote asset SSRF beacons, and airbnb/lottie-web#3048 ("x" $bm_rt) CWE-95 expression injection.
Zero copied upstream lines. Zero network imports.
"""
from __future__ import annotations

from dataclasses import dataclass
import io
import json
import math
import os
from pathlib import Path, PurePosixPath
import re
import stat
from typing import Any
import zipfile

APP_VERSION = "4.0.3"
APP_VERSION_CODE = 38
MAX_APPROVALS = 1
MID_RUN_APPROVALS_ALLOWED = 0
POST_RUN_APPROVALS_ALLOWED = 0

MAX_COMPRESSED_BYTES = 8 * 1024 * 1024
MAX_UNCOMPRESSED_BYTES = 32 * 1024 * 1024
MAX_COMPRESSION_RATIO = 25.0
MAX_ARCHIVE_ENTRIES = 128
MAX_JSON_NODES = 250_000

_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)

_POSIX_DOTLOTTIE_ENTRY_RE = re.compile(r"^[A-Za-z0-9._\- /]+$")
_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:")
_URL_KEYS = frozenset({"u", "p", "fpath", "href", "src", "url", "origin"})
_DANGEROUS_URL_RE = re.compile(
    r"^(?:(?:https?|ftp|file|wss?|javascript|vbscript|blob):|//|data:(?!image/(?:png|jpe?g|webp);base64,))",
    re.IGNORECASE,
)
_CTRL_OR_WS_RE = re.compile(r"[\x00-\x20\x7f]")
_CWE95_EXPR_RE = re.compile(
    r"(\$bm_rt|\beval\s*\(|\bFunction\s*\(|\bsetTimeout\s*\(|\bsetInterval\s*\("
    r"|\bfetch\s*\(|\bXMLHttpRequest\b|\bWebSocket\b|\bimport\s*\("
    r"|\blocation\s*[.=]|\bdocument\.(?:cookie|write|location|domain)\b"
    r"|\bglobalThis\b|\b__proto__\b|\bconstructor\s*\[)"
)
_ZIP_SYMLINK_MODE = 0o120000
_ZIP_FILE_TYPE_MASK = 0o170000


@dataclass(frozen=True)
class LocalVectorMotionExportLease:
    campaign_id: str
    approvals_requested: int = 1
    mid_run_prompts: int = 0
    post_run_prompts: int = 0
    mcp_endpoint: str = "local://offline-vector-compiler"
    run_expressions_disabled: bool = True

    def validate(self) -> None:
        if not isinstance(self.campaign_id, str) or not self.campaign_id.strip():
            raise PermissionError("INVALID_CAMPAIGN_ID")
        if type(self.approvals_requested) is not int:
            raise PermissionError("APPROVAL_BUDGET_EXCEEDED: MAX_APPROVALS = 1")
        if self.approvals_requested > MAX_APPROVALS or self.approvals_requested < 0:
            raise PermissionError("APPROVAL_BUDGET_EXCEEDED: MAX_APPROVALS = 1")
        if (
            type(self.mid_run_prompts) is not int
            or type(self.post_run_prompts) is not int
            or self.mid_run_prompts != MID_RUN_APPROVALS_ALLOWED
            or self.post_run_prompts != POST_RUN_APPROVALS_ALLOWED
        ):
            raise PermissionError("MID_OR_POST_RUN_APPROVAL_FORBIDDEN")
        if not isinstance(self.mcp_endpoint, str):
            raise PermissionError("HOSTED_CREATOR_MCP_OAUTH_POPUP_BLOCKED")
        ep = self.mcp_endpoint.strip().lower()
        if (
            not ep.startswith("local://")
            or "creator.mcp.lottiefiles.com" in ep
            or "mcp.lottiefiles.com" in ep
            or "lottiefiles.com" in ep
            or "@" in ep
            or "?" in ep
            or "#" in ep
            or ".." in ep
            or _CTRL_OR_WS_RE.search(ep)
        ):
            raise PermissionError("HOSTED_CREATOR_MCP_OAUTH_POPUP_BLOCKED")
        if self.run_expressions_disabled is not True:
            raise PermissionError("LOTTIE_RUN_EXPRESSIONS_MUST_BE_DISABLED")


def _read_regular_file_nofollow(path: Path, max_bytes: int) -> bytes:
    if type(max_bytes) is not int or max_bytes <= 0:
        raise ValueError("max_bytes must be a positive integer")
    flags = os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC
    fd = os.open(str(path), flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("NON_REGULAR_FILE_REJECTED")
        if st.st_size > max_bytes:
            raise ValueError("FILE_BYTE_CAP_EXCEEDED")
        chunks: list[bytes] = []
        remaining = max_bytes + 1
        while remaining > 0:
            buf = os.read(fd, min(65536, remaining))
            if not buf:
                break
            chunks.append(buf)
            remaining -= len(buf)
        data = b"".join(chunks)
        if len(data) > max_bytes:
            raise ValueError("FILE_BYTE_CAP_EXCEEDED")
        return data
    finally:
        os.close(fd)


def _is_unsafe_url(raw: str) -> bool:
    stripped = raw.strip()
    if not stripped:
        return False
    compact = _CTRL_OR_WS_RE.sub("", stripped)
    if _DANGEROUS_URL_RE.search(stripped) or _DANGEROUS_URL_RE.search(compact):
        return True
    if ".." in PurePosixPath(stripped.replace("\\", "/")).parts:
        return True
    return False


def _scan_lottie_json_tree(root: Any, findings: set[str]) -> None:
    stack: list[Any] = [root]
    visited = 0
    while stack:
        node = stack.pop()
        visited += 1
        if visited > MAX_JSON_NODES:
            findings.add("LOTTIE_JSON_COMPLEXITY_EXCEEDED")
            return
        if isinstance(node, dict):
            expr = node.get("x")
            if isinstance(expr, str) and expr.strip():
                findings.add("LOTTIE_CWE95_EXPRESSION_BLOCKED")
            for k, val in node.items():
                if isinstance(k, str) and k.lower() in _URL_KEYS and isinstance(val, str):
                    if _is_unsafe_url(val):
                        findings.add("LOTTIE_EXTERNAL_URL_SSRF_BLOCKED")
                stack.append(val)
        elif isinstance(node, list):
            stack.extend(node)
        elif isinstance(node, str) and _CWE95_EXPR_RE.search(node):
            findings.add("LOTTIE_CWE95_EXPRESSION_BLOCKED")


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"INVALID_JSON_CONSTANT:{token}")


def _is_unsafe_dotlottie_entry(name: str) -> bool:
    if not name or "\x00" in name or name != name.strip():
        return True
    if name.startswith("/") or "\\" in name or _WINDOWS_DRIVE_RE.match(name):
        return True
    if ".." in PurePosixPath(name).parts:
        return True
    return _POSIX_DOTLOTTIE_ENTRY_RE.match(name) is None


def _read_zip_entry_bounded(
    zf: zipfile.ZipFile,
    info: zipfile.ZipInfo,
    remaining_budget: int,
) -> tuple[bytes | None, str | None]:
    chunks: list[bytes] = []
    actual = 0
    cap = remaining_budget + 1
    with zf.open(info, "r") as stream:
        while actual < cap:
            buf = stream.read(min(65536, cap - actual))
            if not buf:
                break
            chunks.append(buf)
            actual += len(buf)
            if actual > remaining_budget:
                return None, "DOTLOTTIE_UNCOMPRESSED_CAP_EXCEEDED"
    comp_size = max(1, info.compress_size)
    if (actual / comp_size) > MAX_COMPRESSION_RATIO and actual > 4096:
        return None, "DOTLOTTIE_COMPRESSION_RATIO_BOMB"
    return b"".join(chunks), None


def inspect_lottie_or_dotlottie_file(
    file_path: str | Path,
    *,
    lease: LocalVectorMotionExportLease | None = None,
) -> list[str]:
    """Inspect a local .json Lottie or .lottie v2 ZIP archive fail-closed without following symlinks."""
    active_lease = lease if lease is not None else LocalVectorMotionExportLease(campaign_id="local-preflight")
    if not isinstance(active_lease, LocalVectorMotionExportLease):
        raise PermissionError("INVALID_VECTOR_MOTION_LEASE")
    active_lease.validate()

    path = Path(file_path)
    raw = _read_regular_file_nofollow(path, MAX_COMPRESSED_BYTES)
    findings: set[str] = set()
    suffix = path.suffix.lower()

    if suffix == ".json":
        parsed = json.loads(raw.decode("utf-8"), parse_constant=_reject_json_constant)
        _scan_lottie_json_tree(parsed, findings)
        return sorted(findings)

    if suffix != ".lottie":
        raise ValueError(f"Unsupported vector animation extension: {suffix!r}")

    try:
        zf_ctx = zipfile.ZipFile(io.BytesIO(raw), "r")
    except (zipfile.BadZipFile, zipfile.LargeZipFile, ValueError):
        return ["DOTLOTTIE_INVALID_ARCHIVE"]

    with zf_ctx as zf:
        infos = zf.infolist()
        if len(infos) > MAX_ARCHIVE_ENTRIES:
            return ["DOTLOTTIE_ENTRY_COUNT_EXCEEDED"]

        total_header_uncompressed = 0
        seen_names: set[str] = set()
        for info in infos:
            name = info.filename
            if name in seen_names:
                return ["DOTLOTTIE_DUPLICATE_ENTRY"]
            seen_names.add(name)
            if info.flag_bits & 0x1:
                return ["DOTLOTTIE_ENCRYPTED_ENTRY"]
            if ((info.external_attr >> 16) & _ZIP_FILE_TYPE_MASK) == _ZIP_SYMLINK_MODE:
                return ["DOTLOTTIE_ZIP_SLIP_ENTRY"]
            if _is_unsafe_dotlottie_entry(name):
                return ["DOTLOTTIE_ZIP_SLIP_ENTRY"]
            if info.file_size < 0 or info.compress_size < 0:
                return ["DOTLOTTIE_INVALID_ARCHIVE"]
            total_header_uncompressed += info.file_size
            if total_header_uncompressed > MAX_UNCOMPRESSED_BYTES:
                return ["DOTLOTTIE_UNCOMPRESSED_CAP_EXCEEDED"]
            comp_size = max(1, info.compress_size)
            if (info.file_size / comp_size) > MAX_COMPRESSION_RATIO and info.file_size > 4096:
                return ["DOTLOTTIE_COMPRESSION_RATIO_BOMB"]

        if "manifest.json" not in seen_names:
            return ["DOTLOTTIE_MANIFEST_MISSING"]

        # Measure actual decompressed bytes for every entry to defeat forged ZIP headers.
        total_actual = 0
        json_payloads: dict[str, bytes] = {}
        try:
            for info in infos:
                if info.is_dir():
                    continue
                payload, err = _read_zip_entry_bounded(zf, info, MAX_UNCOMPRESSED_BYTES - total_actual)
                if err is not None or payload is None:
                    return [err or "DOTLOTTIE_UNCOMPRESSED_CAP_EXCEEDED"]
                total_actual += len(payload)
                if info.filename.endswith(".json"):
                    json_payloads[info.filename] = payload
        except (zipfile.BadZipFile, zipfile.LargeZipFile, RuntimeError, ValueError, OSError):
            return ["DOTLOTTIE_INVALID_ARCHIVE"]

        manifest_bytes = json_payloads.get("manifest.json")
        if manifest_bytes is None:
            return ["DOTLOTTIE_MANIFEST_MISSING"]
        try:
            manifest = json.loads(manifest_bytes.decode("utf-8"), parse_constant=_reject_json_constant)
        except (UnicodeDecodeError, ValueError, RecursionError):
            return ["DOTLOTTIE_V2_MANIFEST_INVALID"]

        if not isinstance(manifest, dict):
            findings.add("DOTLOTTIE_V2_MANIFEST_INVALID")
        else:
            version = str(manifest.get("version", ""))
            animations = manifest.get("animations")
            if (
                version not in ("2", "2.0")
                or not isinstance(animations, list)
                or not animations
                or not all(isinstance(a, dict) and isinstance(a.get("id"), str) and a["id"].strip() for a in animations)
            ):
                findings.add("DOTLOTTIE_V2_MANIFEST_INVALID")
            _scan_lottie_json_tree(manifest, findings)

        for fname, payload in json_payloads.items():
            if fname == "manifest.json":
                continue
            try:
                doc = json.loads(payload.decode("utf-8"), parse_constant=_reject_json_constant)
            except (UnicodeDecodeError, ValueError, RecursionError):
                findings.add("DOTLOTTIE_INVALID_JSON_ENTRY")
                continue
            _scan_lottie_json_tree(doc, findings)

    return sorted(findings)


def compute_ui_settle_wait_ms(
    base_duration_ms: int,
    *,
    animator_duration_scale: float = 1.0,
    has_spring_overshoot: bool = False,
) -> int:
    """Compute Android VirtualDisplay Phase-0 ui.wait_tree_settle duration respecting ANIMATOR_DURATION_SCALE."""
    if type(base_duration_ms) is not int or base_duration_ms < 0:
        raise ValueError("base_duration_ms must be a non-negative integer")
    if (
        isinstance(animator_duration_scale, bool)
        or not isinstance(animator_duration_scale, (int, float))
        or not math.isfinite(animator_duration_scale)
        or animator_duration_scale < 0.0
    ):
        raise ValueError("animator_duration_scale must be a finite non-negative number")
    if type(has_spring_overshoot) is not bool:
        raise ValueError("has_spring_overshoot must be a boolean")
    if animator_duration_scale == 0.0:
        return 40
    tail_factor = 1.25 if has_spring_overshoot else 1.10
    scaled = int(math.ceil(round(base_duration_ms * animator_duration_scale * tail_factor, 9)))
    return max(50, min(2500, scaled))
