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
import posixpath
import re
import stat
from typing import Any
import unicodedata
import zipfile

from core.safe_fs import is_link_or_junction, validate_safe_filename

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
MAX_JSON_DEPTH = 128

_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_SYSTEM_SYMLINK_ROOTS = frozenset({"/var", "/tmp", "/etc"})

_POSIX_DOTLOTTIE_ENTRY_RE = re.compile(r"^[A-Za-z0-9._\- /]+$")
_LOCAL_MCP_ENDPOINT_RE = re.compile(r"local://[a-z0-9][a-z0-9_-]*(?:/[a-z0-9._-]+)*")
_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:")
_URL_KEYS = frozenset({"u", "p", "fpath", "href", "xlink:href", "src", "url", "uri", "uris", "origin", "baseuri", "imageuri"})
_SAFE_RASTER_DATA_URI_RE = re.compile(r"^data:image/(?:png|jpeg|webp);base64,[A-Za-z0-9+/=]+$", re.IGNORECASE)
_ENCODED_TRAVERSAL_RE = re.compile(r"%(?:2e|2f|5c)", re.IGNORECASE)
_CTRL_OR_WS_RE = re.compile(r"[\x00-\x20\x7f]")
_CWE95_EXPR_RE = re.compile(
    r"(\$bm_\w+|\beval\s*\(|\bFunction\s*\(|\bsetTimeout\s*\(|\bsetInterval\s*\("
    r"|\bfetch\s*\(|\bXMLHttpRequest\b|\bWebSocket\b|\bimport\s*\("
    r"|\bReflect\.|\bProxy\s*\(|\blocation\s*[.\[]|\bdocument\s*[.\[]"
    r"|\bglobalThis\b|\b__proto__\b|\bconstructor\s*[.\[])"
)
_ZIP_FILE_TYPE_MASK = 0o170000
_ALLOWED_ZIP_FILE_TYPES = frozenset({0, 0o100000, 0o040000})


def _strip_cf(text: str) -> str:
    return "".join(ch for ch in text if unicodedata.category(ch) != "Cf")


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
        raw_ep = self.mcp_endpoint
        if (
            not raw_ep
            or raw_ep != raw_ep.strip()
            or not raw_ep.isascii()
            or _CTRL_OR_WS_RE.search(raw_ep)
            or "\\" in raw_ep
            or "%" in raw_ep
            or ".." in raw_ep
            or "lottiefiles.com" in raw_ep.lower()
            or _LOCAL_MCP_ENDPOINT_RE.fullmatch(raw_ep) is None
        ):
            raise PermissionError("HOSTED_CREATOR_MCP_OAUTH_POPUP_BLOCKED")
        if self.run_expressions_disabled is not True:
            raise PermissionError("LOTTIE_RUN_EXPRESSIONS_MUST_BE_DISABLED")


def _open_regular_nofollow_posix_dirfd(path: Path) -> int:
    # Reject symlinked PWD for relative paths before anchoring.
    if not path.is_absolute():
        pwd_env = os.environ.get("PWD")
        if pwd_env:
            pwd_p = Path(pwd_env)
            if is_link_or_junction(pwd_p):
                raise OSError(f"SYMLINK_PARENT_REJECTED:{pwd_p.name}")
        abs_path = Path(os.path.abspath(str(path)))
    else:
        abs_path = path
    if ".." in abs_path.parts:
        raise OSError("PATH_TRAVERSAL_REJECTED")
    parts = abs_path.parts
    if not parts or parts[0] != "/" or len(parts) < 2:
        raise OSError(f"INVALID_PATH:{abs_path}")

    dir_flags = os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC
    cur_fd = os.open("/", os.O_RDONLY | _O_DIRECTORY | _O_CLOEXEC)
    try:
        segs = parts[1:-1]
        for idx, seg in enumerate(segs):
            if idx == 0 and f"/{seg}" in _SYSTEM_SYMLINK_ROOTS and os.path.islink(f"/{seg}"):
                real_top = os.path.realpath(f"/{seg}")
                next_fd = os.open(real_top, dir_flags)
            else:
                next_fd = os.open(seg, dir_flags, dir_fd=cur_fd)
            prev_fd = cur_fd
            cur_fd = next_fd
            os.close(prev_fd)
        return os.open(parts[-1], os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC, dir_fd=cur_fd)
    finally:
        os.close(cur_fd)


def _check_parent_chain_no_links(path: Path) -> None:
    if is_link_or_junction(path):
        raise OSError(f"SYMLINK_OR_JUNCTION_REJECTED:{path.name}")
    cur = path.parent
    while True:
        if os.name == "posix" and str(cur) in _SYSTEM_SYMLINK_ROOTS:
            break
        if is_link_or_junction(cur):
            raise OSError(f"SYMLINK_PARENT_REJECTED:{cur.name}")
        if cur.parent == cur:
            break
        cur = cur.parent


def _read_regular_file_nofollow(path: Path, max_bytes: int) -> bytes:
    if type(max_bytes) is not int or max_bytes <= 0:
        raise ValueError("max_bytes must be a positive integer")
    supports_dirfd = (
        os.name == "posix"
        and os.open in os.supports_dir_fd
        and _O_DIRECTORY != 0
        and _O_NOFOLLOW != 0
    )
    if supports_dirfd:
        fd = _open_regular_nofollow_posix_dirfd(path)
    else:
        _check_parent_chain_no_links(Path(os.path.abspath(str(path))))
        fd = os.open(str(path), os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC)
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
    if not raw:
        return False
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F or unicodedata.category(ch) == "Cf" for ch in raw):
        return True
    if raw != raw.strip():
        return True
    if _SAFE_RASTER_DATA_URI_RE.fullmatch(raw):
        return False
    if (
        ":" in raw
        or "\\" in raw
        or raw.startswith(("/", "~"))
        or _ENCODED_TRAVERSAL_RE.search(raw) is not None
        or ".." in PurePosixPath(raw).parts
    ):
        return True
    return False


def _scan_lottie_json_tree(
    root: Any,
    findings: set[str],
    *,
    node_budget: list[int] | None = None,
) -> None:
    budget = node_budget if node_budget is not None else [0]
    # Stack entries: (value, depth, in_url_field)
    stack: list[tuple[Any, int, bool]] = [(root, 0, False)]
    while stack:
        node, depth, in_url = stack.pop()
        if depth > MAX_JSON_DEPTH:
            findings.add("LOTTIE_INVALID_JSON")
            return
        budget[0] += 1
        if budget[0] > MAX_JSON_NODES:
            findings.add("LOTTIE_JSON_COMPLEXITY_EXCEEDED")
            return
        if isinstance(node, dict):
            for k, val in node.items():
                key_norm = _strip_cf(str(k)).strip().lower()
                if key_norm == "x" and isinstance(val, str) and val.strip():
                    findings.add("LOTTIE_CWE95_EXPRESSION_BLOCKED")
                stack.append((val, depth + 1, in_url or (key_norm in _URL_KEYS)))
        elif isinstance(node, list):
            for item in node:
                stack.append((item, depth + 1, in_url))
        elif isinstance(node, str):
            if in_url and _is_unsafe_url(node):
                findings.add("LOTTIE_EXTERNAL_URL_SSRF_BLOCKED")
            clean = _strip_cf(node)
            if _CWE95_EXPR_RE.search(clean):
                findings.add("LOTTIE_CWE95_EXPRESSION_BLOCKED")


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"INVALID_JSON_CONSTANT:{token}")


def _no_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for k, v in pairs:
        if k in obj:
            raise ValueError(f"DUPLICATE_JSON_KEY:{k}")
        obj[k] = v
    return obj


def _is_unsafe_dotlottie_entry(name: str, *, is_dir: bool) -> bool:
    if not name or "\x00" in name or name != name.strip():
        return True
    if name.startswith("/") or "\\" in name or ":" in name or _WINDOWS_DRIVE_RE.match(name):
        return True
    if _POSIX_DOTLOTTIE_ENTRY_RE.match(name) is None:
        return True
    trimmed = name[:-1] if (is_dir and name.endswith("/")) else name
    if not trimmed or trimmed.endswith("/"):
        return True
    parts = trimmed.split("/")
    for seg in parts:
        if seg in ("", ".", ".."):
            return True
        try:
            validate_safe_filename(seg)
        except ValueError:
            return True
    return False


def _read_zip_entry_bounded(
    zf: zipfile.ZipFile,
    info: zipfile.ZipInfo,
    remaining_budget: int,
    *,
    archive_compressed_len: int,
    total_actual_so_far: int,
) -> tuple[bytes | None, str | None]:
    chunks: list[bytes] = []
    actual = 0
    cap = remaining_budget + 1
    archive_ratio_cap = MAX_COMPRESSION_RATIO * max(1, archive_compressed_len)
    with zf.open(info, "r") as stream:
        while actual < cap:
            buf = stream.read(min(65536, cap - actual))
            if not buf:
                break
            chunks.append(buf)
            actual += len(buf)
            if actual > remaining_budget:
                return None, "DOTLOTTIE_UNCOMPRESSED_CAP_EXCEEDED"
            # Archive-level ratio defeats forged per-entry CD compress_size headers.
            running_total = total_actual_so_far + actual
            if running_total > 4096 and running_total > archive_ratio_cap:
                return None, "DOTLOTTIE_COMPRESSION_RATIO_BOMB"
    comp_size = max(1, info.compress_size)
    if (actual / comp_size) > MAX_COMPRESSION_RATIO and actual > 4096:
        return None, "DOTLOTTIE_COMPRESSION_RATIO_BOMB"
    return b"".join(chunks), None


def _is_valid_animation_id(anim_id: Any) -> bool:
    if not isinstance(anim_id, str) or not anim_id:
        return False
    try:
        validate_safe_filename(anim_id)
    except ValueError:
        return False
    return True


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
        try:
            parsed = json.loads(
                raw.decode("utf-8"),
                parse_constant=_reject_json_constant,
                object_pairs_hook=_no_duplicate_json_keys,
            )
        except (UnicodeDecodeError, ValueError, RecursionError):
            return ["LOTTIE_INVALID_JSON"]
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
        seen_canonical: set[str] = set()
        for info in infos:
            name = info.filename
            if info.flag_bits & 0x1:
                return ["DOTLOTTIE_ENCRYPTED_ENTRY"]
            ftype = (info.external_attr >> 16) & _ZIP_FILE_TYPE_MASK
            if ftype not in _ALLOWED_ZIP_FILE_TYPES:
                return ["DOTLOTTIE_ZIP_SLIP_ENTRY"]
            if _is_unsafe_dotlottie_entry(name, is_dir=info.is_dir()):
                return ["DOTLOTTIE_ZIP_SLIP_ENTRY"]
            canonical = unicodedata.normalize("NFC", posixpath.normpath(name)).casefold()
            if name in seen_names or canonical in seen_canonical:
                return ["DOTLOTTIE_DUPLICATE_ENTRY"]
            seen_names.add(name)
            seen_canonical.add(canonical)
            if info.file_size < 0 or info.compress_size < 0:
                return ["DOTLOTTIE_INVALID_ARCHIVE"]
            if info.is_dir() and info.file_size != 0:
                return ["DOTLOTTIE_ZIP_SLIP_ENTRY"]
            total_header_uncompressed += info.file_size
            if total_header_uncompressed > MAX_UNCOMPRESSED_BYTES:
                return ["DOTLOTTIE_UNCOMPRESSED_CAP_EXCEEDED"]
            comp_size = max(1, info.compress_size)
            if (info.file_size / comp_size) > MAX_COMPRESSION_RATIO and info.file_size > 4096:
                return ["DOTLOTTIE_COMPRESSION_RATIO_BOMB"]

        if "manifest.json" not in seen_names:
            return ["DOTLOTTIE_MANIFEST_MISSING"]

        total_actual = 0
        json_payloads: dict[str, bytes] = {}
        try:
            for info in infos:
                if info.is_dir():
                    continue
                payload, err = _read_zip_entry_bounded(
                    zf,
                    info,
                    MAX_UNCOMPRESSED_BYTES - total_actual,
                    archive_compressed_len=len(raw),
                    total_actual_so_far=total_actual,
                )
                if err is not None or payload is None:
                    return [err or "DOTLOTTIE_UNCOMPRESSED_CAP_EXCEEDED"]
                total_actual += len(payload)
                if info.filename.lower().endswith(".json"):
                    json_payloads[info.filename] = payload
        except (zipfile.BadZipFile, zipfile.LargeZipFile, RuntimeError, ValueError, OSError):
            return ["DOTLOTTIE_INVALID_ARCHIVE"]

        manifest_bytes = json_payloads.get("manifest.json")
        if manifest_bytes is None:
            return ["DOTLOTTIE_MANIFEST_MISSING"]
        try:
            manifest = json.loads(
                manifest_bytes.decode("utf-8"),
                parse_constant=_reject_json_constant,
                object_pairs_hook=_no_duplicate_json_keys,
            )
        except (UnicodeDecodeError, ValueError, RecursionError):
            return ["DOTLOTTIE_V2_MANIFEST_INVALID"]

        shared_budget = [0]
        if not isinstance(manifest, dict):
            findings.add("DOTLOTTIE_V2_MANIFEST_INVALID")
        else:
            version = str(manifest.get("version", ""))
            animations = manifest.get("animations")
            if (
                version not in ("2", "2.0")
                or not isinstance(animations, list)
                or not animations
                or not all(isinstance(a, dict) and _is_valid_animation_id(a.get("id")) for a in animations)
            ):
                findings.add("DOTLOTTIE_V2_MANIFEST_INVALID")
            _scan_lottie_json_tree(manifest, findings, node_budget=shared_budget)

        for fname, payload in json_payloads.items():
            if fname == "manifest.json":
                continue
            try:
                doc = json.loads(
                    payload.decode("utf-8"),
                    parse_constant=_reject_json_constant,
                    object_pairs_hook=_no_duplicate_json_keys,
                )
            except (UnicodeDecodeError, ValueError, RecursionError):
                findings.add("DOTLOTTIE_INVALID_JSON_ENTRY")
                continue
            _scan_lottie_json_tree(doc, findings, node_budget=shared_budget)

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
    if base_duration_ms > 2500 and animator_duration_scale >= 1.0:
        return 2500
    try:
        scaled_f = base_duration_ms * animator_duration_scale * tail_factor
        if not math.isfinite(scaled_f) or scaled_f >= 2500.0:
            return 2500
        scaled = int(math.ceil(round(scaled_f, 9)))
    except OverflowError:
        return 2500
    return max(50, min(2500, scaled))
