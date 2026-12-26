#!/usr/bin/env python3
"""Zero-trust ChaosControl Spatial 3D sandbox lease & O_NOFOLLOW binary .glb/.vox asset guard.

Enforces MAX_APPROVALS = 1 (409 APPROVAL_BUDGET_EXCEEDED / 403 UNLEASED_MUTATION_FORBIDDEN),
root-confined O_NOFOLLOW directory-fd traversal & binary inspection of GLB 2.0 (0x46546C67)
and MagicaVoxel VOX (v150), external glTF buffer/image/extension URI SSRF & path-traversal
blocking, SPDX/approximate-boolean taint rejection, and CSG V*F*ops bomb preflight.
Release baseline frozen at APP_VERSION='4.0.3', APP_VERSION_CODE=38.
"""
from __future__ import annotations

from dataclasses import dataclass
import json
import os
from pathlib import Path
import stat
import struct
from typing import Any, Mapping

from core.safe_fs import is_link_or_junction

MAX_APPROVALS = 1
MID_RUN_APPROVALS_ALLOWED = 0
POST_RUN_APPROVALS_ALLOWED = 0
FROZEN_APP_VERSION = "4.0.3"
FROZEN_VERSION_CODE = 38

MAX_SPATIAL_ASSET_BYTES = 16 * 1024 * 1024
MAX_CSG_WORK_UNITS = 24_000_000
MAX_JSON_NODES = 200_000
GLB_MAGIC = 0x46546C67
GLB_CHUNK_JSON = 0x4E4F534A
GLB_CHUNK_BIN = 0x004E4942

_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_ALLOWED_GLB_DATA_URI_PREFIX = "data:application/octet-stream;base64,"
_FORBIDDEN_SPDX_TOKENS = ("GPL", "AGPL", "LGPL", "BLENDER", "CC-BY-NC")


class SpatialGuardError(PermissionError):
    """Fail-closed spatial sandbox/asset guard exception with HTTP status code."""

    def __init__(self, code: str, detail: str, *, status_code: int = 403) -> None:
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail
        self.status_code = status_code


@dataclass(frozen=True)
class Spatial3dSandboxLease:
    campaign_id: str
    workspace_root: str
    max_approval_budget: int = 1
    approvals_consumed: int = 1
    mid_run_approval_policy: str = "FORBIDDEN"
    post_run_approval_policy: str = "FORBIDDEN"
    allow_approximate_taint: bool = False

    def verify_for_mutation(self) -> None:
        if type(self.max_approval_budget) is not int or type(self.approvals_consumed) is not int:
            raise SpatialGuardError(
                "APPROVAL_BUDGET_EXCEEDED",
                "Lease approval counts must be strict integers",
                status_code=409,
            )
        if self.max_approval_budget != MAX_APPROVALS or self.approvals_consumed > MAX_APPROVALS:
            raise SpatialGuardError(
                "APPROVAL_BUDGET_EXCEEDED",
                f"Lease budget={self.max_approval_budget}, consumed={self.approvals_consumed} violates MAX_APPROVALS=1",
                status_code=409,
            )
        if (
            self.approvals_consumed < 1
            or not isinstance(self.campaign_id, str)
            or not self.campaign_id.strip()
            or not isinstance(self.workspace_root, str)
            or not self.workspace_root.strip()
            or "\x00" in self.workspace_root
        ):
            raise SpatialGuardError("UNLEASED_MUTATION_FORBIDDEN", "Valid upfront lease required", status_code=403)
        if self.mid_run_approval_policy != "FORBIDDEN":
            raise SpatialGuardError(
                "MID_RUN_APPROVAL_FORBIDDEN",
                "mid_run_approval_policy must be FORBIDDEN",
                status_code=403,
            )
        if self.post_run_approval_policy != "FORBIDDEN":
            raise SpatialGuardError(
                "POST_RUN_APPROVAL_FORBIDDEN",
                "post_run_approval_policy must be FORBIDDEN",
                status_code=403,
            )
        if type(self.allow_approximate_taint) is not bool:
            raise SpatialGuardError(
                "GLTF_APPROXIMATE_TAINT_REJECTED",
                "allow_approximate_taint must be a strict boolean",
                status_code=400,
            )


def require_spatial_mutation_lease(lease: Spatial3dSandboxLease | None) -> Spatial3dSandboxLease:
    if lease is None or not isinstance(lease, Spatial3dSandboxLease):
        raise SpatialGuardError("UNLEASED_MUTATION_FORBIDDEN", "Missing Spatial3dSandboxLease", status_code=403)
    lease.verify_for_mutation()
    return lease


def verify_csg_work_budget(vertices: int, faces: int, boolean_ops: int) -> int:
    if type(vertices) is not int or type(faces) is not int or type(boolean_ops) is not int:
        raise SpatialGuardError("CSG_INVALID_COUNTS", "Mesh counts must be strict integers", status_code=400)
    if vertices < 0 or faces < 0 or boolean_ops < 0:
        raise SpatialGuardError("CSG_INVALID_COUNTS", "Negative mesh counts rejected", status_code=400)
    work = max(1, vertices) * max(1, faces) * max(1, boolean_ops)
    if boolean_ops > 0 and work > MAX_CSG_WORK_UNITS:
        raise SpatialGuardError(
            "CSG_COMPLEXITY_BOMB_BLOCKED",
            f"V*F*ops={work} exceeds MAX_CSG_WORK_UNITS={MAX_CSG_WORK_UNITS}",
            status_code=400,
        )
    return work


def _extract_confined_rel_parts(root_dir: Path, raw_path: Path) -> tuple[Path, tuple[str, ...]]:
    root_str = os.fspath(root_dir)
    cand_str = os.fspath(raw_path)
    if not root_str or "\x00" in root_str or "\x00" in cand_str:
        raise SpatialGuardError("ASSET_ROOT_ESCAPE", "Null byte or empty path rejected", status_code=403)

    real_root = Path(os.path.realpath(root_dir))
    if not real_root.is_dir():
        raise SpatialGuardError("ASSET_ROOT_ESCAPE", "Workspace root is not an existing directory", status_code=403)

    if raw_path.is_absolute():
        rel: Path | None = None
        for prefix in (real_root, root_dir):
            try:
                rel = raw_path.relative_to(prefix)
                break
            except ValueError:
                continue
        if rel is None:
            resolved_parent = Path(os.path.realpath(raw_path.parent))
            if resolved_parent != real_root and real_root not in resolved_parent.parents:
                raise SpatialGuardError("ASSET_ROOT_ESCAPE", "Asset escapes confined workspace root", status_code=403)
            if is_link_or_junction(raw_path.parent):
                raise SpatialGuardError("ASSET_OPEN_DENIED", "Symlink parent directory rejected", status_code=403)
            rel = Path(os.path.realpath(raw_path.parent)).relative_to(real_root) / raw_path.name
    else:
        rel = raw_path

    parts = rel.parts
    if not parts or any(p in ("", ".", "..") or "/" in p or "\\" in p for p in parts):
        raise SpatialGuardError("ASSET_ROOT_ESCAPE", "Invalid or traversal path component rejected", status_code=403)
    return real_root, parts


def _read_fd_strict_regular(fd: int, max_bytes: int) -> bytes:
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode):
        raise SpatialGuardError("ASSET_NOT_REGULAR", "Target is not a regular file", status_code=403)
    if st.st_size <= 0 or st.st_size > max_bytes:
        raise SpatialGuardError("ASSET_SIZE_OUT_OF_BOUNDS", f"Size {st.st_size} outside (0, {max_bytes}]", status_code=400)
    chunks: list[bytes] = []
    total = 0
    limit = max_bytes + 1
    while total < limit:
        buf = os.read(fd, min(65536, limit - total))
        if not buf:
            break
        chunks.append(buf)
        total += len(buf)
    if total <= 0 or total > max_bytes:
        raise SpatialGuardError("ASSET_SIZE_OUT_OF_BOUNDS", f"Read size {total} outside (0, {max_bytes}]", status_code=400)
    return b"".join(chunks)


def _read_confined_regular_bytes(root_dir: Path, rel_or_abs_path: Path, max_bytes: int = MAX_SPATIAL_ASSET_BYTES) -> bytes:
    if type(max_bytes) is not int or max_bytes <= 0:
        raise SpatialGuardError("ASSET_SIZE_OUT_OF_BOUNDS", "max_bytes must be a positive integer", status_code=400)
    real_root, parts = _extract_confined_rel_parts(root_dir, rel_or_abs_path)

    supports_dirfd = (
        os.name == "posix"
        and os.open in os.supports_dir_fd
        and _O_DIRECTORY != 0
        and _O_NOFOLLOW != 0
    )
    if supports_dirfd:
        dir_flags = os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC
        try:
            cur_fd = os.open(str(real_root), dir_flags)
        except OSError as exc:
            raise SpatialGuardError("ASSET_OPEN_DENIED", f"Root open rejected: {exc}", status_code=403) from exc
        try:
            for seg in parts[:-1]:
                try:
                    next_fd = os.open(seg, dir_flags, dir_fd=cur_fd)
                except OSError as exc:
                    raise SpatialGuardError(
                        "ASSET_OPEN_DENIED",
                        f"O_NOFOLLOW directory walk rejected for {seg}: {exc}",
                        status_code=403,
                    ) from exc
                prev_fd = cur_fd
                cur_fd = next_fd
                os.close(prev_fd)
            file_flags = os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC
            try:
                file_fd = os.open(parts[-1], file_flags, dir_fd=cur_fd)
            except OSError as exc:
                raise SpatialGuardError(
                    "ASSET_OPEN_DENIED",
                    f"O_NOFOLLOW open rejected for {parts[-1]}: {exc}",
                    status_code=403,
                ) from exc
        finally:
            os.close(cur_fd)
        try:
            return _read_fd_strict_regular(file_fd, max_bytes)
        finally:
            os.close(file_fd)

    # Non-dirfd fallback (Windows): reject links/junctions at every segment below root.
    cur = real_root
    for seg in parts:
        cur = cur / seg
        if is_link_or_junction(cur):
            raise SpatialGuardError("ASSET_OPEN_DENIED", f"Link or junction rejected for {seg}", status_code=403)
    resolved_parent = Path(os.path.realpath(cur.parent))
    if resolved_parent != real_root and real_root not in resolved_parent.parents:
        raise SpatialGuardError("ASSET_ROOT_ESCAPE", "Asset escapes confined workspace root", status_code=403)
    try:
        file_fd = os.open(str(cur), os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC)
    except OSError as exc:
        raise SpatialGuardError("ASSET_OPEN_DENIED", f"Open rejected for {parts[-1]}: {exc}", status_code=403) from exc
    try:
        return _read_fd_strict_regular(file_fd, max_bytes)
    finally:
        os.close(file_fd)


def _check_uri_value(uri: Any, label: str) -> None:
    if not isinstance(uri, str):
        raise SpatialGuardError("GLTF_EXTERNAL_URI_SSRF_BLOCKED", f"Non-string {label} rejected", status_code=403)
    u = uri.strip()
    if any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in u):
        raise SpatialGuardError("GLTF_EXTERNAL_URI_SSRF_BLOCKED", f"Control or whitespace char in {label}", status_code=403)
    if not u.lower().startswith(_ALLOWED_GLB_DATA_URI_PREFIX):
        raise SpatialGuardError(
            "GLTF_EXTERNAL_URI_SSRF_BLOCKED",
            f"External or unsafe {label} blocked in self-contained GLB",
            status_code=403,
        )


def _scan_extension_uris(node: Any) -> None:
    stack: list[tuple[Any, str]] = [(node, "extensions")]
    visited = 0
    while stack:
        cur, label = stack.pop()
        visited += 1
        if visited > MAX_JSON_NODES:
            raise SpatialGuardError("GLTF_SCHEMA_INVALID", "glTF JSON node cap exceeded", status_code=400)
        if isinstance(cur, Mapping):
            for k, v in cur.items():
                if str(k).lower() == "uri" and v is not None:
                    _check_uri_value(v, f"{label}.{k}")
                elif isinstance(v, (Mapping, list)):
                    stack.append((v, f"{label}.{k}"))
        elif isinstance(cur, list):
            for idx, item in enumerate(cur):
                if isinstance(item, (Mapping, list)):
                    stack.append((item, f"{label}[{idx}]"))


def _validate_gltf_uri_safety(gltf_json: Mapping[str, Any], *, allow_taint: bool) -> None:
    if not isinstance(gltf_json, Mapping):
        raise SpatialGuardError("GLTF_SCHEMA_INVALID", "glTF JSON root must be an object", status_code=400)
    asset = gltf_json.get("asset")
    if not isinstance(asset, Mapping) or asset.get("version") != "2.0":
        raise SpatialGuardError("GLTF_ASSET_INVALID", "glTF asset.version must be '2.0'", status_code=400)
    extras = asset.get("extras")
    if isinstance(extras, Mapping):
        approx = extras.get("boolean_approximate")
        if approx not in (None, False) and not allow_taint:
            raise SpatialGuardError("GLTF_APPROXIMATE_TAINT_REJECTED", "boolean_approximate taint forbidden", status_code=400)
        spdx = str(extras.get("spdx") or "").upper()
        if any(bad in spdx for bad in _FORBIDDEN_SPDX_TOKENS):
            raise SpatialGuardError("GLTF_SPDX_FORBIDDEN", f"Forbidden embedded SPDX {spdx!r}", status_code=403)

    for section in ("buffers", "images"):
        items = gltf_json.get(section)
        if items is None:
            continue
        if not isinstance(items, list):
            raise SpatialGuardError("GLTF_SCHEMA_INVALID", f"{section} must be a list", status_code=400)
        for idx, item in enumerate(items):
            if not isinstance(item, Mapping):
                raise SpatialGuardError("GLTF_SCHEMA_INVALID", f"{section}[{idx}] must be an object", status_code=400)
            uri = item.get("uri")
            if uri is not None:
                _check_uri_value(uri, f"{section}[{idx}].uri")

    # Block external URI smuggling inside glTF extensions anywhere in the document.
    stack: list[Any] = [gltf_json]
    visited = 0
    while stack:
        cur = stack.pop()
        visited += 1
        if visited > MAX_JSON_NODES:
            raise SpatialGuardError("GLTF_SCHEMA_INVALID", "glTF JSON node cap exceeded", status_code=400)
        if isinstance(cur, Mapping):
            ext = cur.get("extensions")
            if ext is not None:
                _scan_extension_uris(ext)
            for k, v in cur.items():
                if k != "extensions" and isinstance(v, (Mapping, list)):
                    stack.append(v)
        elif isinstance(cur, list):
            for item in cur:
                if isinstance(item, (Mapping, list)):
                    stack.append(item)


def _reject_json_constant(token: str) -> Any:
    raise SpatialGuardError("GLB_JSON_CHUNK_INVALID", f"Invalid JSON constant {token!r}", status_code=400)


def inspect_confined_spatial_asset(
    lease: Spatial3dSandboxLease | None,
    asset_path: Path,
) -> dict[str, Any]:
    """Verify lease, read .glb or .vox under O_NOFOLLOW confinement, and validate binary + SSRF invariants."""
    active_lease = require_spatial_mutation_lease(lease)
    if not isinstance(asset_path, Path):
        asset_path = Path(asset_path)
    root = Path(active_lease.workspace_root)
    suffix = asset_path.suffix.lower()
    if suffix not in (".glb", ".vox"):
        raise SpatialGuardError("ASSET_EXTENSION_FORBIDDEN", f"Unsupported spatial extension {suffix!r}", status_code=403)
    data = _read_confined_regular_bytes(root, asset_path)

    if suffix == ".glb":
        if len(data) < 20:
            raise SpatialGuardError("GLB_TRUNCATED", "GLB shorter than 20-byte minimum header", status_code=400)
        magic, version, total_len = struct.unpack_from("<3I", data, 0)
        if magic != GLB_MAGIC or version != 2 or total_len != len(data):
            raise SpatialGuardError("GLB_HEADER_MISMATCH", "Invalid GLB v2 magic/version/length", status_code=400)
        jlen, jtype = struct.unpack_from("<2I", data, 12)
        if jtype != GLB_CHUNK_JSON or jlen == 0 or (jlen % 4) != 0 or 20 + jlen > len(data):
            raise SpatialGuardError("GLB_JSON_CHUNK_INVALID", "First GLB chunk must be valid 4-byte-aligned JSON", status_code=400)
        try:
            gltf_doc = json.loads(
                data[20 : 20 + jlen].decode("utf-8"),
                parse_constant=_reject_json_constant,
            )
        except SpatialGuardError:
            raise
        except (UnicodeDecodeError, ValueError, RecursionError) as exc:
            raise SpatialGuardError("GLB_JSON_CHUNK_INVALID", f"Invalid GLB JSON chunk: {exc}", status_code=400) from exc
        _validate_gltf_uri_safety(gltf_doc, allow_taint=active_lease.allow_approximate_taint)
        offset = 20 + jlen
        bin_bytes = 0
        while offset < len(data):
            if offset + 8 > len(data):
                raise SpatialGuardError("GLB_CHUNK_TRUNCATED", "Trailing truncated GLB chunk", status_code=400)
            clen, ctype = struct.unpack_from("<2I", data, offset)
            if (clen % 4) != 0 or offset + 8 + clen > len(data):
                raise SpatialGuardError("GLB_CHUNK_OVERFLOW", "GLB chunk exceeds file length or alignment", status_code=400)
            if ctype == GLB_CHUNK_BIN:
                bin_bytes += clen
            offset += 8 + clen
        return {"ok": True, "format": "glb", "bytes": len(data), "bin_bytes": bin_bytes, "max_approvals": MAX_APPROVALS}

    if len(data) < 20 or data[:4] != b"VOX ":
        raise SpatialGuardError("VOX_MAGIC_INVALID", "Invalid VOX header", status_code=400)
    ver = struct.unpack_from("<i", data, 4)[0]
    if ver != 150 or data[8:12] != b"MAIN":
        raise SpatialGuardError("VOX_MAIN_INVALID", "Expected VOX v150 MAIN chunk", status_code=400)
    content_sz, children_sz = struct.unpack_from("<2I", data, 12)
    if 20 + content_sz + children_sz != len(data):
        raise SpatialGuardError("VOX_MAIN_INVALID", "VOX MAIN chunk size mismatch", status_code=400)
    return {"ok": True, "format": "vox", "bytes": len(data), "max_approvals": MAX_APPROVALS}
