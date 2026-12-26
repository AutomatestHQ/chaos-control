"""Draft-Only YouTube Creator Studio Lease, Telemetry Firewall & O_NOFOLLOW Media Guard (MDS-CTL-E1).

Enforces ChaosControl Hard Single-Upfront-Approval Law (MAX_APPROVALS = 1) and ADR-008
draft-only creator workflows when automating YouTube Studio packaging or inspecting local
motion-design scene/audio/video assets. Zero external dependencies; Android versionCode untouched.
"""

from __future__ import annotations

from dataclasses import dataclass
import errno
import ipaddress
import os
from pathlib import Path
import stat
import sys
import time
import urllib.parse

MAX_APPROVALS = 1
MID_RUN_APPROVALS_ALLOWED = 0
POST_RUN_APPROVALS_ALLOWED = 0
MAX_MEDIA_ASSET_BYTES = 64 * 1024 * 1024

ALLOWED_STUDIO_DRAFT_OPS: frozenset[str] = frozenset({
    "youtube.analytics.export_csv",
    "youtube.transcript.read_captions",
    "youtube.packaging.preview_card",
    "youtube.studio.save_private_draft",
    "youtube.chapters.validate_timestamps",
})

BLOCKED_PUBLIC_STUDIO_OPS: frozenset[str] = frozenset({
    "youtube.studio.publish_public",
    "youtube.studio.schedule_public",
    "youtube.studio.delete_video",
    "youtube.studio.post_comment",
    "youtube.studio.change_monetization",
})

BLOCKED_TELEMETRY_AND_CDN_HOSTS: frozenset[str] = frozenset({
    "plus.excalidraw.com",
    "oss-ai.excalidraw.com",
    "analytics.tldraw.com",
    "cdn.tldraw.com",
    "raw.githack.com",
    "fonts.googleapis.com",
    "fonts.gstatic.com",
})

_NON_GLOBAL_NETS = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("64:ff9b::/96"),
    ipaddress.ip_network("64:ff9b:1::/48"),
    ipaddress.ip_network("::/96"),
)
_LOCAL_SUFFIXES = (".localhost", ".local", ".internal", ".localtest.me", ".nip.io", ".sslip.io", ".xip.io")
_LOCAL_EXACT = frozenset({"localhost", "localtest.me"})
_MACOS_OS_SYMLINKS = frozenset({"/var", "/tmp", "/etc"})
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_ELOOP = getattr(errno, "ELOOP", None)
_EMLINK = getattr(errno, "EMLINK", None)
_IS_JUNCTION = getattr(os.path, "isjunction", None)
_FILE_ATTR_REPARSE_POINT = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)


class CreatorStudioSecurityError(RuntimeError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def _is_strict_int(val: object) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def _is_link_or_junction(path: Path) -> bool:
    raw = os.fspath(path)
    if os.path.islink(raw):
        return True
    if _IS_JUNCTION is not None:
        try:
            return bool(_IS_JUNCTION(raw))
        except OSError as exc:
            if exc.errno in (errno.ENOENT, errno.ENOTDIR, errno.EINVAL):
                return False
            raise
    if os.name == "nt":
        try:
            st = os.lstat(raw)
        except OSError as exc:
            if exc.errno in (errno.ENOENT, errno.ENOTDIR, errno.EINVAL):
                return False
            raise
        if stat.S_ISLNK(st.st_mode):
            return True
        if int(getattr(st, "st_file_attributes", 0)) & _FILE_ATTR_REPARSE_POINT:
            return True
    return False


def _has_non_os_symlink_component(path: Path) -> bool:
    cur = path if path.is_absolute() else (Path.cwd() / path)
    chain: list[Path] = []
    node = cur
    while True:
        chain.append(node)
        if node.parent == node:
            break
        node = node.parent
    for comp in reversed(chain):
        if _is_link_or_junction(comp):
            if sys.platform == "darwin" and str(comp) in _MACOS_OS_SYMLINKS:
                continue
            return True
    return False


def _is_blocked_ip_literal(host: str) -> bool:
    labels = host.split(".")
    if host.isdigit() or host.startswith("0x"):
        return True
    if all(lbl and (lbl.isdigit() or lbl.startswith("0x")) for lbl in labels):
        if len(labels) != 4 or any(lbl.startswith("0x") or (len(lbl) > 1 and lbl.startswith("0")) for lbl in labels):
            return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    candidates: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = [ip]
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            candidates.append(ip.ipv4_mapped)
        if ip.sixtofour is not None:
            candidates.append(ip.sixtofour)
        if ip.teredo is not None:
            candidates.extend(ip.teredo)
    for cand in candidates:
        if not cand.is_global or any(cand in net for net in _NON_GLOBAL_NETS if cand.version == net.version):
            return True
    return False


@dataclass(frozen=True)
class YouTubeStudioDraftLease:
    lease_id: str
    channel_handle: str
    issued_at_ms: int
    expires_at_ms: int
    allowed_ops: tuple[str, ...]
    visibility_ceiling: str = "private_draft"
    approvals_consumed: int = MAX_APPROVALS
    mid_run_approvals: int = MID_RUN_APPROVALS_ALLOWED
    post_run_approvals: int = POST_RUN_APPROVALS_ALLOWED

    def authorize(self, op: str, *, requested_visibility: str = "private_draft", now_ms: int | None = None) -> None:
        curr = int(round(time.time() * 1000)) if now_ms is None else now_ms
        if not isinstance(self.lease_id, str) or not self.lease_id.strip():
            raise CreatorStudioSecurityError("CREATOR_LEASE_INVALID", "lease_id must be non-empty")
        if not isinstance(self.channel_handle, str) or not self.channel_handle.strip():
            raise CreatorStudioSecurityError("CREATOR_LEASE_INVALID", "channel_handle must be non-empty")
        if (
            not _is_strict_int(self.issued_at_ms)
            or not _is_strict_int(self.expires_at_ms)
            or not _is_strict_int(curr)
            or self.issued_at_ms < 0
            or self.expires_at_ms <= self.issued_at_ms
        ):
            raise CreatorStudioSecurityError("CREATOR_LEASE_INVALID", "Lease timestamps must define a positive window")
        if (
            not _is_strict_int(self.approvals_consumed)
            or not _is_strict_int(self.mid_run_approvals)
            or not _is_strict_int(self.post_run_approvals)
            or self.approvals_consumed != MAX_APPROVALS
            or self.mid_run_approvals != MID_RUN_APPROVALS_ALLOWED
            or self.post_run_approvals != POST_RUN_APPROVALS_ALLOWED
        ):
            raise CreatorStudioSecurityError("APPROVAL_BUDGET_EXCEEDED", "MAX_APPROVALS=1 single-upfront lease required")
        if curr < self.issued_at_ms:
            raise CreatorStudioSecurityError("CREATOR_LEASE_NOT_YET_VALID", "YouTubeStudioDraftLease not yet valid")
        if curr > self.expires_at_ms:
            raise CreatorStudioSecurityError("CREATOR_LEASE_EXPIRED", "YouTubeStudioDraftLease expired")
        if (
            not isinstance(op, str)
            or op in BLOCKED_PUBLIC_STUDIO_OPS
            or self.visibility_ceiling != "private_draft"
            or requested_visibility != "private_draft"
        ):
            raise CreatorStudioSecurityError(
                "ADR008_DRAFT_ONLY_VIOLATION",
                f"Operation '{op}' with visibility '{requested_visibility}' violates ADR-008 draft-only gate",
            )
        if not isinstance(self.allowed_ops, (tuple, frozenset)) or not all(
            isinstance(item, str) for item in self.allowed_ops
        ):
            raise CreatorStudioSecurityError("CREATOR_LEASE_INVALID", "allowed_ops must be an immutable tuple/frozenset")
        if op not in ALLOWED_STUDIO_DRAFT_OPS or op not in self.allowed_ops:
            raise CreatorStudioSecurityError("CREATOR_OP_FORBIDDEN", f"Operation '{op}' not granted in draft lease")


def assert_offline_asset_url_allowed(raw_url: str) -> str:
    """Validate offline asset URLs syntactically; HTTP callers MUST pin resolved IPs at connect time."""
    if not isinstance(raw_url, str):
        raise CreatorStudioSecurityError("ASSET_SCHEME_FORBIDDEN", "Asset URL must be a string")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw_url) or "\\" in raw_url:
        raise CreatorStudioSecurityError("ASSET_SCHEME_FORBIDDEN", "Control characters or backslashes forbidden in URL")
    cleaned = raw_url.strip()
    parsed = urllib.parse.urlsplit(cleaned)
    scheme = parsed.scheme.lower()
    raw_host = parsed.hostname or ""
    if "%" in raw_host or not raw_host.isascii():
        raise CreatorStudioSecurityError("ASSET_SCHEME_FORBIDDEN", "Encoded or non-ASCII hostname forbidden")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise CreatorStudioSecurityError("ASSET_SCHEME_FORBIDDEN", "Embedded URL userinfo forbidden")
    host = raw_host.lower().rstrip(".")
    if scheme in ("javascript", "data", "vbscript"):
        raise CreatorStudioSecurityError("ASSET_SCHEME_FORBIDDEN", f"Executable URI scheme '{scheme}' denied")
    if host in BLOCKED_TELEMETRY_AND_CDN_HOSTS or any(
        host.endswith("." + h) for h in BLOCKED_TELEMETRY_AND_CDN_HOSTS
    ):
        raise CreatorStudioSecurityError("TELEMETRY_OR_CDN_BLOCKED", f"Remote host '{host}' blocked by studio firewall")
    if scheme not in ("file", "https"):
        raise CreatorStudioSecurityError("ASSET_SCHEME_FORBIDDEN", f"Unsupported URI scheme '{scheme}'")
    if scheme == "file":
        if host not in ("", "localhost") or parsed.path.startswith("//"):
            raise CreatorStudioSecurityError("ASSET_SCHEME_FORBIDDEN", f"Remote file URI host '{host}' denied")
        decoded_path = urllib.parse.unquote(parsed.path)
        if (
            "\\" in decoded_path
            or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in decoded_path)
            or decoded_path.startswith("//")
            or ".." in decoded_path.split("/")
        ):
            raise CreatorStudioSecurityError("ASSET_SCHEME_FORBIDDEN", "Unsafe encoded path forbidden in file URI")
    if scheme == "https":
        if not host or host in _LOCAL_EXACT or host.endswith(_LOCAL_SUFFIXES) or _is_blocked_ip_literal(host):
            raise CreatorStudioSecurityError("TELEMETRY_OR_CDN_BLOCKED", f"Non-public HTTPS host '{host}' denied")
    return cleaned


def _resolve_relative_parts(candidate: Path, raw_root: Path, resolved_root: Path) -> tuple[str, ...]:
    if not candidate.is_absolute():
        if candidate.drive or candidate.root:
            raise CreatorStudioSecurityError("ASSET_ROOT_ESCAPE", "Drive- or root-relative media path forbidden")
        rel = candidate
    elif candidate.is_relative_to(resolved_root):
        rel = candidate.relative_to(resolved_root)
    elif candidate.is_relative_to(raw_root):
        rel = candidate.relative_to(raw_root)
    else:
        raise CreatorStudioSecurityError("ASSET_ROOT_ESCAPE", "Media asset escapes allowed workspace root")
    if not rel.parts:
        raise CreatorStudioSecurityError("NON_REGULAR_ASSET", "Media asset cannot be the workspace root directory")
    for part in rel.parts:
        if not part or part in (".", "..") or "/" in part or "\\" in part or ":" in part:
            raise CreatorStudioSecurityError("ASSET_ROOT_ESCAPE", "Unsafe segment forbidden in media asset path")
    return rel.parts


def _is_symlink_open_error(exc: OSError) -> bool:
    return exc.errno == _ELOOP or (_EMLINK is not None and exc.errno == _EMLINK)


def read_confined_media_asset(
    asset_path: str | Path,
    workspace_root: str | Path,
    *,
    max_bytes: int = MAX_MEDIA_ASSET_BYTES,
) -> bytes:
    if not _is_strict_int(max_bytes) or not (0 <= max_bytes <= MAX_MEDIA_ASSET_BYTES):
        raise CreatorStudioSecurityError("ASSET_SIZE_CAP_EXCEEDED", f"max_bytes must be within [0, {MAX_MEDIA_ASSET_BYTES}]")
    try:
        raw_asset = os.fspath(asset_path)
        raw_root_str = os.fspath(workspace_root)
    except TypeError as exc:
        raise CreatorStudioSecurityError("ASSET_ROOT_ESCAPE", "Media paths must be str or PathLike[str]") from exc
    if not isinstance(raw_asset, str) or not isinstance(raw_root_str, str):
        raise CreatorStudioSecurityError("ASSET_ROOT_ESCAPE", "Media paths must be str or PathLike[str]")
    if "\x00" in raw_asset or "\x00" in raw_root_str:
        raise CreatorStudioSecurityError("ASSET_ROOT_ESCAPE", "NUL byte forbidden in media asset path")

    raw_root = Path(raw_root_str)
    if _has_non_os_symlink_component(raw_root):
        raise CreatorStudioSecurityError("SYMLINK_ASSET_REJECTED", "Symlink workspace root or ancestor rejected")
    root = raw_root.resolve()
    parts = _resolve_relative_parts(Path(raw_asset), raw_root, root)

    if os.name == "posix" and os.open in os.supports_dir_fd:
        dir_flags = os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC
        try:
            cur_fd = os.open(root, dir_flags)
        except OSError as exc:
            if _is_symlink_open_error(exc):
                raise CreatorStudioSecurityError("SYMLINK_ASSET_REJECTED", "Symlink workspace root rejected") from exc
            raise CreatorStudioSecurityError("NON_REGULAR_ASSET", f"Workspace root unreadable: {exc}") from exc
        try:
            for seg in parts[:-1]:
                try:
                    next_fd = os.open(seg, dir_flags, dir_fd=cur_fd)
                except OSError as exc:
                    is_sym = _is_symlink_open_error(exc)
                    if not is_sym and exc.errno == errno.ENOTDIR:
                        try:
                            is_sym = stat.S_ISLNK(os.stat(seg, dir_fd=cur_fd, follow_symlinks=False).st_mode)
                        except (OSError, NotImplementedError):
                            pass
                    if is_sym:
                        raise CreatorStudioSecurityError(
                            "SYMLINK_ASSET_REJECTED", "Symlink intermediate directory rejected (O_NOFOLLOW)"
                        ) from exc
                    raise CreatorStudioSecurityError("NON_REGULAR_ASSET", f"Media directory unreadable: {exc}") from exc
                os.close(cur_fd)
                cur_fd = next_fd
            try:
                fd = os.open(parts[-1], os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC, dir_fd=cur_fd)
            except OSError as exc:
                if _is_symlink_open_error(exc):
                    raise CreatorStudioSecurityError(
                        "SYMLINK_ASSET_REJECTED", "Symlink media asset rejected (O_NOFOLLOW)"
                    ) from exc
                raise CreatorStudioSecurityError("NON_REGULAR_ASSET", f"Media asset unreadable: {exc}") from exc
        finally:
            os.close(cur_fd)
    else:
        if _is_link_or_junction(root):
            raise CreatorStudioSecurityError("SYMLINK_ASSET_REJECTED", "Symlink workspace root rejected")
        cur = root
        for seg in parts:
            cur = cur / seg
            if _is_link_or_junction(cur):
                raise CreatorStudioSecurityError("SYMLINK_ASSET_REJECTED", "Symlink media asset rejected (O_NOFOLLOW)")
        try:
            fd = os.open(str(cur), os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC)
        except OSError as exc:
            if _is_symlink_open_error(exc):
                raise CreatorStudioSecurityError("SYMLINK_ASSET_REJECTED", "Symlink media asset rejected (O_NOFOLLOW)") from exc
            raise CreatorStudioSecurityError("NON_REGULAR_ASSET", f"Media asset unreadable: {exc}") from exc

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise CreatorStudioSecurityError("NON_REGULAR_ASSET", "Media asset must be a regular file")
        if st.st_size > max_bytes:
            raise CreatorStudioSecurityError("ASSET_SIZE_CAP_EXCEEDED", f"Asset {st.st_size}B exceeds {max_bytes}B cap")
        chunks: list[bytes] = []
        remaining = max_bytes + 1
        while remaining > 0:
            try:
                buf = os.read(fd, min(65536, remaining))
            except BlockingIOError as exc:
                raise CreatorStudioSecurityError("NON_REGULAR_ASSET", "Blocking media asset rejected") from exc
            if not buf:
                break
            chunks.append(buf)
            remaining -= len(buf)
        data = b"".join(chunks)
        if len(data) > max_bytes:
            raise CreatorStudioSecurityError("ASSET_SIZE_CAP_EXCEEDED", "Asset grew past byte cap during read")
        return data
    finally:
        os.close(fd)
