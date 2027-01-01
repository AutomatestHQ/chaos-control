"""Pure-stdlib streaming upload caps, single-approval mTLS worker leases,
and O_NOFOLLOW 0600 ephemeral voice clip cleanup guards.

Note: In-place zeroization overwrites logical file blocks prior to unlink; CoW
filesystems and wear-leveling SSDs do not guarantee physical media erasure.
No third-party dependencies. Compatible with Python 3.11-3.14.
"""

from __future__ import annotations

from dataclasses import dataclass
import errno
import hmac
import ipaddress
import os
from pathlib import Path
import re
import stat
import sys
import tempfile
from typing import Any, BinaryIO, Mapping, Sequence
from urllib.parse import urlsplit

# --- Single-Approval Law Constants -------------------------------------------

MAX_APPROVALS = 1
MID_RUN_APPROVALS_ALLOWED = 0
POST_RUN_APPROVALS_ALLOWED = 0

# --- Hard Byte Ceilings ------------------------------------------------------

MAX_CONSENT_AUDIO_BYTES = 25 * 1024 * 1024    # 25 MiB (#5011)
MAX_SUBTITLE_IMPORT_BYTES = 2 * 1024 * 1024   # 2 MiB  (#5010)
MAX_OVSVOICE_BUNDLE_BYTES = 50 * 1024 * 1024  # 50 MiB

UPLOAD_CAP_BY_KIND: dict[str, tuple[int, str]] = {
    "consent_audio": (MAX_CONSENT_AUDIO_BYTES, "OVERSIZED_CONSENT_AUDIO_5011"),
    "subtitle_import": (MAX_SUBTITLE_IMPORT_BYTES, "OVERSIZED_SUBTITLE_IMPORT_5010"),
    "ovsvoice_bundle": (MAX_OVSVOICE_BUNDLE_BYTES, "OVERSIZED_OVSVOICE_BUNDLE"),
}

ORPHAN_TEMP_PREFIXES = (
    "omnivoice_",
    "moss_tts_",
    "cosyvoice_",
    "voxcpm2_",
)

_PIN_SHA256_RE = re.compile(r"^[0-9a-f]{64}\Z")
_PORT_RE = re.compile(r"^(?:[1-9][0-9]{0,4})\Z")
_NUMERIC_LABEL_RE = re.compile(r"^(?:0x[0-9a-f]+|0[0-7]+|[0-9]+)\Z", re.IGNORECASE)
_CTL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_WILDCARD_BINDS = frozenset({"", "*", "0", "::", "[::]", "0:0:0:0:0:0:0:0", "::0"})
_ALLOWED_DEFAULT_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_DENIED_INTERNAL_NAMES = frozenset({
    "onorca.dev",
    "localhost",
    "localhost.localdomain",
    "metadata",
    "metadata.google.internal",
    "host.docker.internal",
    "gateway.docker.internal",
    "host.containers.internal",
})
_DENIED_HOST_SUFFIXES = (".onorca.dev", ".localhost", ".local", ".internal", ".arpa")
_DENIED_INTERNAL_NETS: tuple[ipaddress._BaseNetwork, ...] = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("168.63.129.16/32"),
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("::/96"),
    ipaddress.ip_network("64:ff9b::/96"),
    ipaddress.ip_network("64:ff9b:1::/48"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
)
_DARWIN_SYSTEM_SYMLINKS = frozenset({Path("/var"), Path("/tmp"), Path("/etc")})
_ZERO_CHUNK = b"\x00" * 65_536
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)


def _supports_dir_fd() -> bool:
    return (
        os.name == "posix"
        and os.open in os.supports_dir_fd
        and os.unlink in os.supports_dir_fd
    )


class VoiceGuardError(ValueError):
    """Fail-closed guard error with a stable machine-readable code."""

    def __init__(self, code: str, message: str = "") -> None:
        self.code = code
        super().__init__(message or code)


@dataclass(frozen=True)
class WorkerLeaseDecision:
    allowed: bool
    reason_code: str
    max_approvals: int
    mid_run_approvals_allowed: int
    post_run_approvals_allowed: int
    spki_pin_sha256: str = ""
    bound_host: str = ""


def _deny_lease(reason_code: str, *, bound_host: str = "") -> WorkerLeaseDecision:
    return WorkerLeaseDecision(
        allowed=False,
        reason_code=reason_code,
        max_approvals=MAX_APPROVALS,
        mid_run_approvals_allowed=MID_RUN_APPROVALS_ALLOWED,
        post_run_approvals_allowed=POST_RUN_APPROVALS_ALLOWED,
        bound_host=bound_host,
    )


def enforce_streaming_voice_upload_caps(
    stream: BinaryIO,
    *,
    kind: str,
    chunk_size: int = 65_536,
) -> bytes:
    """Read `stream` in chunks, failing closed BEFORE buffering beyond the kind's byte ceiling."""
    if not isinstance(kind, str) or kind not in UPLOAD_CAP_BY_KIND:
        raise VoiceGuardError("UNSUPPORTED_UPLOAD_KIND", f"Unknown upload kind: {kind!r}")
    if type(chunk_size) is not int or chunk_size <= 0:
        raise ValueError("chunk_size must be a positive integer")
    max_bytes, err_code = UPLOAD_CAP_BY_KIND[kind]

    buf = bytearray()
    total = 0
    while True:
        chunk = stream.read(min(chunk_size, max_bytes - total + 1))
        if not chunk:
            break
        if not isinstance(chunk, (bytes, bytearray)):
            raise VoiceGuardError("INVALID_UPLOAD_CHUNK", "Stream read must return bytes")
        total += len(chunk)
        if total > max_bytes:
            raise VoiceGuardError(
                err_code,
                f"Upload {kind} exceeded hard ceiling of {max_bytes} bytes",
            )
        buf.extend(chunk)
    return bytes(buf)


def _is_non_canonical_numeric_ipv4(host: str) -> bool:
    if ":" in host:
        return False
    labels = host.split(".")
    if not labels or not all(_NUMERIC_LABEL_RE.fullmatch(lbl) for lbl in labels):
        return False
    try:
        canon = str(ipaddress.IPv4Address(host))
    except ValueError:
        return True
    return canon != host


def _is_blocked_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip_obj, ipaddress.IPv6Address):
        if ip_obj.ipv4_mapped is not None and _is_blocked_ip(ip_obj.ipv4_mapped):
            return True
        if ip_obj.sixtofour is not None and _is_blocked_ip(ip_obj.sixtofour):
            return True
        if ip_obj.teredo is not None:
            server_ip, client_ip = ip_obj.teredo
            if _is_blocked_ip(server_ip) or _is_blocked_ip(client_ip):
                return True
    if any(ip_obj in net for net in _DENIED_INTERNAL_NETS if ip_obj.version == net.version):
        return True
    return (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
        or not ip_obj.is_global
    )


def _is_ssrf_blocked_url(raw_url: str) -> bool:
    """Block non-HTTPS, non-ASCII/smuggled, and private/CGNAT/WireServer/mapped/NAT64 URLs.

    Note: callers performing network fetch must still resolve and pin IPs via
    `relay-server/ssrf_and_oauth_guard.py:assert_public_egress_url` to stop DNS rebinding.
    """
    if not isinstance(raw_url, str) or not raw_url or not raw_url.isascii():
        return True
    if _CTL_CHARS_RE.search(raw_url) or any(ch.isspace() for ch in raw_url) or "\\" in raw_url:
        return True
    try:
        parsed = urlsplit(raw_url)
        port = parsed.port
    except ValueError:
        return True
    if parsed.scheme.lower() != "https" or not parsed.netloc:
        return True
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc or "%" in parsed.netloc:
        return True
    if port is not None and not (1 <= port <= 65535):
        return True
    raw_host = (parsed.hostname or "").lower()
    if not raw_host or raw_host.startswith(".") or ".." in raw_host:
        return True
    host = raw_host[:-1] if raw_host.endswith(".") else raw_host
    if (
        not host
        or "%" in host
        or host in _DENIED_INTERNAL_NAMES
        or any(host.endswith(suf) for suf in _DENIED_HOST_SUFFIXES)
        or _is_non_canonical_numeric_ipv4(host)
    ):
        return True
    try:
        ip_obj = ipaddress.ip_address(host)
    except ValueError:
        return False
    return _is_blocked_ip(ip_obj)


def _canonicalize_host_token(token: str) -> str:
    bare = token.strip().strip("[]").rstrip(".").lower()
    try:
        return str(ipaddress.ip_address(bare))
    except ValueError:
        return bare


def _extract_host_header(raw_host: str) -> str | None:
    if not isinstance(raw_host, str) or not raw_host.isascii():
        return None
    text = raw_host
    if not text or "@" in text or "%" in text or _CTL_CHARS_RE.search(text) or any(ch.isspace() for ch in text):
        return None
    if text.startswith("["):
        end = text.find("]")
        if end == -1:
            return None
        tail = text[end + 1 :]
        if tail:
            if not tail.startswith(":") or not _PORT_RE.fullmatch(tail[1:]):
                return None
            port = int(tail[1:])
            if not (1 <= port <= 65535):
                return None
        inner = text[1:end]
        try:
            return str(ipaddress.IPv6Address(inner))
        except ValueError:
            return None
    if text.count(":") == 1:
        host, port_str = text.split(":", 1)
        if not _PORT_RE.fullmatch(port_str):
            return None
        port = int(port_str)
        if not (1 <= port <= 65535):
            return None
        if not host or host.startswith(".") or ".." in host:
            return None
        return _canonicalize_host_token(host)
    if ":" in text or text.startswith(".") or ".." in text:
        return None
    return _canonicalize_host_token(text) or None


def _is_unsafe_bind_host(raw_bind: str) -> bool:
    if not isinstance(raw_bind, str) or not raw_bind.isascii():
        return True
    if _CTL_CHARS_RE.search(raw_bind) or any(ch.isspace() for ch in raw_bind) or "%" in raw_bind:
        return True
    low = raw_bind.lower()
    if low in _WILDCARD_BINDS:
        return True
    if low in ("localhost", "localhost."):
        return False
    is_bracketed = low.startswith("[") and low.endswith("]")
    bare = low[1:-1] if is_bracketed else low
    if ":" in bare and not is_bracketed and bare.count(":") == 1:
        return True  # host:port rejected as bind_host
    if _is_non_canonical_numeric_ipv4(bare):
        return True
    try:
        ip_obj = ipaddress.ip_address(bare)
    except ValueError:
        return True  # fail closed on unparseable/hostname bind targets
    if is_bracketed and ip_obj.version != 6:
        return True
    if ip_obj.is_unspecified:
        return True
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        if ip_obj.ipv4_mapped.is_unspecified:
            return True
    return False


def _validate_str_collection(val: Sequence[str], label: str) -> tuple[str, ...]:
    if isinstance(val, (str, bytes)) or not isinstance(val, (list, tuple, set, frozenset)):
        raise ValueError(f"{label} must be a list, tuple, or set of strings")
    out: list[str] = []
    for item in val:
        if not isinstance(item, str):
            raise ValueError(f"{label} entries must be strings")
        out.append(item)
    return tuple(out)


def authorize_remote_gpu_voice_worker_lease(
    request_meta: Mapping[str, Any],
    *,
    allowed_hosts: Sequence[str] = (),
    allowed_origins: Sequence[str] = (),
    pinned_spki_sha256: str = "",
) -> WorkerLeaseDecision:
    """Validate single-approval mTLS 1.3 + SPKI-pinned worker lease and block cleartext PIN/SSRF."""
    if not isinstance(request_meta, Mapping):
        return _deny_lease("INVALID_REQUEST_META")
    hosts_seq = _validate_str_collection(allowed_hosts, "allowed_hosts")
    origins_seq = _validate_str_collection(allowed_origins, "allowed_origins")

    norm_meta: dict[str, Any] = {}
    for k, v in request_meta.items():
        if not isinstance(k, str) or not k.isascii():
            return _deny_lease("INVALID_REQUEST_META")
        nk = k.lower().replace("-", "_")
        if nk in norm_meta:
            return _deny_lease("DUPLICATE_REQUEST_HEADER")
        norm_meta[nk] = v

    pin_val = norm_meta.get("x_omnivoice_pin")
    hdr_val = norm_meta.get("cleartext_pin_header")
    if ("x_omnivoice_pin" in norm_meta and pin_val is not None and pin_val is not False) or (
        "cleartext_pin_header" in norm_meta and hdr_val is not None and hdr_val is not False
    ):
        return _deny_lease("CLEARTEXT_PIN_SHARE_FORBIDDEN")

    if "bind_host" not in norm_meta or norm_meta["bind_host"] is None:
        bind_host = "127.0.0.1"
    else:
        raw_bind = norm_meta["bind_host"]
        if not isinstance(raw_bind, str):
            return _deny_lease("WILDCARD_BIND_FORBIDDEN_3900")
        bind_host = raw_bind
    if _is_unsafe_bind_host(bind_host):
        return _deny_lease("WILDCARD_BIND_FORBIDDEN_3900", bound_host=bind_host)

    tls_ver = norm_meta.get("tls_version")
    if not isinstance(tls_ver, str) or tls_ver != "TLSv1.3" or norm_meta.get("mtls_verified") is not True:
        return _deny_lease("MTLS_1_3_REQUIRED")

    raw_presented_spki = norm_meta.get("spki_sha256")
    if not isinstance(raw_presented_spki, str) or not isinstance(pinned_spki_sha256, str):
        return _deny_lease("SPKI_PIN_MISMATCH")
    presented_spki = raw_presented_spki.lower()
    expected_spki = pinned_spki_sha256.lower()
    if (
        not _PIN_SHA256_RE.fullmatch(presented_spki)
        or not _PIN_SHA256_RE.fullmatch(expected_spki)
        or not hmac.compare_digest(presented_spki, expected_spki)
    ):
        return _deny_lease("SPKI_PIN_MISMATCH")

    schema = norm_meta.get("envelope_schema")
    if not isinstance(schema, str) or schema != "3.2":
        return _deny_lease("ENVELOPE_V3_2_REQUIRED")

    raw_approvals = norm_meta.get("approvals_requested", 1)
    if type(raw_approvals) is not int or raw_approvals != MAX_APPROVALS:
        return _deny_lease("EXCEEDS_SINGLE_APPROVAL_LAW")

    valid_hosts = {_canonicalize_host_token(h) for h in (hosts_seq or tuple(_ALLOWED_DEFAULT_HOSTS))}
    raw_host_hdr = norm_meta.get("host_header")
    parsed_host = _extract_host_header(raw_host_hdr) if isinstance(raw_host_hdr, str) else None
    if not parsed_host or parsed_host not in valid_hosts:
        return _deny_lease("DNS_REBINDING_HOST_BLOCKED")

    if "origin_header" in norm_meta and norm_meta["origin_header"] is not None:
        origin = norm_meta["origin_header"]
        if not isinstance(origin, str) or not origin or origin.lower() == "null" or not origins_seq or origin not in origins_seq:
            return _deny_lease("DISALLOWED_ORIGIN_HEADER")

    if "import_url" in norm_meta and norm_meta["import_url"] is not None:
        raw_import = norm_meta["import_url"]
        if not isinstance(raw_import, str) or not raw_import or _is_ssrf_blocked_url(raw_import):
            return _deny_lease("SSRF_PRIVATE_IP_BLOCKED")

    return WorkerLeaseDecision(
        allowed=True,
        reason_code="LEASE_AUTHORIZED",
        max_approvals=MAX_APPROVALS,
        mid_run_approvals_allowed=MID_RUN_APPROVALS_ALLOWED,
        post_run_approvals_allowed=POST_RUN_APPROVALS_ALLOWED,
        spki_pin_sha256=presented_spki,
        bound_host=bind_host,
    )


def _validate_filename_affix(value: str, label: str) -> str:
    if (
        not isinstance(value, str)
        or "/" in value
        or "\\" in value
        or ".." in value
        or _CTL_CHARS_RE.search(value)
    ):
        raise VoiceGuardError("INVALID_TEMP_CLIP_NAME", f"Unsafe {label}: {value!r}")
    return value


def _validate_dir_arg(raw_dir: Path | str, label: str) -> Path:
    if not isinstance(raw_dir, (str, Path)):
        raise VoiceGuardError("INVALID_TEMP_DIR", f"{label} must be a path or string")
    raw_str = str(raw_dir)
    if not raw_str or "\x00" in raw_str or ".." in Path(raw_str).parts:
        raise VoiceGuardError("INVALID_TEMP_DIR", f"Unsafe {label}: {raw_dir!r}")
    return Path(raw_str)


def _assert_no_symlink_components(path: Path) -> None:
    abs_path = Path(os.path.abspath(str(path)))
    for node in (abs_path, *abs_path.parents):
        if sys.platform == "darwin" and node in _DARWIN_SYSTEM_SYMLINKS:
            continue
        if node.is_symlink():
            raise VoiceGuardError("SYMLINK_TEMP_DIR_FORBIDDEN", f"Refusing symlink path component: {node}")


class EphemeralVoiceClipGuard:
    """Context-managed 0600 O_NOFOLLOW temp reference clip with zeroize-on-exit & orphan sweep."""

    def __init__(
        self,
        clip_bytes: bytes,
        *,
        temp_dir: Path | str | None = None,
        app_install_dir: Path | str | None = None,
        prefix: str = "omnivoice_",
        suffix: str = ".wav",
    ) -> None:
        if not isinstance(clip_bytes, (bytes, bytearray)):
            raise VoiceGuardError("INVALID_CLIP_BYTES", "clip_bytes must be bytes or bytearray")
        self._clip_bytes = bytes(clip_bytes)
        self._temp_dir = (
            _validate_dir_arg(temp_dir, "temp_dir")
            if temp_dir is not None
            else Path(tempfile.gettempdir())
        )
        self._app_install_dir = (
            _validate_dir_arg(app_install_dir, "app_install_dir").resolve()
            if app_install_dir is not None
            else None
        )
        self._prefix = _validate_filename_affix(prefix, "prefix")
        self._suffix = _validate_filename_affix(suffix, "suffix")
        self.path: Path | None = None
        self._expected_id: tuple[int, int] | None = None

    def _assert_not_in_app_install_dir(self, candidate: Path) -> None:
        if self._app_install_dir is not None:
            resolved = candidate.resolve()
            if resolved == self._app_install_dir or self._app_install_dir in resolved.parents:
                raise VoiceGuardError(
                    "TEMP_CLIP_INSIDE_APP_INSTALL_DIR_4962",
                    f"Refusing path inside app_install_dir: {resolved}",
                )

    def __enter__(self) -> Path:
        _assert_no_symlink_components(self._temp_dir)
        self._assert_not_in_app_install_dir(self._temp_dir)
        self._temp_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        fname = f"{self._prefix}{os.getpid()}_{os.urandom(8).hex()}{self._suffix}"
        target = self._temp_dir / fname
        self._assert_not_in_app_install_dir(target)

        if _supports_dir_fd():
            dfd = os.open(str(self._temp_dir), os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC)
            created = False
            expected_id: tuple[int, int] | None = None
            try:
                flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW | _O_CLOEXEC
                fd = os.open(fname, flags, 0o600, dir_fd=dfd)
                created = True
                fd_to_close: int | None = fd
                try:
                    os.fchmod(fd, 0o600)
                    fst = os.fstat(fd)
                    expected_id = (fst.st_dev, fst.st_ino)
                    # os.fdopen takes ownership of fd immediately (and closes it on error in CPython);
                    # clear fd_to_close before calling so except never double-closes a reused fd (#443/#424).
                    fd_to_close = None
                    fh = os.fdopen(fd, "wb")
                except BaseException:
                    if fd_to_close is not None:
                        os.close(fd_to_close)
                    raise
                with fh:
                    fh.write(self._clip_bytes)
                    fh.flush()
                    os.fsync(fh.fileno())
            except BaseException:
                if created:
                    self._zeroize_and_unlink(target, dir_fd=dfd, name=fname, expected_id=expected_id)
                raise
            finally:
                os.close(dfd)
        else:
            expected_id = None
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW | _O_CLOEXEC
            fd = os.open(str(target), flags, 0o600)
            fd_to_close_fallback: int | None = fd
            try:
                if hasattr(os, "fchmod"):
                    os.fchmod(fd, 0o600)
                fst = os.fstat(fd)
                expected_id = (fst.st_dev, fst.st_ino)
                fd_to_close_fallback = None
                fh = os.fdopen(fd, "wb")
            except BaseException:
                if fd_to_close_fallback is not None:
                    os.close(fd_to_close_fallback)
                self._zeroize_and_unlink(target, expected_id=expected_id)
                raise
            try:
                with fh:
                    fh.write(self._clip_bytes)
                    fh.flush()
                    os.fsync(fh.fileno())
            except BaseException:
                self._zeroize_and_unlink(target, expected_id=expected_id)
                raise
        self._expected_id = expected_id
        self.path = target
        return target

    @staticmethod
    def _zeroize_and_unlink(
        target: Path,
        *,
        dir_fd: int | None = None,
        name: str | None = None,
        expected_id: tuple[int, int] | None = None,
    ) -> bool:
        use_dir_fd = dir_fd is not None and name is not None and _supports_dir_fd()
        leaf = name if use_dir_fd and name is not None else str(target)
        try:
            st = os.lstat(leaf, dir_fd=dir_fd) if use_dir_fd else os.lstat(leaf)
            if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
                return False
            if expected_id is not None and (st.st_dev, st.st_ino) != expected_id:
                return False
            flags = os.O_WRONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC
            fd = os.open(leaf, flags, dir_fd=dir_fd) if use_dir_fd else os.open(leaf, flags)
            try:
                fst = os.fstat(fd)
                if not stat.S_ISREG(fst.st_mode) or fst.st_nlink != 1:
                    return False
                if expected_id is not None and (fst.st_dev, fst.st_ino) != expected_id:
                    return False
                remaining = fst.st_size
                while remaining > 0:
                    step = min(remaining, len(_ZERO_CHUNK))
                    written = os.write(fd, _ZERO_CHUNK[:step])
                    if written <= 0:
                        raise OSError(errno.EIO, "incomplete zeroize write")
                    remaining -= written
                os.fsync(fd)
                cur_st = os.lstat(leaf, dir_fd=dir_fd) if use_dir_fd else os.lstat(leaf)
                if (cur_st.st_dev, cur_st.st_ino) != (fst.st_dev, fst.st_ino) or cur_st.st_nlink != 1:
                    return False
                if use_dir_fd:
                    os.unlink(leaf, dir_fd=dir_fd)
                else:
                    os.unlink(leaf)
                return True
            finally:
                os.close(fd)
        except OSError as exc:
            if exc.errno in (errno.ENOENT, errno.ELOOP, errno.ENXIO):
                return False
            raise

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        clip_path = self.path
        expected_id = self._expected_id
        self.path = None
        self._expected_id = None
        if clip_path is None:
            return
        if _supports_dir_fd():
            try:
                dfd = os.open(str(clip_path.parent), os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC)
            except OSError as exc:
                if exc.errno in (errno.ENOENT, errno.ELOOP, errno.ENOTDIR):
                    return
                raise
            try:
                self._zeroize_and_unlink(clip_path, dir_fd=dfd, name=clip_path.name, expected_id=expected_id)
            finally:
                os.close(dfd)
        else:
            self._zeroize_and_unlink(clip_path, expected_id=expected_id)

    @classmethod
    def sweep_orphaned_temp_clips(
        cls,
        temp_dir: Path | str,
        *,
        app_install_dir: Path | str | None = None,
    ) -> list[str]:
        """Sweep orphaned regular single-link engine temp clips while refusing symlinks and app_install_dir."""
        tdir = _validate_dir_arg(temp_dir, "temp_dir")
        _assert_no_symlink_components(tdir)
        install_resolved = (
            _validate_dir_arg(app_install_dir, "app_install_dir").resolve()
            if app_install_dir is not None
            else None
        )
        if install_resolved is not None:
            resolved = tdir.resolve()
            if resolved == install_resolved or install_resolved in resolved.parents:
                raise VoiceGuardError(
                    "TEMP_CLIP_INSIDE_APP_INSTALL_DIR_4962",
                    f"Refusing to sweep inside app_install_dir: {resolved}",
                )
        if not tdir.exists():
            return []
        if not tdir.is_dir():
            raise VoiceGuardError("INVALID_TEMP_DIR", f"temp_dir is not a directory: {tdir}")
        removed: list[str] = []
        dfd = os.open(str(tdir), os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC) if _supports_dir_fd() else None
        try:
            names = os.listdir(dfd) if dfd is not None else [e.name for e in tdir.iterdir()]
            for name in names:
                if not name.startswith(ORPHAN_TEMP_PREFIXES):
                    continue
                entry = tdir / name
                try:
                    est = os.lstat(name, dir_fd=dfd) if dfd is not None else os.lstat(entry)
                except OSError:
                    continue
                if not stat.S_ISREG(est.st_mode) or est.st_nlink != 1:
                    continue
                if install_resolved is not None:
                    try:
                        entry_resolved = entry.resolve()
                    except OSError:
                        continue
                    if entry_resolved == install_resolved or install_resolved in entry_resolved.parents:
                        raise VoiceGuardError(
                            "TEMP_CLIP_INSIDE_APP_INSTALL_DIR_4962",
                            f"Refusing to sweep inside app_install_dir: {entry_resolved}",
                        )
                if cls._zeroize_and_unlink(entry, dir_fd=dfd, name=name, expected_id=(est.st_dev, est.st_ino)):
                    removed.append(name)
        finally:
            if dfd is not None:
                os.close(dfd)
        return sorted(removed)
