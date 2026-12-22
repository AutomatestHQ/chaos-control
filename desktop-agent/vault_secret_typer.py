"""Out-of-band vault secret typing bound to the focused origin (#144)."""

from __future__ import annotations

import base64
import errno
import html
import ipaddress
import json
import os
import re
import stat
import threading
from typing import Any, Callable
from urllib.parse import quote, urlsplit

SECRET_ORIGIN_MISMATCH = "SECRET_ORIGIN_MISMATCH"
_ALLOWED_ORIGIN_SCHEMES: frozenset[str] = frozenset({"http", "https"})
_VAULT_LOCK = threading.Lock()


def _default_port(scheme: str) -> int | None:
    if scheme == "https":
        return 443
    if scheme == "http":
        return 80
    return None


def _normalize_origin(raw: str) -> tuple[str, str, int] | None:
    text = str(raw or "").strip()
    if not text or "\\" in text or any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in text):
        return None
    try:
        parsed = urlsplit(text)
        port = parsed.port
    except ValueError:
        return None
    scheme = (parsed.scheme or "").lower()
    if scheme not in _ALLOWED_ORIGIN_SCHEMES:
        return None
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        return None
    host = (parsed.hostname or "").lower()
    if not host or host.endswith(".."):
        return None
    if host.endswith("."):
        host = host[:-1]
    if not host:
        return None
    if ":" in host:
        try:
            host = ipaddress.IPv6Address(host).compressed
        except ValueError:
            return None
    effective_port = port if port is not None else _default_port(scheme)
    if effective_port is None or not (1 <= effective_port <= 65535):
        return None
    return (scheme, host, effective_port)


def _origin_ok(focused: str, allowed: str) -> bool:
    a = _normalize_origin(focused)
    b = _normalize_origin(allowed)
    return a is not None and b is not None and a == b


def type_vault_secret(
    *,
    secret: str,
    focused_origin: str,
    allowed_origin: str,
    typer: Callable[[str], Any],
) -> dict[str, Any]:
    if not _origin_ok(focused_origin, allowed_origin):
        return {"ok": False, "error_code": SECRET_ORIGIN_MISMATCH, "typed": False}
    typer(str(secret))
    return {"ok": True, "typed": True, "origin": allowed_origin}


def _secret_variants(secret: str) -> set[str]:
    raw = str(secret or "")
    if not raw:
        return set()
    blob = raw.encode("utf-8")
    return {
        raw,
        quote(raw, safe=""),
        quote(raw, safe="/"),
        blob.hex(),
        blob.hex().upper(),
        "".join(f"%{b:02x}" for b in blob),
        "".join(f"%{b:02X}" for b in blob),
        base64.b64encode(blob).decode("ascii"),
        json.dumps(raw)[1:-1],
        html.escape(raw, quote=True),
    }


def redact_secret_encodings(text: str, secret: str) -> str:
    out = str(text or "")
    variants = sorted((v for v in _secret_variants(secret) if v), key=len, reverse=True)
    if not variants:
        return out
    pattern = re.compile("|".join(re.escape(v) for v in variants))
    return pattern.sub("[REDACTED]", out)


def mask_password_bboxes(frame: bytearray | bytes, boxes: list[tuple[int, int, int, int]], *, width: int) -> bytes:
    buf = bytearray(frame)
    stride = max(1, int(width))
    for x, y, w, h in boxes:
        for row in range(max(0, y), max(0, y) + max(0, h)):
            start = row * stride + max(0, x)
            end = min(len(buf), start + max(0, w))
            if 0 <= start < len(buf):
                buf[start:end] = b"\x00" * (end - start)
    return bytes(buf)


def _flock_dir(parent: Any) -> int | None:
    if os.name != "posix":
        return None
    import fcntl

    parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    dfd = os.open(parent, flags)
    try:
        fcntl.flock(dfd, fcntl.LOCK_EX)
        return dfd
    except BaseException:
        os.close(dfd)
        raise


def _unflock_dir(dfd: int | None) -> None:
    if dfd is None:
        return
    import fcntl

    try:
        fcntl.flock(dfd, fcntl.LOCK_UN)
    finally:
        os.close(dfd)


class BlindVaultStore:
    """0600 origin-bound blind credential & PIN vault (`cache_policy=NEVER`, 100% `[vault]` redaction)."""

    def __init__(self, path: str | None = None) -> None:
        from pathlib import Path

        if path is not None:
            raw_p = str(path).strip()
            if not raw_p:
                raise ValueError("INVALID_VAULT_PATH")
            self.path = Path(raw_p)
        else:
            self.path = Path.home() / ".chaos-control" / "secrets" / "blind_vault.json"

    def _load(self) -> dict[str, dict[str, str]]:
        limit = 1024 * 1024
        open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
        try:
            fd = os.open(self.path, open_flags)
        except FileNotFoundError:
            return {}
        except OSError as exc:
            if exc.errno in (getattr(errno, "ELOOP", None), getattr(errno, "ENXIO", None)):
                raise ValueError("VAULT_UNSAFE_FILE") from exc
            raise
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise ValueError("VAULT_UNSAFE_FILE")
            if os.name == "posix" and stat.S_IMODE(st.st_mode) != 0o600:
                raise PermissionError("VAULT_INSECURE_MODE")
            if st.st_size > limit:
                raise ValueError("VAULT_TOO_LARGE")
            chunks: list[bytes] = []
            total = 0
            while total <= limit:
                chunk = os.read(fd, min(65536, limit + 1 - total))
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
                if total > limit:
                    raise ValueError("VAULT_TOO_LARGE")
            raw = b"".join(chunks)
        finally:
            os.close(fd)
        if not raw:
            return {}
        try:
            doc = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError("VAULT_CORRUPT") from exc
        entries = doc.get("entries") if isinstance(doc, dict) else None
        if not isinstance(entries, dict):
            raise ValueError("VAULT_CORRUPT")
        return {str(k): dict(v) for k, v in entries.items() if isinstance(v, dict)}

    def _save(self, entries: dict[str, dict[str, str]]) -> None:
        from core.safe_fs import atomic_write_regular_file

        payload = json.dumps({"entries": entries}, separators=(",", ":"), sort_keys=True).encode("utf-8")
        atomic_write_regular_file(self.path, payload, mode=0o600, parent_mode=0o700)

    def put_entry(self, key_name: str, *, value: str, allowed_origin: str, kind: str = "secret") -> None:
        key = str(key_name or "").strip()
        if not key or kind not in {"secret", "pin"} or not isinstance(value, str):
            raise ValueError("INVALID_VAULT_ENTRY")
        if _normalize_origin(allowed_origin) is None:
            raise ValueError("INVALID_VAULT_ORIGIN")
        if kind == "pin" and not (value.isascii() and value.isdigit() and 4 <= len(value) <= 12):
            raise ValueError("INVALID_VAULT_PIN")
        with _VAULT_LOCK:
            dfd = _flock_dir(self.path.parent)
            try:
                entries = self._load()
                entries[key] = {"value": value, "allowed_origin": str(allowed_origin).strip(), "kind": kind}
                self._save(entries)
            finally:
                _unflock_dir(dfd)

    def list_keys(self) -> list[dict[str, str]]:
        """Expose ONLY key names, origin binding, and kind — never raw values."""
        entries = self._load()
        return [
            {"key": k, "allowed_origin": str(v.get("allowed_origin") or ""), "kind": str(v.get("kind") or "secret")}
            for k, v in sorted(entries.items())
        ]

    def redact_vault_text(self, text: str) -> str:
        out = str(text or "")
        all_variants: set[str] = set()
        for entry in self._load().values():
            raw = str(entry.get("value") or "")
            if raw:
                all_variants.update(_secret_variants(raw))
        ordered = sorted((v for v in all_variants if v), key=len, reverse=True)
        if not ordered:
            return out
        pattern = re.compile("|".join(re.escape(v) for v in ordered))
        return pattern.sub("[vault]", out)

    def inject(
        self,
        key_name: str,
        *,
        focused_origin: str,
        typer: Callable[[str], Any],
        expected_kind: str = "secret",
    ) -> dict[str, Any]:
        entries = self._load()
        entry = entries.get(str(key_name or "").strip())
        if entry is None:
            return {"ok": False, "error_code": "VAULT_KEY_NOT_FOUND", "injected": False, "cache_policy": "NEVER"}
        if str(entry.get("kind") or "secret") != expected_kind:
            return {"ok": False, "error_code": "VAULT_KIND_MISMATCH", "injected": False, "cache_policy": "NEVER"}
        allowed_origin = str(entry.get("allowed_origin") or "")
        if not _origin_ok(focused_origin, allowed_origin):
            return {
                "ok": False,
                "error_code": SECRET_ORIGIN_MISMATCH,
                "injected": False,
                "value": "[vault]",
                "cache_policy": "NEVER",
            }
        secret = str(entry.get("value") or "")
        if expected_kind == "pin" and not (secret.isascii() and secret.isdigit() and 4 <= len(secret) <= 12):
            return {"ok": False, "error_code": "INVALID_VAULT_PIN", "injected": False, "cache_policy": "NEVER"}
        try:
            outcome = typer(secret)
        except Exception as exc:
            return {
                "ok": False,
                "error_code": "VAULT_TYPER_FAILED",
                "injected": False,
                "value": "[vault]",
                "cache_policy": "NEVER",
                "error": self.redact_vault_text(str(exc))[:200],
            }
        if isinstance(outcome, dict) and outcome.get("ok") is not True:
            return {
                "ok": False,
                "error_code": str(outcome.get("error_code") or "VAULT_INJECTION_FAILED"),
                "injected": False,
                "value": "[vault]",
                "cache_policy": "NEVER",
                "error": self.redact_vault_text(str(outcome.get("error") or ""))[:200],
            }
        return {
            "ok": True,
            "injected": True,
            "key": str(key_name).strip(),
            "value": "[vault]",
            "origin": allowed_origin,
            "cache_policy": "NEVER",
        }
