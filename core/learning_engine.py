#!/usr/bin/env python3
"""
learning_engine.py - Continuous Zero-PII Self-Learning Engine for ChaosControl v4.0.0.

Lifecycle (`Observe -> Verify -> Codify -> Reuse`):
  1. `scrub_sensitive_telemetry`: client-side scrubber stripping `password=True` node values,
     secrets/tokens/PATs/cookies/Bearer headers, emails, private keys, and 6-digit OTP phrases
     BEFORE writing any playbook or digest to disk.
  2. Per-device playbooks (`playbooks/<nickname>/<app_or_domain>.json`, `0600`).
  3. Automatic Failure-to-Recovery Promotion: when Attempt 1 fails and Attempt 2 succeeds on a
     verified run, demotes Attempt 1 into `known_antipatterns` and promotes Attempt 2 to
     `primary_strategy`.
  4. Learned `preferred_device_by_app` routing table + concise `render_memory_digest()`.
"""

from __future__ import annotations

import copy
import hashlib
import json
import math
import os
import re
import time
from pathlib import Path
from typing import Any, Callable, Mapping

from core.safe_fs import atomic_write_regular_file, read_regular_file
from core.linear_jwt_scrubber import scrub_jwts_linear

_SENSITIVE_FIELD_NAMES: frozenset[str] = frozenset({
    "password",
    "passwd",
    "passcode",
    "pin",
    "secret",
    "client_secret",
    "relay_secret",
    "relay_secret_hex",
    "e2ee_master_key",
    "e2ee_master_key_hex",
    "token",
    "access_token",
    "refresh_token",
    "id_token",
    "api_key",
    "apikey",
    "authorization",
    "cookie",
    "set-cookie",
    "otp",
    "totp",
    "mfa_code",
    "verification_code",
    "cvv",
    "cvc",
    "ssn",
    "private_key",
    "signing_priv_pem",
})

_PEM_BLOCK_RE = re.compile(
    "-----BEGIN " + r"[A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
)
_INLINE_SECRET_RE = re.compile(
    r"(?:"
    r"Bearer\s+[A-Za-z0-9._~+/-]+=*"
    r"|ghp_[A-Za-z0-9]{20,}"
    r"|github_pat_[A-Za-z0-9_]{20,}"
    r"|AIza[0-9A-Za-z_-]{35}"
    r"|GOCSPX-[A-Za-z0-9_-]{10,}"
    r"|ya29\.[0-9A-Za-z_-]{20,}"
    r")"
)
_EMAIL_RE = re.compile(r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?![A-Za-z0-9-])")
_OTP_CONTEXT_RE = re.compile(
    r"(?i)\b(?:otp|passcode|pin|verification|2fa|mfa|(?<!<)(?<!<\/)code(?!>))\b([^\d]{0,16})\b(\d{4,8})\b"
)
_CARD_DIGITS_RE = re.compile(r"(?<!\d)\d(?:[ -]{0,2}\d){12,18}(?!\d)")
_TIMESTAMP_KEY_NAME_RE = re.compile(
    r"(?i)^(?:added_?on|updated_?on|created_?at|modified_?at|deleted_?at|timestamp|epoch|[a-z0-9_]+_(?:ms|us|ns|ts|time))$"
)
# Identifier length is capped because scrub only inspects a 64-char prefix window.
_TIMESTAMP_KEY_PREFIX_RE = re.compile(
    r"""(?i)(?:added_?on|updated_?on|created_?at|modified_?at|deleted_?at|timestamp|epoch|[a-z0-9_]{1,64}_(?:ms|us|ns|ts|time))["']?\s*[:=]\s*["']?$"""
)
_FILENAME_PREFIX_RE = re.compile(r"[A-Za-z0-9_]-$")
_FILENAME_SUFFIX_RE = re.compile(r"^(?:\.(?:txt|json|patch|log|tmp|bin|xml|png|jpg|jpeg|csv|bak)\b|-[A-Za-z0-9_])")
_ISSUE_BACKUP_PREFIX_RE = re.compile(r"(?i)issue-$")
_ISSUE_BACKUP_TOKEN_RE = re.compile(r"^\d{1,8}-[12]\d{12}$")
_ISSUE_BACKUP_SUFFIX_RE = re.compile(r"""^\.(?:json|patch)(?:$|[\s),;\"'`>\]}])""")
_URL_MEDIA_ID_PREFIX_RE = re.compile(
    r"(?i)https?://[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+(?::\d{1,5})?"
    r"(?:/[A-Za-z0-9._~%-]{1,64}){0,2}"
    r"/(?:reel|reels|videos|posts|status|statuses|share/r|share/v|photo|photos|media)"
    r"/(?:[A-Za-z0-9._~%-]{1,64}/)?$"
)
_URL_MEDIA_ID_SUFFIX_RE = re.compile(r"^(?:$|[/?#\s),;\"'>])")
_HEX_CHARS = frozenset("0123456789abcdefABCDEF")
_SAFE_SLUG_RE = re.compile(r"[^a-z0-9._-]+")


_MAX_LEARNING_BYTES = 1024 * 1024
_MAX_DEMOTED_STRATEGIES = 20
_MAX_THREE_TIER_LOCATORS = 256
_THREE_TIER_SCHEMA = "chaos-three-tier-locator-playbook/v4.1"
_THREE_TIER_STRATEGIES: frozenset[str] = frozenset({"ACCESSIBILITY_ID", "ROLE_NAME", "XPATH"})
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_SIG_HASH_RE = re.compile(r"^[0-9a-f]{8,64}$")
_PHONE_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:\+\d{1,3}[\s.-]?)?(?:\(\d{2,4}\)[\s.-]?|\d{2,4}[\s.-])\d{3,4}[\s.-]\d{3,4}(?![A-Za-z0-9])"
    r"|(?<![A-Za-z0-9])\+\d{7,15}(?![A-Za-z0-9])"
)
_INLINE_KV_SECRET_RE = re.compile(
    r"""(?i)(?<![A-Za-z0-9])(password|passwd|passcode|otp|totp|pin|cvv|cvc|cookie|ssn|token|api[_-]?key|secret)\s*[:=]\s*(?:(["'])((?:(?s:\\.)|(?!\2)[^\\])+)\2|([^\s,;\"']+))"""
)
_BASIC_AUTH_RE = re.compile(
    r"(?i:(?<![A-Za-z0-9])(authorization\s*[:=]\s*basic)\s+)(?=[A-Za-z0-9+/=]{4,}(?![A-Za-z0-9+/=]))[A-Za-z0-9+/]+={0,2}"
    r"|(?i:(?<![A-Za-z0-9])(basic)\s+)(?=[A-Za-z0-9+/=]{4,}(?![A-Za-z0-9+/=]))(?=[A-Za-z0-9+/=]*(?:[0-9+/]|[a-z][A-Z]|[A-Z]{2}[a-z]|={1,2}(?![A-Za-z0-9+/=])))[A-Za-z0-9+/]+={0,2}"
)
_RAW_UDID_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9])(?:[0-9a-f]{40}|[0-9a-f]{8}-[0-9a-f]{16}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?![A-Za-z0-9])"
)
_MAX_ANTIPATTERNS = 50
_MAX_SCRUB_DEPTH = 64
_MAX_SCRUB_CHARS = 65_536


def _luhn_valid(digits: str) -> bool:
    if not (13 <= len(digits) <= 19) or not digits.isdigit() or len(set(digits)) == 1:
        return False
    total = 0
    for idx, ch in enumerate(reversed(digits)):
        d = ord(ch) - 48
        if idx % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return (total % 10) == 0


def _is_embedded_in_hex_token(src: str, start: int, end: int) -> bool:
    """Return True iff the matched digit run is embedded inside a pure hex digest token (e.g., 40-hex Git SHA)."""
    left = start
    while left > 0 and src[left - 1] in _HEX_CHARS and (start - left) < 64:
        left -= 1
    right = end
    n = len(src)
    while right < n and src[right] in _HEX_CHARS and (right - end) < 64:
        right += 1
    # Must be bounded by non-alnum so words like "card4532..." or "4532...USD" still redact.
    if left > 0 and src[left - 1].isalnum():
        return False
    if right < n and src[right].isalnum():
        return False
    token = src[left:right]
    if len(token) < 32:
        return False
    # Must contain at least one hex letter a-f/A-F adjacent to or within the token.
    return any(ch.isalpha() for ch in token)


def _redact_luhn_pan(match: re.Match[str], *, parent_key: str = "") -> str:
    raw = match.group(0)
    has_sep = (" " in raw) or ("-" in raw)
    digits = raw.replace(" ", "").replace("-", "")
    if not _luhn_valid(digits):
        return raw
    src = match.string
    prefix = src[max(0, match.start() - 64) : match.start()]
    suffix = src[match.end() : match.end() + 16]
    # Preserve digit runs embedded inside pure hex digest tokens (e.g., 40-hex Git SHAs).
    if not has_sep and _is_embedded_in_hex_token(src, match.start(), match.end()):
        return raw
    # Preserve GitHub broker backup filename tokens: issue-<digits>-<13digit_epoch>.json / .patch.
    if (
        _ISSUE_BACKUP_PREFIX_RE.search(prefix)
        and _ISSUE_BACKUP_TOKEN_RE.fullmatch(raw)
        and _ISSUE_BACKUP_SUFFIX_RE.search(suffix)
    ):
        return raw
    if not has_sep:
        url_prefix = src[max(0, match.start() - 160) : match.start()]
        if _URL_MEDIA_ID_PREFIX_RE.search(url_prefix) and _URL_MEDIA_ID_SUFFIX_RE.search(suffix):
            return raw
        if len(digits) == 13 and digits[0] in ("1", "2"):
            if (parent_key and _TIMESTAMP_KEY_NAME_RE.fullmatch(parent_key.strip())) or _TIMESTAMP_KEY_PREFIX_RE.search(prefix):
                return raw
        if len(digits) in (13, 19) and digits[0] == "1":
            if _FILENAME_PREFIX_RE.search(prefix) or _FILENAME_SUFFIX_RE.search(suffix):
                return raw
    return "[REDACTED_PAN]"


def _write_0600(path: Path, text: str) -> None:
    atomic_write_regular_file(path, text.encode("utf-8"), mode=0o600)


_DEVTOOLS_WS_URL_RE = re.compile(
    r"(?i)(wss?://(?:127\.0\.0\.1|localhost|\[::1\]|::1):\d+/devtools/browser/)[A-Za-z0-9._-]+"
)


def _scrub_string(val: str, *, parent_key: str = "") -> str:
    out = _PEM_BLOCK_RE.sub("[REDACTED_PRIVATE_KEY]", val)
    out = _DEVTOOLS_WS_URL_RE.sub(r"\1[REDACTED]", out)
    out = scrub_jwts_linear(out)
    out = _INLINE_SECRET_RE.sub("[REDACTED_TOKEN]", out)
    out = _EMAIL_RE.sub("[REDACTED_EMAIL]", out)
    out = _OTP_CONTEXT_RE.sub(lambda m: m.group(0)[: len(m.group(0)) - len(m.group(2))] + "[REDACTED_OTP]", out)
    out = _CARD_DIGITS_RE.sub(lambda m: _redact_luhn_pan(m, parent_key=parent_key), out)
    try:
        from urllib.parse import unquote

        decoded = unquote(out)
        if decoded != out:
            decoded_scrubbed = _DEVTOOLS_WS_URL_RE.sub(r"\1[REDACTED]", decoded)
            decoded_scrubbed = _INLINE_SECRET_RE.sub("[REDACTED_TOKEN]", scrub_jwts_linear(decoded_scrubbed))
            decoded_scrubbed = _INLINE_KV_SECRET_RE.sub(lambda m: f"{m.group(1)}=[REDACTED]", decoded_scrubbed)
            if decoded_scrubbed != decoded:
                return "[REDACTED]"
    except Exception:
        pass
    return out


def scrub_sensitive_telemetry(payload: Any, *, _parent_key: str = "", _depth: int = 0) -> Any:
    """
    Recursively scrub passwords, `password=True` UI nodes, tokens, Bearer headers, emails,
    OTPs, and PANs from execution traces before saving any self-learning artifact.
    """
    if _depth > _MAX_SCRUB_DEPTH:
        return "[REDACTED]"
    if payload is None or isinstance(payload, (bool, int, float)):
        return payload
    if isinstance(payload, str):
        if len(payload) > _MAX_SCRUB_CHARS:
            return "[REDACTED]"
        return _scrub_string(payload, parent_key=_parent_key)
    if isinstance(payload, (list, tuple)):
        return [scrub_sensitive_telemetry(item, _depth=_depth + 1) for item in payload]
    if isinstance(payload, Mapping):
        role_low = str(payload.get("role", "")).strip().lower()
        subrole_low = str(payload.get("subrole", "")).strip().lower()
        is_pw_node = bool(
            payload.get("password") is True
            or payload.get("is_password") is True
            or payload.get("isPassword") is True
            or payload.get("protected") is True
            or str(payload.get("input_type", "")).lower() == "password"
            or str(payload.get("type", "")).lower() == "password"
            or role_low in ("password text", "axsecuretextfield")
            or subrole_low == "axsecuretextfield"
        )
        cleaned: dict[str, Any] = {}
        for raw_k, raw_v in payload.items():
            key_str = str(raw_k)
            key_low = key_str.strip().lower()
            if key_low in ("password", "is_password", "ispassword") and isinstance(raw_v, bool):
                cleaned[key_str] = raw_v
                continue
            if key_low in _SENSITIVE_FIELD_NAMES or any(
                tok in key_low for tok in ("secret", "token", "apikey", "api_key", "passwd", "private_key")
            ):
                cleaned[key_str] = "[REDACTED]"
                continue
            if is_pw_node and key_low in (
                "text",
                "value",
                "hint",
                "desc",
                "content_description",
                "contentdescription",
            ):
                cleaned[key_str] = "[REDACTED_PASSWORD]"
                continue
            cleaned[key_str] = scrub_sensitive_telemetry(raw_v, _parent_key=key_str, _depth=_depth + 1)
        return cleaned
    return _scrub_string(str(payload))


def _slugify_app(app_or_domain: str) -> str:
    clean = (app_or_domain or "general").strip().lower()
    if "://" in clean:
        clean = clean.split("://", 1)[1].split("/", 1)[0]
    slug = _SAFE_SLUG_RE.sub("_", clean).strip("._-")
    return slug[:80] if slug else "general"


def _strategy_fingerprint(strategy: dict[str, Any]) -> str:
    canonical = json.dumps(strategy, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()[:16]


def _scrub_locator_text(val: str) -> str:
    if len(val) > _MAX_SCRUB_CHARS:
        return "[REDACTED]"
    out = _scrub_string(val)
    out = _INLINE_KV_SECRET_RE.sub(lambda m: f"{m.group(1)}=[REDACTED]", out)
    out = _BASIC_AUTH_RE.sub(lambda m: f"{m.group(1) or m.group(2)} [REDACTED]", out)
    out = _RAW_UDID_RE.sub("[REDACTED_UDID]", out)
    out = _PHONE_RE.sub("[REDACTED_PHONE]", out)
    return out


def scrub_portfolio_payload(payload: Any, *, _depth: int = 0) -> Any:
    """Recursively scrub secrets, inline KV creds, Basic auth, emails, tokens, UDIDs, and phones."""
    base = scrub_sensitive_telemetry(payload) if _depth == 0 else payload
    if _depth > _MAX_SCRUB_DEPTH:
        return "[REDACTED]"
    if base is None or isinstance(base, (bool, int, float)):
        return base
    if isinstance(base, str):
        if len(base) > _MAX_SCRUB_CHARS:
            return "[REDACTED]"
        return _scrub_locator_text(base)
    if isinstance(base, (list, tuple)):
        return [scrub_portfolio_payload(item, _depth=_depth + 1) for item in base]
    if isinstance(base, Mapping):
        return {
            _scrub_locator_text(str(k)): scrub_portfolio_payload(v, _depth=_depth + 1)
            for k, v in base.items()
        }
    return _scrub_locator_text(str(base))


def _require_non_bool_int(val: Any, name: str, *, minimum: int = 0) -> int:
    if isinstance(val, bool) or not isinstance(val, int):
        raise ValueError(f"{name} must be a non-bool int")
    if val < minimum:
        raise ValueError(f"{name} must be >= {minimum}")
    return val


def _require_bounded_float(
    val: Any,
    name: str,
    *,
    lo: float = 0.0,
    hi: float = 1.0,
    exclusive_lo: bool = False,
) -> float:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise ValueError(f"{name} must be a finite non-bool number")
    fval = float(val)
    if not math.isfinite(fval):
        raise ValueError(f"{name} must be finite")
    if (fval <= lo if exclusive_lo else fval < lo) or fval > hi:
        op = ">" if exclusive_lo else ">="
        raise ValueError(f"{name} must satisfy {op} {lo} and <= {hi}")
    return fval


def _validate_tier1_a11y(raw: dict[str, Any], *, prev_hit_count: int) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise ValueError("tier1_a11y must be a dict")
    scrubbed = scrub_sensitive_telemetry(raw)
    strategy = str(scrubbed.get("strategy") or "").strip().upper()
    if strategy not in _THREE_TIER_STRATEGIES:
        raise ValueError(f"tier1_a11y.strategy must be one of {sorted(_THREE_TIER_STRATEGIES)}")
    value_raw = scrubbed.get("value")
    if not isinstance(value_raw, str) or not value_raw.strip():
        raise ValueError("tier1_a11y.value must be a non-empty string")
    hit_count = (
        _require_non_bool_int(raw["hit_count"], "tier1_a11y.hit_count", minimum=0)
        if "hit_count" in raw
        else prev_hit_count + 1
    )
    return {
        "strategy": strategy,
        "value": _scrub_locator_text(value_raw.strip()),
        "hit_count": hit_count,
    }


def _validate_tier2_oculix(raw: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise ValueError("tier2_oculix must be a dict")
    scrubbed = scrub_sensitive_telemetry(raw)
    ocr_raw = scrubbed.get("ocr_anchor")
    if not isinstance(ocr_raw, str):
        raise ValueError("tier2_oculix.ocr_anchor must be a string")
    sha_raw = str(raw.get("template_sha256") or "").strip().lower()
    if not _HEX64_RE.fullmatch(sha_raw):
        raise ValueError("tier2_oculix.template_sha256 must be a 64-char hex digest")
    scale = _require_bounded_float(
        raw.get("capture_backing_scale"),
        "tier2_oculix.capture_backing_scale",
        lo=0.0,
        hi=16.0,
        exclusive_lo=True,
    )
    sim_floor = _require_bounded_float(
        raw.get("similarity_floor"),
        "tier2_oculix.similarity_floor",
        lo=0.0,
        hi=1.0,
    )
    return {
        "ocr_anchor": _scrub_locator_text(ocr_raw.strip()),
        "template_sha256": sha_raw,
        "capture_backing_scale": scale,
        "similarity_floor": sim_floor,
    }


def _validate_tier3_norm_coords(raw: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise ValueError("tier3_norm_coords must be a dict")
    rx = _require_bounded_float(raw.get("rx"), "tier3_norm_coords.rx", lo=0.0, hi=1.0)
    ry = _require_bounded_float(raw.get("ry"), "tier3_norm_coords.ry", lo=0.0, hi=1.0)
    bounds_raw = raw.get("safe_bounds_ratio")
    if not isinstance(bounds_raw, (list, tuple)) or len(bounds_raw) != 4:
        raise ValueError("tier3_norm_coords.safe_bounds_ratio must be a 4-item [x1, y1, x2, y2] sequence")
    x1, y1, x2, y2 = (
        _require_bounded_float(bounds_raw[i], f"tier3_norm_coords.safe_bounds_ratio[{i}]", lo=0.0, hi=1.0)
        for i in range(4)
    )
    if x1 > x2 or y1 > y2:
        raise ValueError("tier3_norm_coords.safe_bounds_ratio must satisfy x1 <= x2 and y1 <= y2")
    return {
        "rx": rx,
        "ry": ry,
        "safe_bounds_ratio": [x1, y1, x2, y2],
    }


class LearningEngine:
    """
    Zero-PII Self-Learning Playbook & Device-Preference Engine (`Observe -> Verify -> Codify -> Reuse`).
    """

    def __init__(self, base_dir: str | Path) -> None:
        self.base_dir = Path(base_dir).expanduser().resolve()
        self.playbooks_dir = self.base_dir / "playbooks"
        self.prefs_path = self.base_dir / "routing_preferences.json"
        self.base_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.playbooks_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        self._act_cache = None

    def act_cache(self):
        from core.playbook_cache import PlaybookActCache

        if self._act_cache is None:
            self._act_cache = PlaybookActCache(self.base_dir / "playbook_act_cache.sqlite3")
        return self._act_cache

    def _playbook_path(self, nickname: str, app_or_domain: str) -> Path:
        nick_slug = _slugify_app(nickname)
        app_slug = _slugify_app(app_or_domain)
        return self.playbooks_dir / nick_slug / f"{app_slug}.json"

    def _load_prefs(self) -> dict[str, Any]:
        if os.path.lexists(self.prefs_path):
            raw = read_regular_file(self.prefs_path, limit=_MAX_LEARNING_BYTES)
            if raw is not None:
                if os.name == "posix":
                    os.chmod(self.prefs_path, 0o600)
                doc = json.loads(raw.decode("utf-8"))
                if isinstance(doc, dict):
                    return doc
        return {
            "schema": "chaos-routing-preferences/v3",
            "preferred_device_by_app": {},
            "device_success_counts": {},
        }

    def _save_prefs(self, prefs: dict[str, Any]) -> None:
        _write_0600(self.prefs_path, json.dumps(prefs, indent=2, sort_keys=True, ensure_ascii=False) + "\n")

    def get_preferred_device_map(self) -> dict[str, str]:
        prefs = self._load_prefs()
        raw = prefs.get("preferred_device_by_app", {})
        return {str(k).lower(): str(v).lower() for k, v in raw.items()} if isinstance(raw, dict) else {}

    def record_execution_trace(
        self,
        *,
        nickname: str,
        slot: str,
        app_or_domain: str,
        goal_key: str,
        attempts: list[dict[str, Any]],
        verified_success: bool,
        now_ms: int | None = None,
    ) -> dict[str, Any]:
        """
        Observe & verify an execution trace, scrubbing sensitive telemetry first.
        Only verified successes (`verified_success=True`) codify/promote `primary_strategy`
        and update `preferred_device_by_app`. Failed earlier attempts in a recovered run are
        demoted into `known_antipatterns`.
        """
        ts_ms = int(now_ms if now_ms is not None else round(time.time() * 1000))
        clean_nick = (nickname or "").strip().lower()
        clean_slot = (slot or "").strip().lower()
        app_key = (app_or_domain or "general").strip().lower()
        clean_goal = _scrub_string((goal_key or "default").strip())

        scrubbed_attempts: list[dict[str, Any]] = scrub_sensitive_telemetry(attempts or [])
        pb_path = self._playbook_path(clean_nick, app_key)
        if os.path.lexists(pb_path):
            raw = read_regular_file(pb_path, limit=_MAX_LEARNING_BYTES)
            if raw is not None:
                if os.name == "posix":
                    os.chmod(pb_path, 0o600)
                loaded = json.loads(raw.decode("utf-8"))
                playbook = loaded if isinstance(loaded, dict) else {
                    "schema": "chaos-device-playbook/v3",
                    "nickname": clean_nick,
                    "slot": clean_slot,
                    "app_or_domain": app_key,
                    "updated_at_ms": ts_ms,
                    "goals": {},
                }
            else:
                playbook = {
                    "schema": "chaos-device-playbook/v3",
                    "nickname": clean_nick,
                    "slot": clean_slot,
                    "app_or_domain": app_key,
                    "updated_at_ms": ts_ms,
                    "goals": {},
                }
        else:
            playbook = {
                "schema": "chaos-device-playbook/v3",
                "nickname": clean_nick,
                "slot": clean_slot,
                "app_or_domain": app_key,
                "updated_at_ms": ts_ms,
                "goals": {},
            }

        goal_entry = playbook["goals"].setdefault(
            clean_goal,
            {
                "primary_strategy": None,
                "verified_runs": 0,
                "known_antipatterns": [],
                "last_verified_at_ms": 0,
            },
        )

        if not verified_success:
            # Observe unverified failure into antipatterns without poisoning primary_strategy
            for att in scrubbed_attempts:
                if isinstance(att, dict) and not att.get("ok", False):
                    self._append_antipattern(goal_entry, att, ts_ms)
            playbook["updated_at_ms"] = ts_ms
            _write_0600(pb_path, json.dumps(playbook, indent=2, sort_keys=True, ensure_ascii=False) + "\n")
            return playbook

        winning_attempt: dict[str, Any] | None = None
        failed_attempts: list[dict[str, Any]] = []
        for att in scrubbed_attempts:
            if not isinstance(att, dict):
                continue
            if att.get("ok", False):
                winning_attempt = att
            else:
                failed_attempts.append(att)

        for failed in failed_attempts:
            self._append_antipattern(goal_entry, failed, ts_ms)

        if winning_attempt is not None:
            strategy_body = {
                k: v
                for k, v in winning_attempt.items()
                if k not in ("ok", "elapsed_ms", "error")
            }
            fp = _strategy_fingerprint(strategy_body)
            prev_primary = goal_entry.get("primary_strategy")
            if isinstance(prev_primary, dict) and prev_primary.get("fingerprint") != fp and failed_attempts:
                prev_fp = str(prev_primary.get("fingerprint") or "").strip()
                prev_strat = prev_primary.get("strategy")
                demoted: list[dict[str, Any]] = goal_entry.setdefault("demoted_strategies", [])
                if prev_fp and not any(isinstance(item, dict) and item.get("fingerprint") == prev_fp for item in demoted):
                    demoted.append({
                        "fingerprint": prev_fp,
                        "strategy": scrub_sensitive_telemetry(prev_strat),
                        "success_count": int(prev_primary.get("success_count", 0)),
                        "demoted_at_ms": ts_ms,
                        "demoted_reason": "failed_during_recovery",
                    })
                    if len(demoted) > _MAX_DEMOTED_STRATEGIES:
                        del demoted[:-_MAX_DEMOTED_STRATEGIES]
                if isinstance(prev_strat, dict):
                    anti_summary = {
                        "cmd": prev_strat.get("cmd") or prev_strat.get("locator") or prev_strat.get("method") or "superseded-strategy",
                        "demoted_from_fingerprint": prev_fp,
                        "reason": "failed_during_recovery",
                    }
                    anti_fp = _strategy_fingerprint(anti_summary)
                    existing_anti: list[dict[str, Any]] = goal_entry.setdefault("known_antipatterns", [])
                    if not any(
                        isinstance(item, dict) and item.get("fingerprint") in (prev_fp, anti_fp)
                        for item in existing_anti
                    ):
                        existing_anti.append({
                            "fingerprint": prev_fp or anti_fp,
                            "antipattern": scrub_sensitive_telemetry(anti_summary),
                            "failure_count": 1,
                            "demoted_at_ms": ts_ms,
                            "last_failed_at_ms": ts_ms,
                        })
                        if len(existing_anti) > _MAX_ANTIPATTERNS:
                            del existing_anti[:-_MAX_ANTIPATTERNS]
            prev_hits = (
                int(prev_primary.get("success_count", 0))
                if isinstance(prev_primary, dict) and prev_primary.get("fingerprint") == fp
                else 0
            )
            goal_entry["primary_strategy"] = {
                "fingerprint": fp,
                "strategy": strategy_body,
                "success_count": prev_hits + 1,
                "promoted_from_recovery": len(failed_attempts) > 0,
                "promoted_at_ms": ts_ms,
            }

        goal_entry["verified_runs"] = int(goal_entry.get("verified_runs", 0)) + 1
        goal_entry["last_verified_at_ms"] = ts_ms
        playbook["updated_at_ms"] = ts_ms
        _write_0600(pb_path, json.dumps(playbook, indent=2, sort_keys=True, ensure_ascii=False) + "\n")

        # Update learned preferred_device_by_app routing preference
        prefs = self._load_prefs()
        counts_by_app = prefs.setdefault("device_success_counts", {}).setdefault(app_key, {})
        counts_by_app[clean_nick] = int(counts_by_app.get(clean_nick, 0)) + 1
        best_nick = max(counts_by_app.items(), key=lambda kv: (int(kv[1]), kv[0] == clean_nick))[0]
        prefs.setdefault("preferred_device_by_app", {})[app_key] = best_nick
        self._save_prefs(prefs)

        return playbook

    @staticmethod
    def _append_antipattern(goal_entry: dict[str, Any], failed_attempt: dict[str, Any], ts_ms: int) -> None:
        anti_body = {k: v for k, v in failed_attempt.items() if k not in ("ok", "elapsed_ms")}
        fp = _strategy_fingerprint(anti_body)
        existing_list: list[dict[str, Any]] = goal_entry.setdefault("known_antipatterns", [])
        for item in existing_list:
            if item.get("fingerprint") == fp:
                item["failure_count"] = int(item.get("failure_count", 1)) + 1
                item["last_failed_at_ms"] = ts_ms
                if int(item["failure_count"]) >= 2:
                    cmd = str(anti_body.get("cmd") or "repeat")
                    try:
                        from core.terminal_hud_status import note_stuck

                        note_stuck(cmd)
                    except Exception:
                        pass
                return
        existing_list.append({
            "fingerprint": fp,
            "antipattern": anti_body,
            "failure_count": 1,
            "demoted_at_ms": ts_ms,
            "last_failed_at_ms": ts_ms,
        })
        if len(existing_list) > _MAX_ANTIPATTERNS:
            del existing_list[:-_MAX_ANTIPATTERNS]

    def _three_tier_path(self, platform: str, app_identifier: str) -> Path:
        plat_slug = _slugify_app(platform)
        app_slug = _slugify_app(app_identifier)
        return self.playbooks_dir / "three_tier" / f"{plat_slug}__{app_slug}.json"

    @staticmethod
    def _normalize_three_tier_key(
        platform: str,
        app_identifier: str,
        screen_signature_hash: str,
        semantic_intent: str,
    ) -> tuple[str, str, str, str, str]:
        clean_plat = _scrub_locator_text(str(platform or "").strip().lower())
        clean_app = _scrub_locator_text(str(app_identifier or "").strip().lower())
        clean_sig = str(screen_signature_hash or "").strip().lower()
        clean_intent = _scrub_locator_text(str(semantic_intent or "").strip())
        if not clean_plat:
            raise ValueError("platform must be non-empty")
        if not clean_app:
            raise ValueError("app_identifier must be non-empty")
        if not _SIG_HASH_RE.fullmatch(clean_sig):
            raise ValueError("screen_signature_hash must be an 8-64 char lowercase hex digest")
        if not clean_intent:
            raise ValueError("semantic_intent must be non-empty")
        return clean_plat, clean_app, clean_sig, clean_intent, f"{clean_sig}::{clean_intent}"

    def record_three_tier_locator(
        self,
        platform: str,
        app_identifier: str,
        screen_signature_hash: str,
        semantic_intent: str,
        *,
        tier1_a11y: dict[str, Any] | None = None,
        tier2_oculix: dict[str, Any] | None = None,
        tier3_norm_coords: dict[str, Any] | None = None,
        now_ms: int | None = None,
    ) -> dict[str, Any]:
        """Store a strictly PII-scrubbed 3-tier locator entry (A11y -> OculiX -> Coords) at mode 0600."""
        if tier1_a11y is None and tier2_oculix is None and tier3_norm_coords is None:
            raise ValueError("At least one of tier1_a11y, tier2_oculix, or tier3_norm_coords is required")
        clean_plat, clean_app, clean_sig, clean_intent, loc_key = self._normalize_three_tier_key(
            platform, app_identifier, screen_signature_hash, semantic_intent
        )
        ts_ms = int(now_ms if now_ms is not None else round(time.time() * 1000))
        pb_path = self._three_tier_path(clean_plat, clean_app)
        if os.path.lexists(pb_path):
            raw = read_regular_file(pb_path, limit=_MAX_LEARNING_BYTES)
            if raw is not None:
                if os.name == "posix":
                    os.chmod(pb_path, 0o600)
                loaded = json.loads(raw.decode("utf-8"))
                doc = loaded if isinstance(loaded, dict) and isinstance(loaded.get("locators"), dict) else {
                    "schema": _THREE_TIER_SCHEMA,
                    "platform": clean_plat,
                    "app_identifier": clean_app,
                    "updated_at_ms": ts_ms,
                    "locators": {},
                }
            else:
                doc = {
                    "schema": _THREE_TIER_SCHEMA,
                    "platform": clean_plat,
                    "app_identifier": clean_app,
                    "updated_at_ms": ts_ms,
                    "locators": {},
                }
        else:
            doc = {
                "schema": _THREE_TIER_SCHEMA,
                "platform": clean_plat,
                "app_identifier": clean_app,
                "updated_at_ms": ts_ms,
                "locators": {},
            }

        locators: dict[str, Any] = doc["locators"]
        existing = locators.get(loc_key) if isinstance(locators.get(loc_key), dict) else {}
        prev_t1 = existing.get("tier1_a11y") if isinstance(existing.get("tier1_a11y"), dict) else {}
        prev_hits = int(prev_t1.get("hit_count", 0)) if isinstance(prev_t1.get("hit_count"), int) and not isinstance(prev_t1.get("hit_count"), bool) else 0

        entry: dict[str, Any] = {
            "platform": clean_plat,
            "app_identifier": clean_app,
            "screen_signature_hash": clean_sig,
            "semantic_intent": clean_intent,
            "updated_at_ms": ts_ms,
            "tier1_a11y": existing.get("tier1_a11y"),
            "tier2_oculix": existing.get("tier2_oculix"),
            "tier3_norm_coords": existing.get("tier3_norm_coords"),
        }
        if tier1_a11y is not None:
            entry["tier1_a11y"] = _validate_tier1_a11y(tier1_a11y, prev_hit_count=prev_hits)
        if tier2_oculix is not None:
            entry["tier2_oculix"] = _validate_tier2_oculix(tier2_oculix)
        if tier3_norm_coords is not None:
            entry["tier3_norm_coords"] = _validate_tier3_norm_coords(tier3_norm_coords)

        locators[loc_key] = entry
        if len(locators) > _MAX_THREE_TIER_LOCATORS:
            def _safe_ts(key: str) -> int:
                raw_ts = (locators[key] or {}).get("updated_at_ms", 0) if isinstance(locators[key], dict) else 0
                return raw_ts if isinstance(raw_ts, int) and not isinstance(raw_ts, bool) else 0
            oldest_keys = sorted(locators.keys(), key=_safe_ts)[: len(locators) - _MAX_THREE_TIER_LOCATORS]
            for old_k in oldest_keys:
                locators.pop(old_k, None)

        doc["updated_at_ms"] = ts_ms
        _write_0600(pb_path, json.dumps(doc, indent=2, sort_keys=True, ensure_ascii=False) + "\n")
        chain = [part for part in (tier1_a11y, tier2_oculix, tier3_norm_coords) if part is not None]
        self.act_cache().store(
            {"intent": clean_intent},
            clean_app,
            clean_plat,
            clean_sig,
            chain,
        )
        return entry

    def lookup_three_tier_locator(
        self,
        platform: str,
        app_identifier: str,
        screen_signature_hash: str,
        semantic_intent: str,
    ) -> dict[str, Any] | None:
        """Retrieve a scrubbed 3-tier locator entry if present."""
        clean_plat, clean_app, clean_sig, clean_intent, loc_key = self._normalize_three_tier_key(
            platform, app_identifier, screen_signature_hash, semantic_intent
        )
        pb_path = self._three_tier_path(clean_plat, clean_app)
        raw = read_regular_file(pb_path, limit=_MAX_LEARNING_BYTES)
        hit = None
        if raw is not None:
            doc = json.loads(raw.decode("utf-8"))
            if isinstance(doc, dict):
                locators = doc.get("locators")
                if isinstance(locators, dict):
                    found = locators.get(loc_key)
                    if isinstance(found, dict):
                        hit = found
        if hit is not None:
            return hit
        cached = self.act_cache().lookup(
            {"intent": clean_intent},
            clean_app,
            clean_plat,
            clean_sig,
        )
        if cached.get("status") == "HIT":
            return {"cache": "HIT", "selector_chain": cached.get("selector_chain"), "llm_calls": 0}
        return None

    def replay_playbook_act(
        self,
        step: dict[str, Any],
        app: str,
        route: str,
        roots: list[Any],
        planner: Callable[[dict[str, Any], list[Any]], list[Any]],
    ) -> dict[str, Any]:
        """Live zero-LLM replay: HIT uses the 0600 cache; vault steps stay DISABLED."""
        return self.act_cache().act(step, app, route, roots, planner)

    def lookup_playbook(
        self,
        nickname: str,
        app_or_domain: str,
        goal_key: str | None = None,
    ) -> dict[str, Any] | None:
        pb_path = self._playbook_path(nickname, app_or_domain)
        raw = read_regular_file(pb_path, limit=_MAX_LEARNING_BYTES)
        if raw is None:
            return None
        doc = json.loads(raw.decode("utf-8"))
        if not isinstance(doc, dict):
            return None
        if goal_key is not None:
            return doc.get("goals", {}).get(goal_key)
        return doc

    def record_portfolio_variant(
        self,
        *,
        nickname: str,
        app_or_domain: str,
        goal_key: str,
        variant_id: str,
        cost_tier: int,
        strategy: Mapping[str, Any],
    ) -> list[dict[str, Any]]:
        """Append or refresh a bounded (<= 4) cost-ordered recovery variant without overwriting primary_strategy."""
        if not isinstance(variant_id, str) or not variant_id.strip():
            raise ValueError("variant_id must be a non-empty string")
        if not isinstance(goal_key, str) or not goal_key.strip():
            raise ValueError("goal_key must be a non-empty string")
        if isinstance(cost_tier, bool) or not isinstance(cost_tier, int) or cost_tier < 0:
            raise ValueError("cost_tier must be a non-negative int")
        if not isinstance(strategy, Mapping):
            raise ValueError("strategy must be a mapping")
        clean_goal = _scrub_locator_text(goal_key.strip()).strip()
        clean_variant = _scrub_locator_text(variant_id.strip()).strip()
        if not clean_goal:
            raise ValueError("goal_key must be a non-empty string")
        if not clean_variant:
            raise ValueError("variant_id must be a non-empty string")
        pb_path = self._playbook_path(nickname, app_or_domain)
        if os.path.lexists(pb_path):
            raw = read_regular_file(pb_path, limit=_MAX_LEARNING_BYTES)
            if raw is None:
                raise ValueError(f"Unreadable or non-regular playbook: {pb_path.name}")
            loaded = json.loads(raw.decode("utf-8"))
            if not isinstance(loaded, dict):
                raise ValueError("Corrupt playbook document")
            doc: dict[str, Any] = loaded
        else:
            doc = {
                "nickname": _slugify_app(nickname),
                "app_or_domain": _slugify_app(app_or_domain),
                "goals": {},
            }
        goals = doc.get("goals")
        if goals is None:
            goals = {}
            doc["goals"] = goals
        elif not isinstance(goals, dict):
            raise ValueError("Corrupt playbook goals")
        g_entry = goals.get(clean_goal)
        if g_entry is None:
            g_entry = {"verified_runs": 0, "recovery_portfolio": []}
            goals[clean_goal] = g_entry
        elif not isinstance(g_entry, dict):
            raise ValueError("Corrupt goal entry")
        raw_portfolio = g_entry.get("recovery_portfolio", [])
        if not isinstance(raw_portfolio, list):
            raise ValueError("Corrupt recovery_portfolio")
        existing: dict[str, dict[str, Any]] = {}
        for item in raw_portfolio:
            if (
                isinstance(item, dict)
                and isinstance(item.get("variant_id"), str)
                and item["variant_id"].strip()
                and not isinstance(item.get("cost_tier"), bool)
                and isinstance(item.get("cost_tier"), int)
                and item["cost_tier"] >= 0
                and isinstance(item.get("strategy"), dict)
            ):
                vid = _scrub_locator_text(item["variant_id"].strip()).strip()
                if vid:
                    hits_raw = item.get("hit_count", 0)
                    hits = hits_raw if (not isinstance(hits_raw, bool) and isinstance(hits_raw, int) and hits_raw >= 0) else 0
                    existing[vid] = {
                        "variant_id": vid,
                        "cost_tier": int(item["cost_tier"]),
                        "hit_count": hits,
                        "strategy": scrub_portfolio_payload(dict(item["strategy"])),
                    }
        prev_hits = int(existing.get(clean_variant, {}).get("hit_count", 0))
        existing[clean_variant] = {
            "variant_id": clean_variant,
            "cost_tier": int(cost_tier),
            "hit_count": prev_hits + 1,
            "strategy": scrub_portfolio_payload(dict(strategy)),
        }
        ordered = sorted(
            existing.values(),
            key=lambda x: (int(x["cost_tier"]), -int(x["hit_count"]), str(x["variant_id"])),
        )[:4]
        g_entry["recovery_portfolio"] = ordered
        _write_0600(pb_path, json.dumps(doc, indent=2, sort_keys=True, ensure_ascii=False) + "\n")
        return copy.deepcopy(ordered)

    def lookup_portfolio_variants(self, nickname: str, app_or_domain: str, goal_key: str) -> list[dict[str, Any]]:
        if not isinstance(goal_key, str) or not goal_key.strip():
            return []
        clean_goal = _scrub_locator_text(goal_key.strip()).strip()
        if not clean_goal:
            return []
        g_entry = self.lookup_playbook(nickname, app_or_domain, clean_goal)
        if not isinstance(g_entry, dict):
            return []
        raw_list = g_entry.get("recovery_portfolio")
        if not isinstance(raw_list, list):
            return []
        valid: list[dict[str, Any]] = []
        for item in raw_list:
            if (
                isinstance(item, dict)
                and isinstance(item.get("variant_id"), str)
                and item["variant_id"].strip()
                and not isinstance(item.get("cost_tier"), bool)
                and isinstance(item.get("cost_tier"), int)
                and item["cost_tier"] >= 0
                and isinstance(item.get("strategy"), dict)
            ):
                valid.append(copy.deepcopy(item))
                if len(valid) >= 4:
                    break
        return valid

    def render_memory_digest(self) -> str:
        """Render a compact, zero-PII Markdown digest of learned device preferences and playbooks."""
        prefs_map = self.get_preferred_device_map()
        lines = ["# ChaosControl v4.0.0 — Self-Learning Playbook Digest", ""]

        lines.append("## Learned Device Routing Preferences (`preferred_device_by_app`)")
        if prefs_map:
            for app_k, nick_v in sorted(prefs_map.items()):
                lines.append(f"- `{app_k}` -> `{nick_v}`")
        else:
            lines.append("- None recorded yet.")
        lines.append("")

        lines.append("## Verified Device Playbooks")
        pb_files = sorted(self.playbooks_dir.glob("*/*.json"))
        if not pb_files:
            lines.append("- None recorded yet.")
        else:
            for pbf in pb_files:
                raw = read_regular_file(pbf, limit=_MAX_LEARNING_BYTES)
                if raw is None:
                    continue
                doc = json.loads(raw.decode("utf-8"))
                if not isinstance(doc, dict) or doc.get("schema") == _THREE_TIER_SCHEMA:
                    continue
                nick = doc.get("nickname", "unknown")
                app_name = doc.get("app_or_domain", pbf.stem)
                goals = doc.get("goals", {})
                lines.append(f"### `{nick}` / `{app_name}`")
                for g_name, g_data in sorted(goals.items()):
                    prim = g_data.get("primary_strategy")
                    anti_cnt = len(g_data.get("known_antipatterns", []))
                    runs = g_data.get("verified_runs", 0)
                    if isinstance(prim, dict):
                        strat = prim.get("strategy", {})
                        cmd_summary = strat.get("cmd") or strat.get("locator") or strat.get("method") or "verified-steps"
                        rec_tag = " (promoted from recovery)" if prim.get("promoted_from_recovery") else ""
                        lines.append(
                            f"- **{g_name}**: primary=`{cmd_summary}`{rec_tag}, "
                            f"verified_runs={runs}, demoted_antipatterns={anti_cnt}"
                        )
                    else:
                        lines.append(
                            f"- **{g_name}**: primary=`unverified`, "
                            f"verified_runs={runs}, demoted_antipatterns={anti_cnt}"
                        )
                lines.append("")

        return "\n".join(lines).rstrip() + "\n"


_VAULT_SLOT_KEYS = frozenset({"vault_ref", "otp_supplier_ref"})
_LITERAL_SECRET_RE = re.compile(
    r"(?i)(password|passwd|otp|token|secret|api[_-]?key)\s*[:=]\s*\S+"
)
CHECKPOINT_STATES = ("PASS", "KNOWN_DEFECT", "DEFECT_FIXED", "FAIL")


def playbook_sha256(playbook: dict[str, Any]) -> str:
    canonical = json.dumps(playbook, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


_SECRET_FIELD_NAMES = frozenset({
    "password", "passwd", "otp", "token", "secret", "api_key", "apikey", "credential",
})


def _walk_literal_secrets(node: Any) -> bool:
    if isinstance(node, dict):
        for key, val in node.items():
            lowered = str(key).strip().lower()
            if lowered in _SECRET_FIELD_NAMES and not (
                isinstance(val, str) and val.startswith("vault:")
            ):
                if val not in (None, "", False):
                    return True
            if _walk_literal_secrets(val):
                return True
    elif isinstance(node, list):
        return any(_walk_literal_secrets(item) for item in node)
    elif isinstance(node, str) and _LITERAL_SECRET_RE.search(node):
        return True
    return False


def validate_vault_slots(playbook: dict[str, Any]) -> dict[str, Any]:
    """Reject literal secrets in playbook slots. Values must be symbolic vault refs."""
    if _walk_literal_secrets(playbook):
        return {"ok": False, "error_code": "LITERAL_SECRET_FORBIDDEN"}
    slots = playbook.get("parameter_slots") or []
    if isinstance(slots, list):
        for slot in slots:
            if not isinstance(slot, dict):
                return {"ok": False, "error_code": "VAULT_SLOT_INVALID"}
            if not any(k in slot for k in _VAULT_SLOT_KEYS):
                return {"ok": False, "error_code": "VAULT_SLOT_REQUIRED"}
            for key in _VAULT_SLOT_KEYS:
                if key in slot and not str(slot.get(key) or "").startswith("vault:"):
                    return {"ok": False, "error_code": "VAULT_REF_INVALID"}
    return {"ok": True, "playbook_sha256": playbook_sha256(playbook)}


def resolve_vault_slot(slot: dict[str, Any], vault_dir: str | Path) -> dict[str, Any]:
    root = Path(vault_dir)
    ref = str(slot.get("vault_ref") or slot.get("otp_supplier_ref") or "")
    if not ref.startswith("vault:"):
        return {"ok": False, "error_code": "VAULT_REF_INVALID"}
    name = ref.split(":", 1)[1]
    if not name or "/" in name or "\\" in name or name in {".", ".."} or ".." in name:
        return {"ok": False, "error_code": "VAULT_REF_INVALID"}
    path = root / name
    if os.name == "posix" and path.exists():
        mode = os.stat(path).st_mode & 0o777
        if mode & 0o077:
            return {"ok": False, "error_code": "VAULT_PERMS"}
    raw = read_regular_file(path, limit=4096)
    if raw is None:
        return {"ok": False, "error_code": "VAULT_UNREADABLE"}
    return {"ok": True, "resolved": True, "byte_len": len(raw)}


def evaluate_checkpoint(
    *,
    known_defect_id: str,
    observed_fail: bool,
    defect_still_present: bool,
) -> str:
    if not observed_fail and not known_defect_id:
        return "PASS"
    if known_defect_id and defect_still_present and observed_fail:
        return "KNOWN_DEFECT"
    if known_defect_id and not defect_still_present and not observed_fail:
        return "DEFECT_FIXED"
    return "FAIL"


def heal_playbook_bounded(
    playbook: dict[str, Any],
    repairs: list[dict[str, Any]],
    *,
    witness_fn: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    if len(repairs) > 2:
        return {"ok": False, "error_code": "HEAL_K_EXCEEDED"}
    original_ck = playbook_sha256({"checkpoints": playbook.get("checkpoints") or []})
    healed = json.loads(json.dumps(playbook))
    steps = list(healed.get("steps") or [])
    for repair in repairs:
        if "checkpoints" in repair:
            return {"ok": False, "error_code": "CHECKPOINTS_IMMUTABLE"}
        idx = int(repair.get("index", -1))
        if idx < 0 or idx >= len(steps):
            return {"ok": False, "error_code": "HEAL_INDEX_INVALID"}
        if witness_fn is None:
            return {"ok": False, "error_code": "WITNESS_REQUIRED"}
        witnessed = witness_fn(repair)
        if not isinstance(witnessed, dict) or not witnessed.get("ok"):
            return {"ok": False, "error_code": "WITNESS_REJECTED"}
        steps[idx] = dict(repair.get("step") or steps[idx])
    healed["steps"] = steps
    if playbook_sha256({"checkpoints": healed.get("checkpoints") or []}) != original_ck:
        return {"ok": False, "error_code": "CHECKPOINTS_IMMUTABLE"}
    if "checkpoints" in playbook:
        healed["checkpoints"] = playbook.get("checkpoints")
    healed["playbook_sha256"] = playbook_sha256({k: v for k, v in healed.items() if k != "playbook_sha256"})
    return {"ok": True, "playbook": healed}
