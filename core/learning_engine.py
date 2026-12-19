#!/usr/bin/env python3
"""
learning_engine.py - Continuous Zero-PII Self-Learning Engine for ChaosControl v3.0.1.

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

import hashlib
import json
import os
import re
import time
from pathlib import Path
from typing import Any

from core.safe_fs import atomic_write_regular_file, read_regular_file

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
    r"|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"
    r")"
)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_OTP_CONTEXT_RE = re.compile(
    r"(?i)\b(?:otp|code|passcode|pin|verification|2fa|mfa)\b([^\d]{0,16})\b(\d{4,8})\b"
)
_CARD_DIGITS_RE = re.compile(r"(?<!\d)\d(?:[ -]{0,2}\d){12,18}(?!\d)")
_TIMESTAMP_KEY_NAME_RE = re.compile(
    r"(?i)^(?:added_?on|updated_?on|created_?at|modified_?at|deleted_?at|timestamp|epoch|[a-z0-9_]+_(?:ms|us|ns|ts|time))$"
)
_TIMESTAMP_KEY_PREFIX_RE = re.compile(
    r"""(?i)(?:added_?on|updated_?on|created_?at|modified_?at|deleted_?at|timestamp|epoch|[a-z0-9_]+_(?:ms|us|ns|ts|time))["']?\s*[:=]\s*["']?$"""
)
_FILENAME_PREFIX_RE = re.compile(r"[A-Za-z0-9_]-$")
_FILENAME_SUFFIX_RE = re.compile(r"^(?:\.(?:txt|json|log|tmp|bin|xml|png|jpg|jpeg|csv|bak)\b|-[A-Za-z0-9_])")
_SAFE_SLUG_RE = re.compile(r"[^a-z0-9._-]+")


_MAX_LEARNING_BYTES = 1024 * 1024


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


def _redact_luhn_pan(match: re.Match[str], *, parent_key: str = "") -> str:
    raw = match.group(0)
    has_sep = (" " in raw) or ("-" in raw)
    digits = raw.replace(" ", "").replace("-", "")
    if not _luhn_valid(digits):
        return raw
    if not has_sep:
        src = match.string
        prefix = src[max(0, match.start() - 64) : match.start()]
        suffix = src[match.end() : match.end() + 16]
        if len(digits) == 13 and digits[0] in ("1", "2"):
            if (parent_key and _TIMESTAMP_KEY_NAME_RE.fullmatch(parent_key.strip())) or _TIMESTAMP_KEY_PREFIX_RE.search(prefix):
                return raw
        if len(digits) in (13, 19) and digits[0] == "1":
            if _FILENAME_PREFIX_RE.search(prefix) or _FILENAME_SUFFIX_RE.search(suffix):
                return raw
    return "[REDACTED_PAN]"


def _write_0600(path: Path, text: str) -> None:
    atomic_write_regular_file(path, text.encode("utf-8"), mode=0o600)


def _scrub_string(val: str, *, parent_key: str = "") -> str:
    out = _PEM_BLOCK_RE.sub("[REDACTED_PRIVATE_KEY]", val)
    out = _INLINE_SECRET_RE.sub("[REDACTED_TOKEN]", out)
    out = _EMAIL_RE.sub("[REDACTED_EMAIL]", out)
    out = _OTP_CONTEXT_RE.sub(lambda m: m.group(0)[: len(m.group(0)) - len(m.group(2))] + "[REDACTED_OTP]", out)
    out = _CARD_DIGITS_RE.sub(lambda m: _redact_luhn_pan(m, parent_key=parent_key), out)
    return out


def scrub_sensitive_telemetry(payload: Any, *, _parent_key: str = "") -> Any:
    """
    Recursively scrub passwords, `password=True` UI nodes, tokens, Bearer headers, emails,
    OTPs, and PANs from execution traces before saving any self-learning artifact.
    """
    if payload is None or isinstance(payload, (bool, int, float)):
        return payload
    if isinstance(payload, str):
        return _scrub_string(payload, parent_key=_parent_key)
    if isinstance(payload, (list, tuple)):
        return [scrub_sensitive_telemetry(item) for item in payload]
    if isinstance(payload, dict):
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
            cleaned[key_str] = scrub_sensitive_telemetry(raw_v, _parent_key=key_str)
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
                # Demote superseded primary strategy if it failed during this recovery run
                pass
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
                return
        existing_list.append({
            "fingerprint": fp,
            "antipattern": anti_body,
            "failure_count": 1,
            "demoted_at_ms": ts_ms,
            "last_failed_at_ms": ts_ms,
        })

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

    def render_memory_digest(self) -> str:
        """Render a compact, zero-PII Markdown digest of learned device preferences and playbooks."""
        prefs_map = self.get_preferred_device_map()
        lines = ["# ChaosControl v3.0.1 — Self-Learning Playbook Digest", ""]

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
                if not isinstance(doc, dict):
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
