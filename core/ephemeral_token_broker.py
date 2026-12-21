"""Interaction-scoped ephemeral auth token broker (#143). Stdlib urllib only."""

from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Callable

from core.safe_fs import atomic_write_regular_file, read_regular_file

MAX_TOKEN_TTL_MS = 900_000
LEDGER_MODE = 0o600


class EphemeralTokenBroker:
    def __init__(
        self,
        ledger_path: str | os.PathLike[str],
        *,
        opener: Callable[..., Any] | None = None,
        clock_ms: Callable[[], int] | None = None,
        mint_url: str = "https://generativelanguage.googleapis.com/v1beta/interactions",
        api_key: str | None = None,
    ) -> None:
        self.ledger_path = Path(ledger_path)
        self._opener = opener or urllib.request.urlopen
        self._clock_ms = clock_ms or (lambda: int(time.time() * 1000))
        self.mint_url = mint_url
        self.api_key = api_key if api_key is not None else str(os.environ.get("GEMINI_API_KEY") or "")

    def _auth_headers(self, *, content_type: bool = False) -> dict[str, str]:
        headers: dict[str, str] = {}
        if content_type:
            headers["Content-Type"] = "application/json"
        key = str(self.api_key or "").strip()
        if key:
            headers["x-goog-api-key"] = key
        if "key=" in str(self.mint_url).lower():
            raise RuntimeError("API key must not appear in the mint URL")
        return headers

    def _load(self) -> dict[str, Any]:
        raw = read_regular_file(self.ledger_path, limit=1_048_576)
        if not raw:
            return {"tokens": {}}
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return {"tokens": {}}
        if not isinstance(data, dict) or not isinstance(data.get("tokens"), dict):
            return {"tokens": {}}
        return data

    def _save(self, data: dict[str, Any]) -> None:
        payload = json.dumps(data, sort_keys=True, separators=(",", ":")).encode("utf-8")
        atomic_write_regular_file(self.ledger_path, payload, mode=LEDGER_MODE)
        if os.name == "posix":
            os.chmod(self.ledger_path, LEDGER_MODE)

    def mint(self, *, lease_ttl_ms: int, interaction_id: str) -> dict[str, Any]:
        ttl = min(int(lease_ttl_ms), MAX_TOKEN_TTL_MS)
        if ttl <= 0:
            raise ValueError("lease_ttl_ms must be positive")
        body = json.dumps({"ttl_ms": ttl, "interaction_id": interaction_id}).encode("utf-8")
        mint_url = self.mint_url.rstrip("/")
        if interaction_id and "/auth_tokens" not in mint_url:
            mint_url = f"{mint_url}/{interaction_id}/auth_tokens"
        req = urllib.request.Request(
            mint_url,
            data=body,
            method="POST",
            headers=self._auth_headers(content_type=True),
        )
        with self._opener(req, timeout=10) as resp:
            minted = json.loads(resp.read().decode("utf-8"))
        token = str(minted.get("token") or minted.get("name") or "")
        if not token:
            raise RuntimeError("mint response missing token")
        now = self._clock_ms()
        ledger = self._load()
        ledger["tokens"][token] = {
            "interaction_id": interaction_id,
            "expires_at_ms": now + ttl,
            "revoked": False,
            "revoke_uri": mint_url.rstrip("/") + "/" + token,
        }
        self._save(ledger)
        return {"token": token, "ttl_ms": ttl, "expires_at_ms": now + ttl}

    def revoke(self, token: str) -> dict[str, Any]:
        tok = str(token or "")
        if not tok:
            raise ValueError("token required")
        ledger = self._load()
        meta = ledger["tokens"].get(tok) if isinstance(ledger.get("tokens"), dict) else None
        url = ""
        if isinstance(meta, dict):
            url = str(meta.get("revoke_uri") or "")
        if not url:
            base = self.mint_url.rstrip("/")
            url = base + "/" + tok
        req = urllib.request.Request(url, method="DELETE", headers=self._auth_headers())
        try:
            with self._opener(req, timeout=10) as resp:
                resp.read()
        except urllib.error.HTTPError as exc:
            if exc.code not in {404, 410}:
                raise
        ledger = self._load()
        if tok in ledger["tokens"]:
            ledger["tokens"][tok]["revoked"] = True
        self._save(ledger)
        return {"ok": True, "revoked": tok}

    def unrevoked(self) -> list[str]:
        ledger = self._load()
        return [tok for tok, meta in ledger["tokens"].items() if not meta.get("revoked")]

    def teardown_all(self) -> dict[str, Any]:
        revoked = []
        for tok in list(self.unrevoked()):
            self.revoke(tok)
            revoked.append(tok)
        return {"ok": True, "revoked": revoked, "remaining": self.unrevoked()}


BACKGROUND_STATES = (
    "queued",
    "in_progress",
    "requires_action",
    "requires_continuation",
    "completed",
    "failed",
    "cancelled",
    "expired",
    "incomplete",
)


def poll_background_run(state: str) -> dict[str, Any]:
    current = str(state or "").strip().lower()
    if current not in BACKGROUND_STATES:
        return {"ok": False, "state": current, "action": "SKIPPED_LEFT_UNTOUCHED"}
    if current == "requires_action":
        return {
            "ok": True,
            "state": current,
            "action": "SKIPPED_LEFT_UNTOUCHED",
            "mid_run_prompt": False,
            "max_approvals": 1,
        }
    return {"ok": True, "state": current, "action": "CONTINUE", "mid_run_prompt": False, "max_approvals": 1}


ERROR_CLASSES = (
    "auth",
    "quota",
    "timeout",
    "network",
    "invalid",
    "cancelled",
    "internal",
)


def scrub_provider_error(message: str, *, secrets: tuple[str, ...] = ()) -> dict[str, Any]:
    text = str(message or "")
    for secret in secrets:
        if secret:
            text = text.replace(secret, "[REDACTED]")
    lowered = text.lower()
    klass = "internal"
    if "unauth" in lowered or "api key" in lowered or "401" in lowered:
        klass = "auth"
    elif "quota" in lowered or "429" in lowered:
        klass = "quota"
    elif "timeout" in lowered:
        klass = "timeout"
    elif "network" in lowered or "dns" in lowered:
        klass = "network"
    elif "invalid" in lowered or "400" in lowered:
        klass = "invalid"
    elif "cancel" in lowered:
        klass = "cancelled"
    return {"class": klass, "message": text, "classes": list(ERROR_CLASSES)}
