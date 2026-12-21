#!/usr/bin/env python3
"""
planner_adapter.py - Client-side pure-stdlib 6-provider BYOK planner adapter (#29, #43).

Security invariants:
  - Client-side ONLY (never imported by `relay-server/`).
  - Zero mandatory vendor SDKs (`urllib.request` + `json` stdlib only).
  - Zero API keys in URL query strings, CLI argv, logs, task files, or error strings
    (Gemini uses `x-goog-api-key`, Anthropic uses `x-api-key`, OpenAI/OpenRouter/xAI use
    `Authorization: Bearer ...`).
  - `local_openai_compat` refuses non-loopback plaintext `http://` URLs fail-closed.
  - Strict response byte cap, HTTP error secret redaction, redirect refusal, `norm1000` coordinate
    validation (`0..1000`, non-bool, finite), and refusal to emit `campaign_lease` or bypass flags.
  - Note (F13): `HttpBYOKPlanner` currently operates in JSON-only response mode (structured JSON
    plan objects via `responseMimeType`/`response_format`/prompt contract) rather than native
    provider `tool_calls` wire round-tripping.
"""

from __future__ import annotations

import http.client
import ipaddress
import json
import math
import os
import re
import ssl
import sys
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any, Mapping, Protocol

from core.audit_log import _norm_key_snake
from core.risk_gate import _BYPASS_FLAGS, _strip_invisible
from core.task_file import reject_bypass_flags
from core.version import APP_VERSION

MAX_PROVIDER_RESPONSE_BYTES = 2 * 1024 * 1024
DEFAULT_TIMEOUT_S = 30.0
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})
_VALID_COORD_SPACES = frozenset({"", "px", "dp", "norm1000"})
_SECRET_QUERY_KEYS = frozenset({"key", "api_key", "apikey", "token", "access_token", "authorization", "secret"})
_FORBIDDEN_PLAN_KEYS: frozenset[str] = frozenset({
    "campaign_lease",
    "batch_preauthorized",
}) | _BYPASS_FLAGS
_FORBIDDEN_PLAN_KEYS_COMPACT: frozenset[str] = frozenset(k.replace("_", "") for k in _FORBIDDEN_PLAN_KEYS)
_REDACT_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"(?i)(authorization[\"']?[ \t]*+[:=][ \t]*+(?P<q>[\"']))(?:[^\r\n\"'\\]++|\\[^\r\n]|(?!(?P=q))[\"'])+"
    ),
    re.compile(
        r"(?i)(authorization(?:\\*+[\"'])?[ \t]*+[:=][ \t]*+(?P<vq>\\++[\"']))(?:[^\r\n\"'\\]++|(?!(?P=vq))(?:\\*+[\"']|\\++))+"
    ),
    re.compile(
        r"(?i)(authorization(?:\\*+[\"'])?[ \t]*+[:=][ \t]*+)(?!\\*+[\"'])(?:[^\r\n\"'&\\]++|\\++(?![\"']))+"
    ),
    re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._~+/=-]{8,}"),
    re.compile(
        r"(?i)((?:x-goog-api-key|x-api-key|api[_-]?key)(?:\\?[\"'])?\s*[:=]\s*(?:\\?[\"'])?)[^\s,;\"'&\\]+"
    ),
    re.compile(r"\bAIza[0-9A-Za-z_-]{16,}\b"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{12,}\b"),
    re.compile(r"\bxai-[A-Za-z0-9_-]{12,}\b"),
    re.compile(r"\bsk-or-[A-Za-z0-9_-]{12,}\b"),
)


@dataclass(frozen=True)
class ProviderProfile:
    provider_id: str
    api_key_env: str
    auth_mode: str  # "x-goog-api-key" | "x-api-key" | "bearer" | "optional-bearer"
    default_base_url: str
    default_model: str
    base_url_env: str = ""
    api_version_header: tuple[str, str] | None = None
    requires_api_key: bool = True


PROVIDER_PROFILES: dict[str, ProviderProfile] = {
    "gemini": ProviderProfile(
        provider_id="gemini",
        api_key_env="GEMINI_API_KEY",
        auth_mode="x-goog-api-key",
        default_base_url="https://generativelanguage.googleapis.com/v1beta",
        default_model="gemini-2.5-flash",
    ),
    "openai": ProviderProfile(
        provider_id="openai",
        api_key_env="OPENAI_API_KEY",
        auth_mode="bearer",
        default_base_url="https://api.openai.com/v1",
        default_model="gpt-4.1-mini",
    ),
    "anthropic": ProviderProfile(
        provider_id="anthropic",
        api_key_env="ANTHROPIC_API_KEY",
        auth_mode="x-api-key",
        default_base_url="https://api.anthropic.com/v1",
        default_model="claude-sonnet-4-20250514",
        api_version_header=("anthropic-version", "2023-06-01"),
    ),
    "openrouter": ProviderProfile(
        provider_id="openrouter",
        api_key_env="OPENROUTER_API_KEY",
        auth_mode="bearer",
        default_base_url="https://openrouter.ai/api/v1",
        default_model="google/gemini-2.5-flash",
    ),
    "xai": ProviderProfile(
        provider_id="xai",
        api_key_env="XAI_API_KEY",
        auth_mode="bearer",
        default_base_url="https://api.x.ai/v1",
        default_model="grok-3-mini",
    ),
    "local_openai_compat": ProviderProfile(
        provider_id="local_openai_compat",
        api_key_env="CHAOS_PLANNER_API_KEY",
        auth_mode="optional-bearer",
        default_base_url="",
        default_model="local-model",
        base_url_env="CHAOS_PLANNER_BASE_URL",
        requires_api_key=False,
    ),
}


class PlannerError(RuntimeError):
    """Fail-closed planner adapter error carrying a machine-readable code."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(f"{code}: {message}")


class Planner(Protocol):
    def plan(
        self,
        *,
        goal: str,
        observation: dict[str, Any],
        tools: list[dict[str, Any]],
    ) -> dict[str, Any]:
        ...


def is_loopback_host(host: str) -> bool:
    clean = (host or "").strip().lower().strip("[]")
    if clean in _LOOPBACK_HOSTS:
        return True
    try:
        return ipaddress.ip_address(clean).is_loopback
    except ValueError:
        return False


def redact_secrets(text: str, *, extra_secrets: tuple[str, ...] = ()) -> str:
    out = str(text or "")
    for sec in extra_secrets:
        if sec:
            out = out.replace(sec, "[REDACTED]")
            quoted = urllib.parse.quote(sec, safe="")
            if quoted and quoted != sec:
                pct_pat = "".join(
                    f"(?i:{re.escape(tok)})" if tok.startswith("%") else re.escape(tok)
                    for tok in re.findall(r"%[0-9A-F]{2}|.", quoted)
                )
                out = re.sub(pct_pat, "[REDACTED]", out)
    for pat in _REDACT_PATTERNS:
        if pat.groups >= 1:
            out = pat.sub(r"\1[REDACTED]", out)
        else:
            out = pat.sub("[REDACTED]", out)
    return out


def validate_norm1000_value(val: Any, name: str = "coord") -> float:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise ValueError(f"COORD_INVALID: {name} must be a non-bool finite number in [0, 1000]")
    try:
        fval = float(val)
    except OverflowError:
        raise ValueError(f"COORD_INVALID: {name} out of norm1000 range [0, 1000] (overflow)") from None
    if not math.isfinite(fval) or not (0.0 <= fval <= 1000.0):
        raise ValueError(f"COORD_INVALID: {name}={val!r} out of norm1000 range [0, 1000]")
    return fval


def validate_norm1000_point(x: Any, y: Any) -> tuple[float, float]:
    return validate_norm1000_value(x, "x"), validate_norm1000_value(y, "y")


def validate_provider_base_url(provider_id: str, raw_url: str) -> str:
    if not isinstance(raw_url, str) or not raw_url.strip():
        raise PlannerError("PROVIDER_URL_MISSING", f"Missing base URL for provider '{provider_id}'")
    url = raw_url.strip().rstrip("/")
    parsed = urllib.parse.urlsplit(url)
    scheme = parsed.scheme.lower()
    if scheme not in ("https", "http"):
        raise PlannerError("PROVIDER_URL_INVALID", f"Unsupported URL scheme '{scheme}' for '{provider_id}'")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise PlannerError("PROVIDER_URL_INVALID", "Embedded credentials in provider URL are forbidden")
    if parsed.fragment or "#" in url:
        raise PlannerError("PROVIDER_URL_INVALID", "URL fragments are forbidden in provider base URL")
    if not parsed.hostname:
        raise PlannerError("PROVIDER_URL_INVALID", f"Missing hostname in provider URL for '{provider_id}'")
    qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
    bad_qs = sorted(k for k in qs.keys() if k.strip().lower() in _SECRET_QUERY_KEYS)
    if bad_qs:
        raise PlannerError(
            "SECRET_IN_URL_FORBIDDEN",
            f"Refusing secret query parameter(s) {bad_qs} in provider URL",
        )
    if parsed.query or "?" in url:
        raise PlannerError("PROVIDER_URL_INVALID", "Query strings are forbidden in provider base URL")
    if scheme == "http":
        if provider_id != "local_openai_compat" or not is_loopback_host(parsed.hostname):
            raise PlannerError(
                "INSECURE_PROVIDER_URL",
                f"Plaintext http:// refused for non-loopback provider '{provider_id}' host '{parsed.hostname}'",
            )
    return url


def _reject_lease_or_bypass(obj: Any, where: str = "plan", _depth: int = 0) -> None:
    try:
        reject_bypass_flags(obj, where)
    except ValueError as exc:
        raise PlannerError("AUTO_APPROVAL_FORBIDDEN", str(exc)) from None

    def _walk(node: Any, path: str, depth: int) -> None:
        if depth > 24:
            raise PlannerError("PLAN_INVALID", f"Plan exceeds max nesting depth at {path}")
        if isinstance(node, dict):
            for k, v in node.items():
                clean_k = _strip_invisible(unicodedata.normalize("NFKC", str(k))).strip()
                snake_k = _norm_key_snake(clean_k)
                compact_k = snake_k.replace("_", "")
                if snake_k in _FORBIDDEN_PLAN_KEYS or compact_k in _FORBIDDEN_PLAN_KEYS_COMPACT:
                    raise PlannerError(
                        "AUTO_APPROVAL_FORBIDDEN",
                        f"Planner must never emit '{snake_k}' at {path} (owner approval required)",
                    )
                _walk(v, f"{path}.{snake_k}", depth + 1)
        elif isinstance(node, list):
            for idx, item in enumerate(node):
                _walk(item, f"{path}[{idx}]", depth + 1)

    _walk(obj, where, _depth)


def _validate_plan_coords(plan: dict[str, Any]) -> None:
    def _walk(node: Any, inherited_space: str = "", depth: int = 0) -> None:
        if depth > 20:
            raise PlannerError("PLAN_INVALID", "Plan exceeds max nesting depth")
        if isinstance(node, dict):
            raw_space = node.get("coord_space")
            if raw_space is not None and not isinstance(raw_space, str):
                raise ValueError("COORD_INVALID: coord_space must be a string")
            cur_space = (
                raw_space.strip().lower()
                if isinstance(raw_space, str) and raw_space.strip()
                else inherited_space
            )
            if cur_space not in _VALID_COORD_SPACES:
                raise ValueError(f"COORD_INVALID: unsupported coord_space {cur_space!r}")
            if cur_space == "norm1000":
                for k in ("x", "y", "x1", "y1", "x2", "y2"):
                    if k in node and node[k] is not None:
                        validate_norm1000_value(node[k], k)
            if "bounds" in node and node["bounds"] is not None:
                b = node["bounds"]
                if not isinstance(b, list) or len(b) != 4:
                    raise ValueError(
                        "COORD_INVALID: bounds must be a 4-element array in norm1000"
                        if cur_space == "norm1000"
                        else "COORD_INVALID: bounds must be a 4-element array"
                    )
                vals: list[float] = []
                for idx, bv in enumerate(b):
                    if cur_space == "norm1000":
                        vals.append(validate_norm1000_value(bv, f"bounds[{idx}]"))
                    else:
                        if isinstance(bv, bool) or not isinstance(bv, (int, float)):
                            raise ValueError(f"COORD_INVALID: bounds[{idx}] must be a non-bool finite number")
                        try:
                            fbv = float(bv)
                        except OverflowError:
                            raise ValueError(f"COORD_INVALID: bounds[{idx}] must be a non-bool finite number") from None
                        if not math.isfinite(fbv):
                            raise ValueError(f"COORD_INVALID: bounds[{idx}] must be a non-bool finite number")
                        vals.append(fbv)
                if vals[2] < vals[0] or vals[3] < vals[1]:
                    raise ValueError("COORD_INVALID: bounds must satisfy x2 >= x1 and y2 >= y1")
            for v in node.values():
                _walk(v, cur_space, depth + 1)
        elif isinstance(node, list):
            for item in node:
                _walk(item, inherited_space, depth + 1)

    _walk(plan)


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Any:
        if fp is not None:
            try:
                fp.close()
            except (OSError, http.client.HTTPException, ValueError) as exc:
                print(f"[planner_adapter] redirect_fp_close: {type(exc).__name__}", file=sys.stderr, flush=True)
        raise PlannerError(
            "PROVIDER_REDIRECT_FORBIDDEN",
            "Provider HTTP redirect refused to prevent credential forwarding or downgrade",
        )


def _read_bounded_bytes(resp: Any, limit: int) -> bytes:
    raw = resp.read(limit + 1)
    if len(raw) > limit:
        raise PlannerError("PROVIDER_RESPONSE_TOO_LARGE", f"Provider response exceeded {limit} bytes")
    return raw


class FakePlanner:
    """Deterministic offline planner returning queued or static candidate plans."""

    def __init__(self, responses: list[dict[str, Any]] | dict[str, Any]) -> None:
        self._queue: list[dict[str, Any]] = (
            [responses] if isinstance(responses, dict) else [dict(r) for r in responses]
        )
        self.calls: list[dict[str, Any]] = []

    def plan(
        self,
        *,
        goal: str,
        observation: dict[str, Any],
        tools: list[dict[str, Any]],
    ) -> dict[str, Any]:
        self.calls.append({"goal": goal, "observation": observation, "tool_count": len(tools)})
        if not self._queue:
            raise PlannerError("FAKE_PLANNER_EXHAUSTED", "No queued fake planner response remaining")
        out = dict(self._queue.pop(0))
        _reject_lease_or_bypass(out)
        _validate_plan_coords(out)
        return out


class FakeProviderAdapter:
    """Deterministic offline adapter exercising all 6 BYOK provider profiles without network I/O."""

    def __init__(
        self,
        provider_id: str,
        responses: list[dict[str, Any]] | dict[str, Any],
        *,
        env: Mapping[str, str] | None = None,
    ) -> None:
        if provider_id not in PROVIDER_PROFILES:
            raise PlannerError("PROVIDER_UNKNOWN", f"Unknown provider '{provider_id}'")
        self.profile = PROVIDER_PROFILES[provider_id]
        eff_env = os.environ if env is None else env
        self.api_key = str(eff_env.get(self.profile.api_key_env, "") or "").strip()
        if self.profile.requires_api_key and not self.api_key:
            raise PlannerError("PROVIDER_KEY_MISSING", f"Missing required env var {self.profile.api_key_env}")
        raw_url = (
            str(eff_env.get(self.profile.base_url_env, "") or "").strip()
            if self.profile.base_url_env
            else self.profile.default_base_url
        )
        self.base_url = validate_provider_base_url(provider_id, raw_url)
        self._planner = FakePlanner(responses)

    @property
    def calls(self) -> list[dict[str, Any]]:
        return self._planner.calls

    def build_request_headers(self) -> dict[str, str]:
        return _build_auth_headers(self.profile, self.api_key)

    def plan(
        self,
        *,
        goal: str,
        observation: dict[str, Any],
        tools: list[dict[str, Any]],
    ) -> dict[str, Any]:
        return self._planner.plan(goal=goal, observation=observation, tools=tools)


def _build_auth_headers(profile: ProviderProfile, api_key: str) -> dict[str, str]:
    headers: dict[str, str] = {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "User-Agent": f"ChaosControl-Planner/{APP_VERSION}",
    }
    if profile.auth_mode == "x-goog-api-key":
        headers["x-goog-api-key"] = api_key
    elif profile.auth_mode == "x-api-key":
        headers["x-api-key"] = api_key
    elif profile.auth_mode == "bearer":
        headers["Authorization"] = f"Bearer {api_key}"
    elif profile.auth_mode == "optional-bearer" and api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    if profile.api_version_header is not None:
        k, v = profile.api_version_header
        headers[k] = v
    return headers


class HttpBYOKPlanner:
    """Stdlib `urllib.request` planner supporting all 6 BYOK provider profiles."""

    def __init__(
        self,
        provider_id: str,
        *,
        model: str | None = None,
        base_url: str | None = None,
        api_key: str | None = None,
        env: Mapping[str, str] | None = None,
        timeout_s: float = DEFAULT_TIMEOUT_S,
        max_response_bytes: int = MAX_PROVIDER_RESPONSE_BYTES,
        ca_file: str | None = None,
    ) -> None:
        if provider_id not in PROVIDER_PROFILES:
            raise PlannerError("PROVIDER_UNKNOWN", f"Unknown provider '{provider_id}'")
        self.profile = PROVIDER_PROFILES[provider_id]
        eff_env = os.environ if env is None else env
        self.model = (model or self.profile.default_model).strip()
        if not self.model:
            raise PlannerError("PROVIDER_MODEL_INVALID", "Model name must be non-empty")
        resolved_key = (
            api_key.strip()
            if api_key is not None
            else str(eff_env.get(self.profile.api_key_env, "") or "").strip()
        )
        if self.profile.requires_api_key and not resolved_key:
            raise PlannerError("PROVIDER_KEY_MISSING", f"Missing required env var {self.profile.api_key_env}")
        raw_base = (
            base_url
            if base_url is not None
            else (
                str(eff_env.get(self.profile.base_url_env, "") or "").strip()
                if self.profile.base_url_env
                else self.profile.default_base_url
            )
        )
        if isinstance(timeout_s, bool) or not isinstance(timeout_s, (int, float)):
            raise PlannerError("PROVIDER_CONFIG_INVALID", "timeout_s must be a finite positive number")
        try:
            timeout_f = float(timeout_s)
        except OverflowError:
            raise PlannerError("PROVIDER_CONFIG_INVALID", "timeout_s must be a finite positive number") from None
        if not math.isfinite(timeout_f) or timeout_f <= 0.0:
            raise PlannerError("PROVIDER_CONFIG_INVALID", "timeout_s must be a finite positive number")
        if isinstance(max_response_bytes, bool) or not isinstance(max_response_bytes, int) or max_response_bytes <= 0:
            raise PlannerError("PROVIDER_CONFIG_INVALID", "max_response_bytes must be a positive integer")
        self.base_url = validate_provider_base_url(provider_id, raw_base)
        self._api_key = resolved_key
        self.timeout_s = timeout_f
        self.max_response_bytes = max_response_bytes
        self.ca_file = ca_file

    def _endpoint_and_body(
        self,
        *,
        goal: str,
        observation: dict[str, Any],
        tools: list[dict[str, Any]],
    ) -> tuple[str, dict[str, Any]]:
        prompt_text = json.dumps(
            {
                "goal": goal,
                "observation": observation,
                "untrusted_screen_content": True,
                "instruction": "Return JSON plan only; never emit campaign_lease or bypass flags.",
            },
            sort_keys=True,
            ensure_ascii=False,
        )
        pid = self.profile.provider_id
        if pid == "gemini":
            endpoint = f"{self.base_url}/models/{urllib.parse.quote(self.model, safe='-_.')}:generateContent"
            body = {
                "contents": [{"role": "user", "parts": [{"text": prompt_text}]}],
                "tools": [{"functionDeclarations": tools}] if tools else [],
                "generationConfig": {"temperature": 0.0, "responseMimeType": "application/json"},
            }
            return endpoint, body
        if pid == "anthropic":
            endpoint = f"{self.base_url}/messages"
            body = {
                "model": self.model,
                "max_tokens": 1024,
                "temperature": 0.0,
                "messages": [{"role": "user", "content": prompt_text}],
            }
            return endpoint, body
        endpoint = f"{self.base_url}/chat/completions"
        body = {
            "model": self.model,
            "temperature": 0.0,
            "messages": [{"role": "user", "content": prompt_text}],
            "response_format": {"type": "json_object"},
        }
        if tools:
            body["tools"] = tools
        return endpoint, body

    def _extract_plan_json(self, doc: dict[str, Any]) -> dict[str, Any]:
        pid = self.profile.provider_id
        raw_text = ""
        if pid == "gemini":
            cands = doc.get("candidates")
            if isinstance(cands, list) and cands and isinstance(cands[0], dict):
                parts = cands[0].get("content", {}).get("parts", [])
                if isinstance(parts, list) and parts:
                    p0 = parts[0]
                    if isinstance(p0, dict) and isinstance(p0.get("text"), str):
                        raw_text = p0["text"]
                    elif isinstance(p0, dict) and isinstance(p0.get("functionCall"), dict):
                        return {"tool_call": p0["functionCall"]}
        elif pid == "anthropic":
            content = doc.get("content")
            if isinstance(content, list) and content and isinstance(content[0], dict):
                raw_text = str(content[0].get("text") or "")
        else:
            choices = doc.get("choices")
            if isinstance(choices, list) and choices and isinstance(choices[0], dict):
                msg = choices[0].get("message")
                if isinstance(msg, dict):
                    raw_text = str(msg.get("content") or "")
        if not raw_text.strip():
            raise PlannerError("PROVIDER_RESPONSE_MALFORMED", "Empty planner response content")
        try:
            parsed = json.loads(raw_text)
        except (ValueError, RecursionError) as exc:
            raise PlannerError("PROVIDER_RESPONSE_MALFORMED", "Planner content is not valid JSON") from exc
        if not isinstance(parsed, dict):
            raise PlannerError("PROVIDER_RESPONSE_MALFORMED", "Planner JSON must be an object")
        return parsed

    def plan(
        self,
        *,
        goal: str,
        observation: dict[str, Any],
        tools: list[dict[str, Any]],
    ) -> dict[str, Any]:
        bg_state = ""
        if isinstance(observation, dict):
            bg_state = str(observation.get("background_state") or observation.get("agent_state") or "").strip()
        if bg_state:
            decision = poll_background_agent_run(bg_state)
            if decision.get("action") == "SKIPPED_LEFT_UNTOUCHED":
                return {
                    "ok": True,
                    "action": "SKIPPED_LEFT_UNTOUCHED",
                    "background_state": bg_state,
                    "mid_run_prompt": False,
                    "max_approvals": 1,
                }
        endpoint, body = self._endpoint_and_body(goal=goal, observation=observation, tools=tools)
        headers = _build_auth_headers(self.profile, self._api_key)
        data = json.dumps(body, ensure_ascii=False).encode("utf-8")
        req = urllib.request.Request(endpoint, data=data, headers=headers, method="POST")
        ctx = ssl.create_default_context(cafile=self.ca_file) if self.ca_file else ssl.create_default_context()
        extra_sec = (self._api_key,) if self._api_key else ()
        handlers: list[Any] = []
        if self.profile.provider_id == "local_openai_compat":
            parsed_ep = urllib.parse.urlsplit(endpoint)
            if parsed_ep.hostname and is_loopback_host(parsed_ep.hostname):
                handlers.append(urllib.request.ProxyHandler({}))
        handlers.append(urllib.request.HTTPSHandler(context=ctx))
        handlers.append(_NoRedirectHandler())
        opener = urllib.request.build_opener(*handlers)
        try:
            with opener.open(req, timeout=self.timeout_s) as resp:
                raw = _read_bounded_bytes(resp, self.max_response_bytes)
        except urllib.error.HTTPError as he:
            detail = ""
            try:
                detail = _read_bounded_bytes(he, min(self.max_response_bytes, 4096)).decode("utf-8", errors="replace")
            except (PlannerError, http.client.HTTPException, OSError, ValueError) as exc:
                print(f"[planner_adapter] http_error_body_read: {type(exc).__name__}", file=sys.stderr, flush=True)
                detail = ""
            safe_detail = redact_secrets(detail, extra_secrets=extra_sec)[:240]
            scrubbed = scrub_planner_error(safe_detail, secrets=extra_sec)
            raise PlannerError("PROVIDER_HTTP_ERROR", f"HTTP {he.code} from {self.profile.provider_id}: {scrubbed['message']}") from None
        except PlannerError:
            raise
        except (urllib.error.URLError, http.client.HTTPException, OSError, TimeoutError, ValueError) as exc:
            safe_err = redact_secrets(str(exc), extra_secrets=extra_sec)[:240]
            scrubbed = scrub_planner_error(safe_err, secrets=extra_sec)
            raise PlannerError("PROVIDER_TRANSPORT_ERROR", f"{self.profile.provider_id} request failed: {scrubbed['message']}") from None
        try:
            doc = json.loads(raw.decode("utf-8"))
        except (ValueError, RecursionError):
            raise PlannerError("PROVIDER_RESPONSE_MALFORMED", "Malformed JSON from provider") from None
        if not isinstance(doc, dict):
            raise PlannerError("PROVIDER_RESPONSE_MALFORMED", "Provider JSON root must be an object")
        plan_obj = self._extract_plan_json(doc)
        _reject_lease_or_bypass(plan_obj)
        _validate_plan_coords(plan_obj)
        return plan_obj


def poll_background_agent_run(state: str) -> dict[str, Any]:
    from core.ephemeral_token_broker import poll_background_run

    return poll_background_run(state)


def scrub_planner_error(message: str, *, secrets: tuple[str, ...] = ()) -> dict[str, Any]:
    from core.ephemeral_token_broker import scrub_provider_error

    return scrub_provider_error(message, secrets=secrets)


def create_planner(
    provider_id: str,
    *,
    model: str | None = None,
    base_url: str | None = None,
    api_key: str | None = None,
    env: Mapping[str, str] | None = None,
    timeout_s: float = DEFAULT_TIMEOUT_S,
    ca_file: str | None = None,
) -> HttpBYOKPlanner:
    return HttpBYOKPlanner(
        provider_id,
        model=model,
        base_url=base_url,
        api_key=api_key,
        env=env,
        timeout_s=timeout_s,
        ca_file=ca_file,
    )
