# SPDX-License-Identifier: Apache-2.0
"""Zero-trust UI/OCR span-grounding and local-endpoint cloud-key isolation guard (MAX_APPROVALS = 1).

Clean-room implementation of Wave LGX [LGX-CTL-E1] (#317):
- Strips cloud API secret env vars on loopback/private/link-local/unspecified/local-domain targets (#621).
- Scopes max_completion_tokens strictly to HTTPS official OpenAI API hosts (#600).
- Normalizes Ollama stop/max_output_tokens into options.stop / options.num_predict (#678).
- Blocks fetch_urls SSRF kwargs (#449) and YAML anchors/aliases/cycles/DAG bombs (#700).
- Requires extracted UI action targets to ground inside one non-excluded @n1..@nK A11y/OculiX node.
"""
from __future__ import annotations

import ipaddress
import re
import socket
from typing import Any, Mapping, Sequence
import unicodedata
import urllib.parse

MAX_APPROVALS: int = 1
MID_RUN_APPROVALS_ALLOWED: int = 0
POST_RUN_APPROVALS_ALLOWED: int = 0

CLOUD_SECRET_ENV_KEYS: frozenset[str] = frozenset({
    "GEMINI_API_KEY",
    "GOOGLE_API_KEY",
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "GROK_API_KEY",
    "XAI_API_KEY",
    "LANGEXTRACT_API_KEY",
})
_FORBIDDEN_INFERENCE_KWARGS: frozenset[str] = frozenset({
    "max_workers",
    "fuzzy_alignment_threshold",
    "fuzzy_alignment_min_density",
    "exact_alignment_algorithm",
    "fuzzy_alignment_algorithm",
    "fetch_urls",
})
_YAML_ALIAS_OR_ANCHOR_RE = re.compile(
    r"(?:^|[\s\[,{:])(?:&[A-Za-z0-9_.-]+|\*[A-Za-z0-9_.-]+|<<\s*:)",
    re.MULTILINE,
)
_NODE_ID_RE = re.compile(r"^@n[1-9]\d*$")
_NONSTD_IPV4_RE = re.compile(r"^(?:0x[0-9a-f]+|\d+)(?:\.(?:0x[0-9a-f]+|\d+)){0,3}$")
_MAX_GRAPH_DEPTH = 128
_MAX_GRAPH_NODES = 100_000


def _parse_endpoint_url(endpoint_url: str) -> tuple[urllib.parse.SplitResult, str]:
    if not isinstance(endpoint_url, str):
        raise ValueError(f"Invalid inference endpoint URL: {endpoint_url!r}")
    cleaned = endpoint_url.strip()
    if not cleaned or "\\" in cleaned or any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in cleaned):
        raise ValueError(f"Invalid inference endpoint URL: {endpoint_url!r}")
    parsed = urllib.parse.urlsplit(cleaned)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
        raise ValueError(f"Invalid inference endpoint URL: {endpoint_url!r}")
    host = parsed.hostname.strip().lower().rstrip(".")
    if not host:
        raise ValueError(f"Invalid inference endpoint URL: {endpoint_url!r}")
    return parsed, host


def is_local_or_private_endpoint(endpoint_url: str) -> bool:
    _, host = _parse_endpoint_url(endpoint_url)
    if host in ("localhost", "ip6-localhost") or host.endswith((".localhost", ".local", ".lan")):
        return True
    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address | None = None
    try:
        ip_obj = ipaddress.ip_address(host)
    except ValueError:
        if _NONSTD_IPV4_RE.fullmatch(host):
            try:
                ip_obj = ipaddress.IPv4Address(socket.inet_aton(host))
            except OSError:
                return False
    if ip_obj is None:
        return False
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped
    return bool(ip_obj.is_loopback or ip_obj.is_private or ip_obj.is_link_local or ip_obj.is_unspecified)


def is_official_openai_host(endpoint_url: str) -> bool:
    try:
        parsed, host = _parse_endpoint_url(endpoint_url)
    except ValueError:
        return False
    return parsed.scheme.lower() == "https" and (host == "api.openai.com" or host.endswith(".api.openai.com"))


def _strict_positive_int(val: Any, name: str) -> int:
    if isinstance(val, bool) or not isinstance(val, int) or val <= 0:
        raise ValueError(f"{name} must be a positive integer, got {val!r}")
    return val


def sanitize_provider_dispatch(
    endpoint_url: str,
    env_map: Mapping[str, str],
    payload: Mapping[str, Any],
    *,
    provider_kind: str = "openai_compat",
) -> dict[str, Any]:
    if not isinstance(env_map, Mapping):
        raise ValueError("env_map must be a mapping")
    if not isinstance(payload, Mapping):
        raise ValueError("payload must be a mapping")
    if not isinstance(provider_kind, str) or not provider_kind.strip():
        raise ValueError("provider_kind must be a non-empty string")
    kind = provider_kind.strip().lower()

    for key, val in payload.items():
        if isinstance(key, str) and key.lower() == "fetch_urls" and bool(val):
            raise PermissionError("SSRF_FETCH_URLS_FORBIDDEN: fetch_urls is blocked in ChaosControl")

    local_ep = is_local_or_private_endpoint(endpoint_url)
    clean_env = {
        k: v
        for k, v in env_map.items()
        if not (local_ep and isinstance(k, str) and k.strip().upper() in CLOUD_SECRET_ENV_KEYS)
    }
    clean_payload = {
        k: v
        for k, v in payload.items()
        if not (isinstance(k, str) and k.lower() in _FORBIDDEN_INFERENCE_KWARGS)
    }

    tok_key = next((k for k in list(clean_payload) if isinstance(k, str) and k.lower() == "max_output_tokens"), None)
    if tok_key is not None:
        tok_limit = _strict_positive_int(clean_payload.pop(tok_key), "max_output_tokens")
        if kind == "openai_compat" and is_official_openai_host(endpoint_url):
            clean_payload["max_completion_tokens"] = tok_limit
        elif kind == "ollama":
            raw_opts = clean_payload.get("options")
            if raw_opts is not None and not isinstance(raw_opts, Mapping):
                raise ValueError("ollama payload 'options' must be a mapping")
            opts = dict(raw_opts) if isinstance(raw_opts, Mapping) else {}
            opts["num_predict"] = tok_limit
            clean_payload["options"] = opts
        else:
            clean_payload["max_tokens"] = tok_limit

    if kind == "ollama" and "stop" in clean_payload:
        raw_stop = clean_payload.pop("stop")
        if isinstance(raw_stop, str):
            stop_list = [raw_stop]
        elif isinstance(raw_stop, Sequence) and not isinstance(raw_stop, (bytes, bytearray)):
            if not all(isinstance(x, str) for x in raw_stop):
                raise ValueError("ollama 'stop' entries must be strings")
            stop_list = list(raw_stop)
        else:
            raise ValueError("ollama 'stop' must be a string or sequence of strings")
        raw_opts = clean_payload.get("options")
        if raw_opts is not None and not isinstance(raw_opts, Mapping):
            raise ValueError("ollama payload 'options' must be a mapping")
        opts = dict(raw_opts) if isinstance(raw_opts, Mapping) else {}
        opts["stop"] = stop_list
        clean_payload["options"] = opts

    return {
        "local_endpoint": local_ep,
        "env": clean_env,
        "payload": clean_payload,
        "max_approvals": MAX_APPROVALS,
    }


def assert_no_yaml_aliases_or_cycles(raw_text: str, container: Any = None) -> None:
    if raw_text is not None and not isinstance(raw_text, str):
        raise ValueError("raw_text must be a string or None")
    cleaned = "".join(ch for ch in (raw_text or "") if unicodedata.category(ch) not in ("Cf", "Cs"))
    if _YAML_ALIAS_OR_ANCHOR_RE.search(cleaned):
        raise ValueError("YAML_ALIAS_FORBIDDEN: YAML anchors/aliases (&name / *name / <<:) are blocked (#700)")

    seen: set[int] = set()
    visited = 0

    def _walk(obj: Any, depth: int) -> None:
        nonlocal visited
        if depth > _MAX_GRAPH_DEPTH:
            raise ValueError("CYCLIC_OR_DEEP_ATTRIBUTE_GRAPH: nesting depth exceeded (#700)")
        if isinstance(obj, (dict, list, tuple, set, frozenset)):
            visited += 1
            if visited > _MAX_GRAPH_NODES:
                raise ValueError("ATTRIBUTE_GRAPH_NODE_LIMIT_EXCEEDED: potential DAG bomb (#700)")
            oid = id(obj)
            if oid in seen:
                raise ValueError("CYCLIC_ATTRIBUTE_GRAPH: circular reference detected (#700)")
            seen.add(oid)
            try:
                if isinstance(obj, dict):
                    for k, v in obj.items():
                        _walk(k, depth + 1)
                        _walk(v, depth + 1)
                else:
                    for child in obj:
                        _walk(child, depth + 1)
            finally:
                seen.discard(oid)

    _walk(container, 0)


def ground_ui_observation_targets(
    observed_nodes: Sequence[Mapping[str, Any]],
    extracted_targets: Sequence[Mapping[str, Any]],
    *,
    excluded_packages: Sequence[str] = (),
) -> dict[str, Any]:
    if isinstance(observed_nodes, (str, bytes)) or not isinstance(observed_nodes, Sequence):
        raise ValueError("observed_nodes must be a sequence of mappings")
    if isinstance(extracted_targets, (str, bytes)) or not isinstance(extracted_targets, Sequence):
        raise ValueError("extracted_targets must be a sequence of mappings")
    if isinstance(excluded_packages, (str, bytes)) or not isinstance(excluded_packages, Sequence):
        raise ValueError("excluded_packages must be a sequence of package strings")

    excl = {p.strip().casefold() for p in excluded_packages if isinstance(p, str) and p.strip()}
    segments: list[tuple[int, int, Mapping[str, Any]]] = []
    buf: list[str] = []
    cursor = 0
    for node in observed_nodes:
        if not isinstance(node, Mapping):
            continue
        pkg = str(node.get("package") or "").strip().casefold()
        if pkg in excl or bool(node.get("masked")):
            continue
        a11y_text = str(node.get("text") or "").strip()
        ocr_text = str(node.get("ocr_text") or "").strip()
        label = a11y_text or ocr_text
        node_id = str(node.get("node_id") or "").strip()
        if not label or not _NODE_ID_RE.fullmatch(node_id):
            continue
        if buf:
            buf.append("\n")
            cursor += 1
        s0 = cursor
        buf.append(label)
        cursor += len(label)
        segments.append((s0, cursor, node))

    surface_text = "".join(buf)
    grounded: list[dict[str, Any]] = []
    quarantined: list[dict[str, Any]] = []
    search_from = 0
    for tgt in extracted_targets:
        if not isinstance(tgt, Mapping):
            continue
        needle = str(tgt.get("text") or "").strip()
        intent = str(tgt.get("intent") or "tap")
        if not needle:
            continue

        matched_interval: tuple[int, int] | None = None
        matched_owner: Mapping[str, Any] | None = None
        saw_any_hit = False
        for start_at in (search_from, 0):
            idx = surface_text.find(needle, start_at)
            while idx >= 0:
                saw_any_hit = True
                end_pos = idx + len(needle)
                owner = next((seg[2] for seg in segments if seg[0] <= idx and end_pos <= seg[1]), None)
                if owner is not None:
                    matched_interval = (idx, end_pos)
                    matched_owner = owner
                    break
                idx = surface_text.find(needle, idx + 1)
            if matched_owner is not None:
                break

        if matched_owner is None or matched_interval is None:
            reason = "CROSS_NODE_BOUNDARY" if saw_any_hit else "UNGROUNDED_UI_SPAN"
            quarantined.append({"intent": intent, "text": needle, "char_interval": None, "reason": reason})
            continue

        search_from = matched_interval[1]
        tier = "tier1_a11y" if str(matched_owner.get("text") or "").strip() else "tier2_oculix"
        grounded.append({
            "intent": intent,
            "node_id": matched_owner["node_id"],
            "text": needle,
            "char_interval": matched_interval,
            "tier": tier,
        })

    return {
        "ok": len(quarantined) == 0,
        "max_approvals": MAX_APPROVALS,
        "grounded": grounded,
        "quarantined": quarantined,
    }
