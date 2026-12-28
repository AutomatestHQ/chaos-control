# SPDX-License-Identifier: Apache-2.0
"""Zero-trust UI/OCR span-grounding and local-endpoint cloud-key isolation guard (MAX_APPROVALS = 1).

Clean-room implementation of Wave LGX [LGX-CTL-E1] (#317):
- Strips cloud API secret env vars on loopback/private/CGNAT/link-local/NAT64/unspecified/
  local-domain and plaintext HTTP targets (#621).
- Scopes max_completion_tokens strictly to HTTPS official OpenAI API hosts (#600).
- Normalizes Ollama stop/max_output_tokens into options.stop / options.num_predict (#678).
- Blocks fetch_urls SSRF kwargs recursively (#449) and YAML anchors/aliases/merge/cycles/DAG bombs (#700).
- Requires extracted UI action targets to ground inside distinct non-excluded @n1..@nK A11y/OculiX nodes.
"""
from __future__ import annotations

from bisect import bisect_right
from collections.abc import Mapping, Sequence, Set as AbstractSet
import copy
import ipaddress
import re
import socket
import types
from typing import Any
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
_EXTRA_STRIP_ENV_KEYS: frozenset[str] = frozenset({
    "AZURE_OPENAI_API_KEY",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "COHERE_API_KEY",
    "MISTRAL_API_KEY",
    "OPENROUTER_API_KEY",
    "HF_TOKEN",
    "HUGGINGFACE_HUB_TOKEN",
    "DEEPSEEK_API_KEY",
})
_ALL_STRIP_ENV_KEYS: frozenset[str] = CLOUD_SECRET_ENV_KEYS | _EXTRA_STRIP_ENV_KEYS
_FORBIDDEN_INFERENCE_KWARGS: frozenset[str] = frozenset({
    "max_workers",
    "fuzzy_alignment_threshold",
    "fuzzy_alignment_min_density",
    "exact_alignment_algorithm",
    "fuzzy_alignment_algorithm",
    "fetch_urls",
})
_YAML_MERGE_OR_TAG_RE = re.compile(
    r"(?:^|[\s,{])(?:<<(?:\s|#[^\n]*)*:|!!merge\b|!?<?tag:yaml\.org,2002:merge>?\b|%TAG\b)",
    re.MULTILINE,
)
_YAML_ANCHOR_ALIAS_RE = re.compile(
    r"(?:^|(?<=:[\t ])|(?<=-[\t ])|(?<=[\[,{])|(?<=[\t ]))"
    r"([&*])([^\s\[\]{},]+)",
    re.MULTILINE,
)
_HTML_ENTITY_RE = re.compile(r"^[A-Za-z][A-Za-z0-9]*;$")
_NODE_ID_RE = re.compile(r"^@n[1-9]\d*$", re.ASCII)
_NONSTD_IPV4_RE = re.compile(r"^(?:0x[0-9a-f]+|\d+)(?:\.(?:0x[0-9a-f]+|\d+)){0,3}$")
_CGNAT_NET = ipaddress.IPv4Network("100.64.0.0/10")
_NAT64_NET = ipaddress.IPv6Network("64:ff9b::/96")
_IPV4_COMPAT_NET = ipaddress.IPv6Network("::/96")
_IPV4_TRANSLATED_NET = ipaddress.IPv6Network("::ffff:0:0/96")
_LOCAL_SUFFIXES: tuple[str, ...] = (".localhost", ".local", ".localdomain", ".lan", ".internal", ".home.arpa")
_LOCAL_HOSTS: frozenset[str] = frozenset({
    "localhost",
    "localhost6",
    "localhost6.localdomain6",
    "ip6-localhost",
    "ip6-loopback",
    "metadata",
})
_METADATA_IPS: frozenset[str] = frozenset({"100.100.100.200", "168.63.129.16", "169.254.169.254", "fd00:ec2::254"})
_MAX_GRAPH_DEPTH = 128
_MAX_GRAPH_NODES = 100_000


def _is_str_or_bytes_seq(obj: Any) -> bool:
    return isinstance(obj, (str, bytes, bytearray, memoryview))


def _parse_endpoint_url(endpoint_url: str) -> tuple[urllib.parse.SplitResult, str]:
    if not isinstance(endpoint_url, str):
        raise ValueError(f"Invalid inference endpoint URL: {endpoint_url!r}")
    cleaned = endpoint_url.strip()
    if not cleaned or "\\" in cleaned or any(ord(ch) <= 0x20 or 0x7F <= ord(ch) <= 0x9F for ch in cleaned):
        raise ValueError(f"Invalid inference endpoint URL: {endpoint_url!r}")
    if any(unicodedata.category(ch) == "Cf" for ch in cleaned):
        raise ValueError(f"Invalid inference endpoint URL: {endpoint_url!r}")
    parsed = urllib.parse.urlsplit(cleaned)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
        raise ValueError(f"Invalid inference endpoint URL: {endpoint_url!r}")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError(f"URL userinfo forbidden in inference endpoint: {endpoint_url!r}")
    _ = parsed.port  # validates numeric port in 0..65535
    raw_host = parsed.hostname.strip().lower()
    if not raw_host.isascii():
        raise ValueError(f"Non-ASCII hostname forbidden in inference endpoint: {endpoint_url!r}")
    host = raw_host[:-1] if raw_host.endswith(".") else raw_host
    if not host or host.endswith(".") or "" in host.split("."):
        raise ValueError(f"Invalid inference endpoint URL: {endpoint_url!r}")
    return parsed, host


def _is_non_public_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip_obj, ipaddress.IPv6Address):
        if ip_obj.ipv4_mapped is not None:
            return _is_non_public_ip(ip_obj.ipv4_mapped)
        if ip_obj in _NAT64_NET or ip_obj in _IPV4_TRANSLATED_NET or (ip_obj in _IPV4_COMPAT_NET and int(ip_obj) > 1):
            embedded = ipaddress.IPv4Address(int(ip_obj) & 0xFFFFFFFF)
            return _is_non_public_ip(embedded)
    if str(ip_obj) in _METADATA_IPS or (ip_obj.version == 4 and ip_obj in _CGNAT_NET):
        return True
    return bool(
        ip_obj.is_loopback
        or ip_obj.is_private
        or ip_obj.is_link_local
        or ip_obj.is_unspecified
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or not ip_obj.is_global
    )


def is_local_or_private_endpoint(endpoint_url: str) -> bool:
    _, host = _parse_endpoint_url(endpoint_url)
    if "%" in host:
        base_host, _zone = host.split("%", 1)
        try:
            ip_z = ipaddress.ip_address(base_host)
        except ValueError as exc:
            raise ValueError(f"Percent-encoded hostname forbidden: {endpoint_url!r}") from exc
        if isinstance(ip_z, ipaddress.IPv6Address):
            return True
        raise ValueError(f"Percent-encoded hostname forbidden: {endpoint_url!r}")
    if host in _LOCAL_HOSTS or host.endswith(_LOCAL_SUFFIXES):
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
    return _is_non_public_ip(ip_obj)


def is_official_openai_host(endpoint_url: str) -> bool:
    try:
        parsed, host = _parse_endpoint_url(endpoint_url)
    except ValueError:
        return False
    if "%" in host:
        return False
    return (
        parsed.scheme.lower() == "https"
        and parsed.port in (None, 443)
        and (host == "api.openai.com" or host.endswith(".api.openai.com"))
    )


def _strict_positive_int(val: Any, name: str) -> int:
    if isinstance(val, bool) or not isinstance(val, int) or val <= 0:
        raise ValueError(f"{name} must be a positive integer, got {val!r}")
    return val


def _assert_no_nested_fetch_urls(obj: Any) -> None:
    if isinstance(obj, Mapping):
        for k, v in obj.items():
            if isinstance(k, str) and k.strip().lower() == "fetch_urls" and bool(v):
                raise PermissionError("SSRF_FETCH_URLS_FORBIDDEN: fetch_urls is blocked in ChaosControl")
            _assert_no_nested_fetch_urls(v)
    elif isinstance(obj, Sequence) and not _is_str_or_bytes_seq(obj):
        for item in obj:
            _assert_no_nested_fetch_urls(item)


def sanitize_provider_dispatch(
    endpoint_url: str,
    env_map: Mapping[str, Any],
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

    _assert_no_nested_fetch_urls(payload)
    parsed, _ = _parse_endpoint_url(endpoint_url)
    is_https = parsed.scheme.lower() == "https"
    local_ep = is_local_or_private_endpoint(endpoint_url)
    strip_secrets = local_ep or not is_https

    clean_env: dict[Any, Any] = {}
    for k, v in env_map.items():
        if strip_secrets:
            if isinstance(k, str):
                if k.strip().upper() in _ALL_STRIP_ENV_KEYS:
                    continue
            elif isinstance(k, (bytes, bytearray, memoryview)):
                if bytes(k).decode("utf-8", errors="ignore").strip().upper() in _ALL_STRIP_ENV_KEYS:
                    continue
            else:
                continue
        clean_env[k] = v

    official_oai = kind == "openai_compat" and is_official_openai_host(endpoint_url)
    clean_payload: dict[str, Any] = {}
    tok_keys: list[str] = []
    stop_keys: list[str] = []
    for k, v in payload.items():
        if not isinstance(k, str):
            raise ValueError(f"Payload key must be a string, got {type(k).__name__}")
        norm_k = k.strip().lower()
        if norm_k in _FORBIDDEN_INFERENCE_KWARGS:
            continue
        if norm_k == "max_completion_tokens" and not official_oai:
            continue
        if norm_k == "max_tokens" and official_oai and any(
            isinstance(pk, str) and pk.strip().lower() == "max_output_tokens" for pk in payload
        ):
            continue
        if norm_k == "max_output_tokens":
            tok_keys.append(k)
        if kind == "ollama" and norm_k == "stop":
            stop_keys.append(k)
        clean_payload[k] = copy.deepcopy(v)

    if len(tok_keys) > 1:
        raise ValueError(f"Duplicate max_output_tokens keys: {tok_keys!r}")
    if tok_keys:
        tok_limit = _strict_positive_int(clean_payload.pop(tok_keys[0]), "max_output_tokens")
        if official_oai:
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

    if len(stop_keys) > 1:
        raise ValueError(f"Duplicate stop keys: {stop_keys!r}")
    if kind == "ollama" and stop_keys:
        raw_stop = clean_payload.pop(stop_keys[0])
        if isinstance(raw_stop, str):
            stop_list = [raw_stop]
        elif isinstance(raw_stop, Sequence) and not _is_str_or_bytes_seq(raw_stop):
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

    if kind == "ollama" and "options" in clean_payload and clean_payload["options"] is not None:
        if not isinstance(clean_payload["options"], Mapping):
            raise ValueError("ollama payload 'options' must be a mapping")
        opts_chk = clean_payload["options"]
        if "num_predict" in opts_chk:
            _strict_positive_int(opts_chk["num_predict"], "options.num_predict")
        if "stop" in opts_chk:
            opt_stop = opts_chk["stop"]
            if not (
                isinstance(opt_stop, str)
                or (
                    isinstance(opt_stop, Sequence)
                    and not _is_str_or_bytes_seq(opt_stop)
                    and all(isinstance(x, str) for x in opt_stop)
                )
            ):
                raise ValueError("ollama 'options.stop' must be a string or sequence of strings")

    return {
        "local_endpoint": local_ep,
        "env": clean_env,
        "payload": clean_payload,
        "max_approvals": MAX_APPROVALS,
    }


def _has_yaml_alias_or_anchor(text: str) -> bool:
    if _YAML_MERGE_OR_TAG_RE.search(text):
        return True
    for line in text.splitlines():
        stripped = line.lstrip()
        if stripped.startswith("#"):
            continue
        code_part = line.split(" #", 1)[0]
        for m in _YAML_ANCHOR_ALIAS_RE.finditer(code_part):
            sigil, name = m.group(1), m.group(2)
            if sigil == "&" and _HTML_ENTITY_RE.fullmatch(name):
                continue
            if sigil == "*" and len(name) > 1 and name.endswith("*"):
                continue
            if m.start() > 0 and code_part[m.start() - 1] in (" ", "\t"):
                prefix = code_part[: m.start()].rstrip()
                if prefix and not prefix.endswith((":", "-", "[", ",", "{")) and re.fullmatch(r"\w+", prefix) is not None:
                    # Allow plain prose/SQL/math unless sigil starts an anchor marker.
                    if name[0] not in "!$~@(":
                        continue
            return True
    return False


def assert_no_yaml_aliases_or_cycles(raw_text: str | bytes | None, container: Any = None) -> None:
    if isinstance(raw_text, (bytes, bytearray, memoryview)):
        decoded = bytes(raw_text).decode("utf-8", errors="replace")
    elif raw_text is None:
        decoded = ""
    elif isinstance(raw_text, str):
        decoded = raw_text
    else:
        raise ValueError("raw_text must be a string, bytes, or None")

    cleaned = unicodedata.normalize(
        "NFKC",
        "".join(ch for ch in decoded if unicodedata.category(ch) not in ("Cf", "Cs")),
    )
    if _has_yaml_alias_or_anchor(cleaned):
        raise ValueError("YAML_ALIAS_FORBIDDEN: YAML anchors/aliases (&name / *name / <<:) are blocked (#700)")

    seen: set[int] = set()
    visited = 0

    def _walk(obj: Any, depth: int) -> None:
        nonlocal visited
        if obj is None or isinstance(obj, (bool, int, float, complex, str, bytes, bytearray, memoryview, type, types.ModuleType, types.FunctionType)):
            return
        is_container = (
            isinstance(obj, (Mapping, AbstractSet))
            or (isinstance(obj, Sequence) and not _is_str_or_bytes_seq(obj))
            or hasattr(obj, "__dict__")
            or hasattr(obj, "__slots__")
        )
        if not is_container:
            return
        if depth > _MAX_GRAPH_DEPTH:
            raise ValueError("CYCLIC_OR_DEEP_ATTRIBUTE_GRAPH: nesting depth exceeded (#700)")
        visited += 1
        if visited > _MAX_GRAPH_NODES:
            raise ValueError("ATTRIBUTE_GRAPH_NODE_LIMIT_EXCEEDED: potential DAG bomb (#700)")
        oid = id(obj)
        if oid in seen:
            raise ValueError("CYCLIC_ATTRIBUTE_GRAPH: circular reference detected (#700)")
        seen.add(oid)
        try:
            if isinstance(obj, Mapping):
                for k, v in obj.items():
                    visited += 1
                    if visited > _MAX_GRAPH_NODES:
                        raise ValueError("ATTRIBUTE_GRAPH_NODE_LIMIT_EXCEEDED: potential DAG bomb (#700)")
                    _walk(k, depth + 1)
                    _walk(v, depth + 1)
            elif isinstance(obj, (Sequence, AbstractSet)):
                for child in obj:
                    _walk(child, depth + 1)
            else:
                if hasattr(obj, "__dict__"):
                    _walk(vars(obj), depth + 1)
                slots = getattr(type(obj), "__slots__", ())
                if isinstance(slots, str):
                    slots = (slots,)
                for slot in slots:
                    if hasattr(obj, slot):
                        _walk(getattr(obj, slot), depth + 1)
        finally:
            seen.discard(oid)

    _walk(container, 0)


def ground_ui_observation_targets(
    observed_nodes: Sequence[Mapping[str, Any]],
    extracted_targets: Sequence[Mapping[str, Any]],
    *,
    excluded_packages: Sequence[str] = (),
) -> dict[str, Any]:
    if _is_str_or_bytes_seq(observed_nodes) or not isinstance(observed_nodes, Sequence):
        raise ValueError("observed_nodes must be a sequence of mappings")
    if _is_str_or_bytes_seq(extracted_targets) or not isinstance(extracted_targets, Sequence):
        raise ValueError("extracted_targets must be a sequence of mappings")
    if _is_str_or_bytes_seq(excluded_packages) or not isinstance(excluded_packages, Sequence):
        raise ValueError("excluded_packages must be a sequence of package strings")

    excl: set[str] = set()
    for p in excluded_packages:
        if not isinstance(p, str):
            raise ValueError("excluded_packages entries must be strings")
        norm_p = "".join(ch for ch in p if unicodedata.category(ch) != "Cf").strip().casefold()
        if norm_p:
            excl.add(norm_p)
    segments: list[tuple[int, int, str, str]] = []
    seg_starts: list[int] = []
    seen_node_ids: set[str] = set()
    buf: list[str] = []
    cursor = 0
    for node in observed_nodes:
        if not isinstance(node, Mapping):
            continue
        raw_pkg = node.get("package")
        if raw_pkg is not None and not isinstance(raw_pkg, str):
            continue
        pkg = "".join(ch for ch in (raw_pkg or "") if unicodedata.category(ch) != "Cf").strip().casefold()
        if (excl and not pkg) or pkg in excl or bool(node.get("masked")):
            continue
        raw_a11y = node.get("text")
        raw_ocr = node.get("ocr_text")
        if raw_a11y is not None and not isinstance(raw_a11y, str):
            raw_a11y = ""
        if raw_ocr is not None and not isinstance(raw_ocr, str):
            raw_ocr = ""
        a11y_text = (raw_a11y or "").strip()
        ocr_text = (raw_ocr or "").strip()
        label = a11y_text or ocr_text
        raw_id = node.get("node_id")
        if not isinstance(raw_id, str):
            continue
        node_id = raw_id.strip()
        if not label or not _NODE_ID_RE.fullmatch(node_id):
            continue
        if node_id in seen_node_ids:
            raise ValueError(f"DUPLICATE_NODE_ID: {node_id!r}")
        seen_node_ids.add(node_id)
        if buf:
            buf.append("\n")
            cursor += 1
        s0 = cursor
        buf.append(label)
        cursor += len(label)
        tier = "tier1_a11y" if a11y_text else "tier2_oculix"
        seg_starts.append(s0)
        segments.append((s0, cursor, node_id, tier))

    surface_text = "".join(buf)
    grounded: list[dict[str, Any]] = []
    quarantined: list[dict[str, Any]] = []
    consumed: list[tuple[int, int]] = []
    search_from = 0

    def _overlaps(s: int, e: int) -> bool:
        return any(s < ce and e > cs for cs, ce in consumed)

    for tgt in extracted_targets:
        if not isinstance(tgt, Mapping):
            quarantined.append({"intent": "unknown", "text": "", "char_interval": None, "reason": "INVALID_TARGET_ENTRY"})
            continue
        raw_text = tgt.get("text")
        raw_intent = tgt.get("intent")
        if not isinstance(raw_text, str):
            continue
        needle = raw_text.strip()
        intent = raw_intent if isinstance(raw_intent, str) and raw_intent else "tap"
        if not needle:
            continue

        matched_interval: tuple[int, int] | None = None
        matched_seg: tuple[int, int, str, str] | None = None
        saw_any_hit = False
        # Prefer exact full-node matches before substring matches.
        for seg in segments:
            s0, s1, _nid, _tier = seg
            if surface_text[s0:s1] == needle and not _overlaps(s0, s1):
                matched_interval = (s0, s1)
                matched_seg = seg
                saw_any_hit = True
                break
        if matched_seg is None:
            for start_at in (search_from, 0):
                end_bound = len(surface_text) if start_at == search_from else min(len(surface_text), search_from + len(needle) - 1)
                idx = surface_text.find(needle, start_at, end_bound) if end_bound > start_at else -1
                while idx >= 0:
                    saw_any_hit = True
                    end_pos = idx + len(needle)
                    if not _overlaps(idx, end_pos):
                        seg_i = bisect_right(seg_starts, idx) - 1
                        if seg_i >= 0:
                            seg = segments[seg_i]
                            if seg[0] <= idx and end_pos <= seg[1]:
                                matched_interval = (idx, end_pos)
                                matched_seg = seg
                                break
                    idx = surface_text.find(needle, idx + 1, end_bound)
                if matched_seg is not None:
                    break

        if matched_seg is None or matched_interval is None:
            reason = "CROSS_NODE_BOUNDARY" if saw_any_hit else "UNGROUNDED_UI_SPAN"
            quarantined.append({"intent": intent, "text": needle, "char_interval": None, "reason": reason})
            continue

        consumed.append(matched_interval)
        search_from = matched_interval[1]
        grounded.append({
            "intent": intent,
            "node_id": matched_seg[2],
            "text": needle,
            "char_interval": matched_interval,
            "tier": matched_seg[3],
        })

    return {
        "ok": len(quarantined) == 0,
        "max_approvals": MAX_APPROVALS,
        "grounded": grounded,
        "quarantined": quarantined,
    }
