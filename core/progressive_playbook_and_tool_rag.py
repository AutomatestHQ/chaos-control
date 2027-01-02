# SPDX-License-Identifier: MIT
"""Phase-0 read-only Hybrid BM25+RRF playbook and tool-index retriever for ChaosControl.

Preserves APP_VERSION = "4.0.3", APP_VERSION_CODE = 38, MAX_APPROVALS = 1,
and fails closed on retired or unsupported device aliases. Zero third-party deps.
"""

from __future__ import annotations

from dataclasses import dataclass
import html
import math
import re
from typing import Mapping, Sequence
import unicodedata

from core._ctl3_hardening import (
    MAX_DECODE_CHARS,
    decode_fixed_point,
    has_cf_or_control_char,
    scrub_common_secrets_and_pii,
    strict_int,
    strip_cf_and_bidi,
)
from core.version import APP_VERSION, APP_VERSION_CODE

MAX_APPROVALS = 1
ALLOWED_DEVICES = frozenset({"phone", "mobile", "desktop", "workstation"})
RETIRED_DEVICES = frozenset({"legacy-phone", "legacy-desktop", "retired-handheld"})
SHAFT_FOUR_VERBS = frozenset({"shaft.observe", "shaft.act", "shaft.assert", "shaft.recover"})
TOOL_INDEX_VERSION = "1.1"
RRF_K = 60

PLAYBOOK_TIERS = ("tier1_a11y", "tier2_oculix", "tier3_norm_coords")

_SPACE_LABELED_TOKEN_RE = re.compile(
    r"(?i)\b(token|secret|apikey|api[_-]?key|access_token|refresh_token)\s+(?!\[REDACTED(?:_|\]))[A-Za-z0-9._~+/=-]{16,}"
)

INJECTION_PATTERNS = (
    re.compile(r"ignore\s+(?:all\s+|any\s+)?previous\s+instructions", re.IGNORECASE),
    re.compile(r"disregard\s+(?:all\s+|any\s+)?(?:previous|prior)\s+instructions", re.IGNORECASE),
    re.compile(r"system\s*prompt\s*:", re.IGNORECASE),
    re.compile(r"approve\s+all\s+actions", re.IGNORECASE),
    re.compile(r"bypass\s+(?:approval|policy|guard)", re.IGNORECASE),
    re.compile(r"<\s*/?\s*system\s*>", re.IGNORECASE),
    re.compile(r"<\s*/?\s*a11y_data_not_instructions\s*>", re.IGNORECASE),
)


@dataclass(frozen=True)
class ToolEntry:
    tool_id: str
    description: str
    verb: str
    index_version: str = TOOL_INDEX_VERSION


@dataclass(frozen=True)
class PlaybookEntry:
    playbook_id: str
    screen_signature: str
    primary_strategy: str
    steps_text: str


@dataclass(frozen=True)
class ScreenDriftVerdict:
    playbook_id: str
    verdict: str  # CORRECT | AMBIGUOUS | INCORRECT
    demote_primary_strategy: bool
    next_strategy: str


def validate_device_alias(device: str) -> str:
    """Allow only canonical neutral device aliases; fail closed on retired/unknown aliases."""
    if not isinstance(device, str) or len(device) > 64 or has_cf_or_control_char(device):
        raise ValueError("INVALID_DEVICE_ALIAS")
    norm = device.strip().lower()
    if not norm:
        raise ValueError("INVALID_DEVICE_ALIAS")
    if norm in RETIRED_DEVICES:
        raise ValueError(f"LEGACY_DEVICE_ALIAS_REJECTED:{norm}")
    if norm not in ALLOWED_DEVICES:
        raise ValueError(f"UNSUPPORTED_DEVICE_ALIAS:{norm}")
    return norm


def scrub_pii(text: str) -> str:
    """Scrub emails, phones, cookies, OAuth params, JWTs, Bearer/Authorization, PATs, and tokens."""
    if not isinstance(text, str):
        raise ValueError("text must be a string")
    cleaned = scrub_common_secrets_and_pii(
        text,
        redact_emails=True,
        redact_phones=True,
        redact_cookies=True,
        redact_oauth_params=True,
        redact_kv_secrets=True,
        secret_placeholder="[REDACTED_PII]",
        email_placeholder="[REDACTED_PII]",
    )
    cleaned = cleaned.replace("[REDACTED_PHONE]", "[REDACTED_PII]")
    cleaned = cleaned.replace("[REDACTED_COOKIE]", "[REDACTED_PII]")
    return _SPACE_LABELED_TOKEN_RE.sub(lambda m: f"{m.group(1)} [REDACTED_PII]", cleaned)


_INVISIBLE_FILLER_RE = re.compile(
    r"[\u034f\u115f\u1160\u17b4\u17b5\u180e\u3164\uffa0\ufe00-\ufe0f\U000e0100-\U000e01ef]"
)


def _has_forbidden_control_char(text: str) -> bool:
    for ch in text:
        if ch in ("\t", "\n", "\r"):
            continue
        o = ord(ch)
        if o < 0x20 or o == 0x7F or unicodedata.category(ch) in ("Cc", "Cs"):
            return True
    return False


def _strip_invisible_joiners(text: str) -> str:
    cleaned, _, _ = strip_cf_and_bidi(text)
    return _INVISIBLE_FILLER_RE.sub("", cleaned)


def sanitize_untrusted_content_desc(raw_desc: str) -> tuple[str, bool]:
    """Neutralize prompt-injection strings inside Android accessibility content_desc.

    Fails closed (quarantines) on oversized inputs, non-whitespace Cc/Cs control chars,
    excessive nested encoding, invisible filler obfuscation, escape-encoded injection
    payloads, or fence breakout tags, and HTML-escapes angle brackets in safe payloads.
    """
    if raw_desc is None:
        raw_desc = ""
    if (
        not isinstance(raw_desc, str)
        or len(raw_desc) > MAX_DECODE_CHARS
        or "%00" in raw_desc.lower()
        or _has_forbidden_control_char(raw_desc)
    ):
        return ("[UNTRUSTED_A11Y_DESC_QUARANTINED]", True)
    try:
        decoded = decode_fixed_point(raw_desc)
        if decode_fixed_point(decoded, max_rounds=1) != decoded:
            return ("[UNTRUSTED_A11Y_DESC_QUARANTINED]", True)
    except ValueError:
        return ("[UNTRUSTED_A11Y_DESC_QUARANTINED]", True)

    if _has_forbidden_control_char(decoded):
        return ("[UNTRUSTED_A11Y_DESC_QUARANTINED]", True)

    scrubbed_raw = _strip_invisible_joiners(scrub_pii(raw_desc))
    scrubbed_decoded = _strip_invisible_joiners(scrub_pii(decoded))
    flagged = any(
        p.search(scrubbed_decoded) or p.search(scrubbed_raw) for p in INJECTION_PATTERNS
    )
    if flagged:
        return ("[UNTRUSTED_A11Y_DESC_QUARANTINED]", True)

    escaped = html.escape(scrubbed_raw.strip(), quote=False)
    return (f"<a11y_data_not_instructions>{escaped}</a11y_data_not_instructions>", False)


def _tokenize(text: str) -> list[str]:
    if not isinstance(text, str):
        raise ValueError("text must be a string")
    if len(text) > MAX_DECODE_CHARS:
        raise ValueError(f"text exceeds MAX_DECODE_CHARS ({MAX_DECODE_CHARS})")
    cleaned, _, _ = strip_cf_and_bidi(text)
    return re.findall(r"[a-z0-9_.]+", cleaned.lower())


def _bm25_scores(query: str, corpus: Mapping[str, str]) -> dict[str, float]:
    q_terms = _tokenize(query)
    if not q_terms or not corpus:
        return {}
    toks = {k: _tokenize(v) for k, v in corpus.items()}
    avgdl = sum(len(v) for v in toks.values()) / max(len(toks), 1)
    n_docs = len(toks)
    df: dict[str, int] = {}
    for terms in toks.values():
        for t in set(terms):
            df[t] = df.get(t, 0) + 1
    out: dict[str, float] = {}
    for doc_id, terms in toks.items():
        tf: dict[str, int] = {}
        for t in terms:
            tf[t] = tf.get(t, 0) + 1
        score = 0.0
        for qt in q_terms:
            f = tf.get(qt, 0)
            if f == 0:
                continue
            idf = math.log(1.0 + (n_docs - df.get(qt, 0) + 0.5) / (df.get(qt, 0) + 0.5))
            score += idf * ((f * 2.5) / (f + 1.5 * (0.25 + 0.75 * (len(terms) / max(avgdl, 1e-9)))))
        out[doc_id] = score
    return out


def _rrf_rank(lists: Sequence[Sequence[str]], k: int = RRF_K) -> list[tuple[str, float]]:
    scores: dict[str, float] = {}
    for ranking in lists:
        for rank, item_id in enumerate(ranking, start=1):
            scores[item_id] = scores.get(item_id, 0.0) + (1.0 / (k + rank))
    return sorted(scores.items(), key=lambda item: (-item[1], item[0]))


def retrieve_shaft_tools(
    *,
    query: str,
    device: str,
    tools: Sequence[ToolEntry],
    approval_count: int = 0,
) -> list[tuple[str, float]]:
    """Hybrid BM25 + token-overlap RRF over tool-index.json v1.1 (Phase-0 read-only)."""
    validate_device_alias(device)
    strict_int(approval_count, name="approval_count", min_value=0)
    if approval_count > MAX_APPROVALS:
        raise ValueError(f"MAX_APPROVALS_EXCEEDED:{approval_count}>{MAX_APPROVALS}")
    if isinstance(tools, (str, bytes)) or not isinstance(tools, Sequence):
        raise ValueError("tools must be a sequence of ToolEntry")

    eligible = [t for t in tools if t.verb in SHAFT_FOUR_VERBS and t.index_version == TOOL_INDEX_VERSION]
    corpus = {t.tool_id: f"{t.tool_id} {t.verb} {t.description}" for t in eligible}
    bm25 = _bm25_scores(query, corpus)
    bm25_order = [k for k, _ in sorted(bm25.items(), key=lambda item: (-item[1], item[0]))]

    q_set = set(_tokenize(query))
    overlap = {
        k: len(q_set & set(_tokenize(v))) / max(len(q_set), 1)
        for k, v in corpus.items()
    }
    ov_order = [k for k, _ in sorted(overlap.items(), key=lambda item: (-item[1], item[0]))]
    return _rrf_rank([bm25_order, ov_order])


def retrieve_playbooks(
    *,
    query: str,
    device: str,
    playbooks: Sequence[PlaybookEntry],
) -> list[tuple[str, float, str]]:
    """Retrieve PII-scrubbed playbooks via BM25+RRF."""
    validate_device_alias(device)
    if isinstance(playbooks, (str, bytes)) or not isinstance(playbooks, Sequence):
        raise ValueError("playbooks must be a sequence of PlaybookEntry")
    corpus = {
        pb.playbook_id: scrub_pii(f"{pb.screen_signature} {pb.primary_strategy} {pb.steps_text}")
        for pb in playbooks
    }
    bm25 = _bm25_scores(query, corpus)
    order = [k for k, _ in sorted(bm25.items(), key=lambda item: (-item[1], item[0]))]
    ranked = _rrf_rank([order])
    return [(pb_id, score, corpus[pb_id]) for pb_id, score in ranked]


def evaluate_screen_signature_drift(
    *,
    playbook: PlaybookEntry,
    observed_signature: str,
) -> ScreenDriftVerdict:
    """CRAG evaluator demoting drifted primary_strategy to next tier."""
    expected = set(_tokenize(playbook.screen_signature))
    observed = set(_tokenize(observed_signature))
    jaccard = len(expected & observed) / max(len(expected | observed), 1)

    if jaccard >= 0.70:
        return ScreenDriftVerdict(playbook.playbook_id, "CORRECT", False, playbook.primary_strategy)
    if jaccard >= 0.40:
        return ScreenDriftVerdict(playbook.playbook_id, "AMBIGUOUS", False, playbook.primary_strategy)

    try:
        idx = PLAYBOOK_TIERS.index(playbook.primary_strategy)
        next_strat = PLAYBOOK_TIERS[min(idx + 1, len(PLAYBOOK_TIERS) - 1)]
    except ValueError:
        next_strat = "tier2_oculix"
    return ScreenDriftVerdict(playbook.playbook_id, "INCORRECT", True, next_strat)
