#!/usr/bin/env python3
"""
adaptive_cascade.py - Coarse-to-Fine Recovery Cascade, Residual Intent Sieve & 4-Variant Portfolio.

Clean-room implementation enforcing ADR-003/ADR-005 (MAX_APPROVALS = 1, 0 mid-run prompts),
0600 atomic persistence via core.safe_fs, and zero-PII scrubbing via core.learning_engine.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass, field
from enum import Enum
import hashlib
import json
import math
import os
from pathlib import Path
import re
import stat
from typing import Any, Callable, Iterable, Mapping, Sequence

from core.learning_engine import _scrub_locator_text, scrub_portfolio_payload
from core.safe_fs import atomic_write_regular_file

MAX_PORTFOLIO_VARIANTS = 4
_MAX_STATE_BYTES = 512 * 1024
_MAX_FROZEN_KEYS = 4096
_TREE_SHA_RE = re.compile(r"^[0-9a-f]{4,64}$")


def _current_euid() -> int | None:
    if hasattr(os, "geteuid"):
        return os.geteuid()
    if hasattr(os, "getuid"):
        return os.getuid()
    return None


class SieveEvalMode(str, Enum):
    STATIC_FULL = "STATIC_FULL"
    ADAPTIVE_RESIDUAL = "ADAPTIVE_RESIDUAL"
    PROMOTION_GATE = "PROMOTION_GATE"


class CascadeStage(str, Enum):
    STAGE_1_COARSE_A11Y = "STAGE_1_COARSE_A11Y"
    STAGE_2_FINE_OCULIX_SADDLE = "STAGE_2_FINE_OCULIX_SADDLE"
    STAGE_3_TWO_PART_WITNESS = "STAGE_3_TWO_PART_WITNESS"


@dataclass(frozen=True)
class RecoveryVariant:
    variant_id: str
    cost_tier: int
    strategy: dict[str, Any]
    hit_count: int = 0

    def __post_init__(self) -> None:
        if not isinstance(self.variant_id, str) or not self.variant_id.strip():
            raise ValueError("variant_id must be a non-empty string")
        if isinstance(self.cost_tier, bool) or not isinstance(self.cost_tier, int) or self.cost_tier < 0:
            raise ValueError("cost_tier must be a non-negative int")
        if not isinstance(self.strategy, Mapping):
            raise ValueError("strategy must be a mapping")
        if isinstance(self.hit_count, bool) or not isinstance(self.hit_count, int) or self.hit_count < 0:
            raise ValueError("hit_count must be a non-negative int")


class OrderedRecoveryPortfolio:
    """Maintains up to MAX_PORTFOLIO_VARIANTS ordered by (cost_tier, -hit_count, variant_id)."""

    def __init__(self, variants: Iterable[RecoveryVariant] = ()) -> None:
        by_id: dict[str, RecoveryVariant] = {}
        for v in variants:
            clean_vid = _scrub_locator_text(v.variant_id.strip()).strip()
            if not clean_vid:
                raise ValueError("variant_id must be a non-empty string")
            clean_strat = scrub_portfolio_payload(dict(v.strategy))
            by_id[clean_vid] = RecoveryVariant(clean_vid, v.cost_tier, clean_strat, v.hit_count)
        ordered = sorted(by_id.values(), key=lambda x: (x.cost_tier, -x.hit_count, x.variant_id))
        self._variants: list[RecoveryVariant] = ordered[:MAX_PORTFOLIO_VARIANTS]

    @property
    def variants(self) -> list[RecoveryVariant]:
        return [
            RecoveryVariant(v.variant_id, v.cost_tier, copy.deepcopy(v.strategy), v.hit_count)
            for v in self._variants
        ]

    def to_list(self) -> list[dict[str, Any]]:
        return [
            {
                "variant_id": v.variant_id,
                "cost_tier": v.cost_tier,
                "hit_count": v.hit_count,
                "strategy": copy.deepcopy(v.strategy),
            }
            for v in self._variants
        ]


@dataclass
class ResidualIntentSieve:
    """Freezes verified (platform, app_id, screen_sig, intent) keys between stabilization passes."""

    frozen_keys: set[str] = field(default_factory=set)
    evals_run: int = 0
    evals_saved: int = 0

    @property
    def witness_set_sha256(self) -> str:
        canonical = json.dumps(sorted(self.frozen_keys), separators=(",", ":"), ensure_ascii=False)
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def choose_intents(self, all_keys: Sequence[str], mode: SieveEvalMode) -> list[str]:
        keys = [str(k) for k in all_keys]
        if mode is SieveEvalMode.ADAPTIVE_RESIDUAL:
            active = [k for k in keys if k not in self.frozen_keys]
            self.evals_saved += len(keys) - len(active)
            return active
        return keys

    def record_outcomes(self, outcomes: Mapping[str, bool], *, mode: SieveEvalMode) -> dict[str, Any]:
        for k, ok in outcomes.items():
            if not isinstance(k, str):
                raise ValueError("outcome key must be a string")
            if not isinstance(ok, bool):
                raise ValueError(f"outcome for {k!r} must be a bool")
        self.evals_run += len(outcomes)
        if mode is SieveEvalMode.PROMOTION_GATE:
            next_frozen = {k for k, ok in outcomes.items() if ok}
            if len(next_frozen) > _MAX_FROZEN_KEYS:
                raise ValueError(f"frozen_keys cap exceeded ({len(next_frozen)} > {_MAX_FROZEN_KEYS})")
            self.frozen_keys = next_frozen
        else:
            for k, ok in outcomes.items():
                if ok:
                    if k not in self.frozen_keys and len(self.frozen_keys) >= _MAX_FROZEN_KEYS:
                        raise ValueError(f"frozen_keys cap exceeded ({_MAX_FROZEN_KEYS})")
                    self.frozen_keys.add(k)
                else:
                    self.frozen_keys.discard(k)
        tot = self.evals_run + self.evals_saved
        ratio = 0.0 if tot <= 0 else round(self.evals_saved / tot, 6)
        return {
            "frozen_count": len(self.frozen_keys),
            "evals_run": self.evals_run,
            "evals_saved": self.evals_saved,
            "savings_ratio": ratio,
            "witness_set_sha256": self.witness_set_sha256,
        }

    def save_0600(self, path: str | Path) -> None:
        if len(self.frozen_keys) > _MAX_FROZEN_KEYS:
            raise ValueError(f"frozen_keys cap exceeded ({len(self.frozen_keys)} > {_MAX_FROZEN_KEYS})")
        doc = {
            "frozen_keys": sorted(self.frozen_keys),
            "evals_run": self.evals_run,
            "evals_saved": self.evals_saved,
        }
        raw = (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode("utf-8")
        if len(raw) > _MAX_STATE_BYTES:
            raise ValueError(f"Sieve state exceeds {_MAX_STATE_BYTES} bytes")
        atomic_write_regular_file(Path(path), raw, mode=0o600, parent_mode=0o700)

    @classmethod
    def load_0600(cls, path: str | Path) -> "ResidualIntentSieve":
        target = Path(path)
        flags = (
            os.O_RDONLY
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_NONBLOCK", 0)
            | getattr(os, "O_CLOEXEC", 0)
        )
        try:
            fd = os.open(target, flags)
        except OSError as exc:
            raise ValueError(f"Invalid or unreadable sieve state: {target}") from exc
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise ValueError(f"Non-regular sieve state rejected: {target}")
            uid = _current_euid()
            if uid is not None and st.st_uid != uid:
                raise ValueError(f"Sieve state owner mismatch: {target}")
            if os.name == "posix" and stat.S_IMODE(st.st_mode) != 0o600:
                raise ValueError(f"Sieve state permissions must be 0600: {target}")
            if st.st_size > _MAX_STATE_BYTES:
                raise ValueError(f"Sieve state exceeds size limit: {target}")
            chunks: list[bytes] = []
            total = 0
            while total <= _MAX_STATE_BYTES:
                chunk = os.read(fd, min(65536, _MAX_STATE_BYTES + 1 - total))
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
            if total > _MAX_STATE_BYTES:
                raise ValueError(f"Sieve state exceeds size limit: {target}")
            raw = b"".join(chunks)
        finally:
            os.close(fd)

        doc = json.loads(raw.decode("utf-8"))
        if not isinstance(doc, dict):
            raise ValueError(f"Corrupt sieve state object: {target}")
        raw_keys = doc.get("frozen_keys", [])
        if (
            not isinstance(raw_keys, list)
            or len(raw_keys) > _MAX_FROZEN_KEYS
            or not all(isinstance(k, str) for k in raw_keys)
        ):
            raise ValueError(f"Corrupt frozen_keys in sieve state: {target}")
        evals_run = doc.get("evals_run", 0)
        evals_saved = doc.get("evals_saved", 0)
        if isinstance(evals_run, bool) or not isinstance(evals_run, int) or evals_run < 0:
            raise ValueError("Invalid evals_run in sieve state")
        if isinstance(evals_saved, bool) or not isinstance(evals_saved, int) or evals_saved < 0:
            raise ValueError("Invalid evals_saved in sieve state")
        return cls(set(raw_keys), evals_run, evals_saved)


class CoarseToFineStageCascade:
    """Executes 3-stage coarse->fine recovery with anti-noop causal tree_sha256 verification."""

    @staticmethod
    def run_portfolio(
        portfolio: OrderedRecoveryPortfolio,
        probe: Callable[[RecoveryVariant], dict[str, Any]],
        *,
        allow_idempotent_noop: bool = False,
    ) -> dict[str, Any]:
        tried: list[str] = []
        unexpected_findings: list[dict[str, Any]] = []
        for variant in portfolio.variants:
            tried.append(variant.variant_id)
            res = probe(variant)
            if not isinstance(res, Mapping):
                continue
            score = res.get("confidence", 1.0)
            if isinstance(score, bool) or not isinstance(score, (int, float)):
                continue
            score_f = float(score)
            if not math.isfinite(score_f) or score_f < 0.0 or score_f > 1.0:
                continue
            if res.get("a11y_or_coarse_ok") is not True:
                continue
            if res.get("saddle_refined_ok", True) is not True:
                continue
            if allow_idempotent_noop is True:
                causal_ok = True
            else:
                pre_raw = res.get("pre_tree_sha256")
                post_raw = res.get("post_tree_sha256")
                if isinstance(pre_raw, str) and isinstance(post_raw, str):
                    pre_sha = pre_raw.strip().lower()
                    post_sha = post_raw.strip().lower()
                    causal_ok = (
                        bool(_TREE_SHA_RE.fullmatch(pre_sha))
                        and bool(_TREE_SHA_RE.fullmatch(post_sha))
                        and pre_sha != post_sha
                    )
                else:
                    causal_ok = False
            if res.get("target_witness_ok") is True and causal_ok:
                return {
                    "ok": True,
                    "winning_variant": variant.variant_id,
                    "stage": CascadeStage.STAGE_3_TWO_PART_WITNESS.value,
                    "tried": tried,
                    "unexpected_findings": unexpected_findings,
                }
            if res.get("intermediate_screen_sig"):
                unexpected_findings.append(
                    scrub_portfolio_payload(
                        {
                            "status": "SKIPPED_LEFT_UNTOUCHED",
                            "variant_id": variant.variant_id,
                            "intermediate_screen_sig": str(res["intermediate_screen_sig"]),
                            "mid_run_approvals_requested": 0,
                        }
                    )
                )
        return {
            "ok": False,
            "winning_variant": None,
            "stage": CascadeStage.STAGE_3_TWO_PART_WITNESS.value,
            "tried": tried,
            "unexpected_findings": unexpected_findings,
        }
