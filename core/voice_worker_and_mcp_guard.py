# SPDX-License-Identifier: Apache-2.0
"""Single-approval voice/dubbing worker lease, LAN PIN / wildcard-CORS firewall,
and install-tree-isolated 0600 storage/watch-folder guard for ChaosControl.

Enforces ADR-003 / ADR-005 (MAX_APPROVALS = 1, 0 mid-run or post-run prompts)
and remediates VoiceStudio v0.6.3 field hazards (#4962 install-dir data wipe,
#4957/#4956 disconnect GPU hold, #4938 stale progress mark, #4928 proxy admin bypass,
cleartext X-OmniVoice-Pin LAN HTTP, and wildcard-CORS tts-server exposure).
"""
from __future__ import annotations

from dataclasses import dataclass
import errno
import hashlib
import hmac
import json
import math
import os
from pathlib import Path
import re
import sys
from typing import Any, Sequence

from core.bind_guard import is_wildcard_or_public
from core.safe_fs import (
    UnsafeFilenameError,
    atomic_write_under_root,
    is_link_or_junction,
    validate_safe_filename,
)

MAX_APPROVALS: int = 1
MID_RUN_APPROVALS_ALLOWED: int = 0
POST_RUN_APPROVALS_ALLOWED: int = 0
MID_RUN_APPROVAL_POLICY: str = "FORBIDDEN"
POST_RUN_APPROVAL_POLICY: str = "FORBIDDEN"
MAX_PROGRESS_STALE_AGE_S: float = 120.0
MAX_MANIFEST_BYTES: int = 1024 * 1024  # 1 MiB

VOICE_LEASE_BUDGET_EXCEEDED = "VOICE_LEASE_BUDGET_EXCEEDED"
CLEARTEXT_LAN_PIN_FORBIDDEN = "CLEARTEXT_LAN_PIN_FORBIDDEN"
WILDCARD_CORS_TTS_SERVER_FORBIDDEN = "WILDCARD_CORS_TTS_SERVER_FORBIDDEN"
UNAUTHENTICATED_PROXY_ADMIN_BYPASS_FORBIDDEN = "UNAUTHENTICATED_PROXY_ADMIN_BYPASS_FORBIDDEN"
STORAGE_INSIDE_INSTALL_DIR_FORBIDDEN = "STORAGE_INSIDE_INSTALL_DIR_FORBIDDEN"
UNSAFE_WATCH_FOLDER_SYMLINK_FORBIDDEN = "UNSAFE_WATCH_FOLDER_SYMLINK_FORBIDDEN"
STALE_PROGRESS_WATERMARK_EVICTED = "STALE_PROGRESS_WATERMARK_EVICTED"

_DARWIN_SYSTEM_SYMLINKS = frozenset({Path("/var"), Path("/tmp"), Path("/etc")})
_SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}\Z")


def _compute_voice_lease_digest(
    *,
    campaign_id: str,
    job_ids: tuple[str, ...],
    approvals_consumed: int,
    mid_run_approvals: int,
    post_run_approvals: int,
    cancel_on_disconnect: bool,
    persist_aborted_take: bool,
) -> str:
    return hashlib.sha256(
        json.dumps(
            {
                "campaign_id": campaign_id,
                "job_ids": list(job_ids),
                "approvals_consumed": approvals_consumed,
                "mid_run_approvals": mid_run_approvals,
                "post_run_approvals": post_run_approvals,
                "mid_run_approval_policy": MID_RUN_APPROVAL_POLICY,
                "post_run_approval_policy": POST_RUN_APPROVAL_POLICY,
                "cancel_on_disconnect": cancel_on_disconnect,
                "persist_aborted_take": persist_aborted_take,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    ).hexdigest()


@dataclass(frozen=True)
class VoiceBatchDubLease:
    campaign_id: str
    job_ids: tuple[str, ...]
    approvals_consumed: int
    mid_run_approvals: int
    post_run_approvals: int
    cancel_on_disconnect: bool
    persist_aborted_take: bool
    plan_digest_sha256: str

    def __post_init__(self) -> None:
        if not self.verify():
            if (
                type(self.approvals_consumed) is not int
                or self.approvals_consumed != MAX_APPROVALS
                or type(self.mid_run_approvals) is not int
                or self.mid_run_approvals != MID_RUN_APPROVALS_ALLOWED
                or type(self.post_run_approvals) is not int
                or self.post_run_approvals != POST_RUN_APPROVALS_ALLOWED
            ):
                raise PermissionError(VOICE_LEASE_BUDGET_EXCEEDED)
            if not isinstance(self.campaign_id, str) or not self.campaign_id.strip():
                raise ValueError("campaign_id must be a non-empty str")
            if (
                not isinstance(self.job_ids, tuple)
                or not self.job_ids
                or not all(isinstance(j, str) and bool(j.strip()) for j in self.job_ids)
            ):
                raise ValueError("job_ids must be a non-empty tuple of non-empty strings")
            if self.cancel_on_disconnect is not True or self.persist_aborted_take is not False:
                raise PermissionError("VoiceBatchDubLease requires cancel_on_disconnect=True and persist_aborted_take=False")
            raise PermissionError("VOICE_LEASE_DIGEST_INVALID")

    def verify(self) -> bool:
        if (
            type(self.approvals_consumed) is not int
            or self.approvals_consumed != MAX_APPROVALS
            or type(self.mid_run_approvals) is not int
            or self.mid_run_approvals != MID_RUN_APPROVALS_ALLOWED
            or type(self.post_run_approvals) is not int
            or self.post_run_approvals != POST_RUN_APPROVALS_ALLOWED
            or not isinstance(self.campaign_id, str)
            or not self.campaign_id.strip()
            or not isinstance(self.job_ids, tuple)
            or not self.job_ids
            or not all(isinstance(j, str) and bool(j.strip()) for j in self.job_ids)
            or self.cancel_on_disconnect is not True
            or self.persist_aborted_take is not False
            or not isinstance(self.plan_digest_sha256, str)
            or not _SHA256_HEX_RE.fullmatch(self.plan_digest_sha256)
        ):
            return False
        expected = _compute_voice_lease_digest(
            campaign_id=self.campaign_id,
            job_ids=self.job_ids,
            approvals_consumed=self.approvals_consumed,
            mid_run_approvals=self.mid_run_approvals,
            post_run_approvals=self.post_run_approvals,
            cancel_on_disconnect=self.cancel_on_disconnect,
            persist_aborted_take=self.persist_aborted_take,
        )
        return hmac.compare_digest(expected, self.plan_digest_sha256.lower())


def mint_voice_batch_dub_lease(
    *,
    campaign_id: str,
    job_ids: Sequence[str],
    approvals_requested: int = MAX_APPROVALS,
) -> VoiceBatchDubLease:
    """Collapse multi-stage dubbing (upload->transcribe->translate->generate->qc) into 1 lease."""
    if type(approvals_requested) is not int or approvals_requested != MAX_APPROVALS:
        raise PermissionError(VOICE_LEASE_BUDGET_EXCEEDED)
    if not isinstance(campaign_id, str) or isinstance(job_ids, (str, bytes)):
        raise ValueError("campaign_id must be str and job_ids must be a sequence of job IDs")
    clean_campaign_id = campaign_id.strip()
    if not clean_campaign_id:
        raise ValueError("campaign_id and non-empty job_ids required")
    cleaned_list: list[str] = []
    for item in job_ids:
        if not isinstance(item, str) or not item.strip():
            raise ValueError("job_ids must contain only non-empty strings")
        cleaned_list.append(item.strip())
    if not cleaned_list:
        raise ValueError("campaign_id and non-empty job_ids required")
    cleaned = tuple(cleaned_list)
    digest = _compute_voice_lease_digest(
        campaign_id=clean_campaign_id,
        job_ids=cleaned,
        approvals_consumed=MAX_APPROVALS,
        mid_run_approvals=MID_RUN_APPROVALS_ALLOWED,
        post_run_approvals=POST_RUN_APPROVALS_ALLOWED,
        cancel_on_disconnect=True,
        persist_aborted_take=False,
    )
    return VoiceBatchDubLease(
        campaign_id=clean_campaign_id,
        job_ids=cleaned,
        approvals_consumed=MAX_APPROVALS,
        mid_run_approvals=MID_RUN_APPROVALS_ALLOWED,
        post_run_approvals=POST_RUN_APPROVALS_ALLOWED,
        cancel_on_disconnect=True,
        persist_aborted_take=False,
        plan_digest_sha256=digest,
    )


def _is_unsafe_cors(cors_allow_origin: Any) -> bool:
    if not isinstance(cors_allow_origin, str):
        return True
    if any(ch in cors_allow_origin for ch in ("\r", "\n", "\x00", "*")):
        return True
    for raw_tok in re.split(r"[,;\s]+", cors_allow_origin):
        tok = raw_tok.strip().strip("\"'").lower()
        if tok == "null":
            return True
    return False


def validate_voice_service_exposure(
    *,
    bind_host: str,
    tls_or_mtls_active: bool = False,
    lan_pin_header_enabled: bool = False,
    cors_allow_origin: str = "none",
    trusts_unverified_x_forwarded_for_admin: bool = False,
    has_spki_or_session_ticket: bool = False,
) -> dict[str, Any]:
    """Fail-closed network exposure guard for local speech, MCP, and remote GPU workers."""
    violations: list[str] = []
    tls_ok = tls_or_mtls_active is True
    spki_ok = has_spki_or_session_ticket is True
    pin_on = lan_pin_header_enabled is not False
    xff_on = trusts_unverified_x_forwarded_for_admin is not False
    if pin_on and not tls_ok:
        violations.append(CLEARTEXT_LAN_PIN_FORBIDDEN)
    if _is_unsafe_cors(cors_allow_origin):
        violations.append(WILDCARD_CORS_TTS_SERVER_FORBIDDEN)
    if xff_on:
        violations.append(UNAUTHENTICATED_PROXY_ADMIN_BYPASS_FORBIDDEN)
    if is_wildcard_or_public(bind_host) and not (tls_ok and spki_ok):
        violations.append("NON_LOOPBACK_VOICE_WORKER_REQUIRES_MTLS_SPKI")
    return {"allowed": not violations, "violations": violations}


def _has_symlink_component(candidate: Path) -> bool:
    """Walk uncollapsed components from anchor/cwd so `evil_link/../x` cannot bypass checks."""
    if ".." in candidate.parts:
        return True
    base = Path(candidate.anchor) if candidate.is_absolute() else Path.cwd()
    rel_parts = candidate.parts[1:] if candidate.is_absolute() else candidate.parts
    cur = base
    for part in rel_parts:
        cur = cur / part
        if sys.platform == "darwin" and cur in _DARWIN_SYSTEM_SYMLINKS:
            continue
        if is_link_or_junction(cur):
            return True
    return False


def _fold_path_for_containment(path: Path) -> Path:
    resolved = str(path.resolve(strict=False))
    norm = os.path.normcase(resolved)
    if sys.platform == "darwin":
        norm = norm.casefold()
    return Path(norm)


def _is_valid_dir_input(raw: Any) -> bool:
    if not isinstance(raw, (str, Path)):
        return False
    text = os.fspath(raw)
    return isinstance(text, str) and bool(text.strip()) and "\x00" not in text


def validate_voice_storage_and_watch_dir(
    *,
    app_install_dir: str | Path,
    storage_dir: str | Path,
    watch_dir: str | Path | None = None,
) -> dict[str, Any]:
    """Prevent #4962 install-folder data wipes and symlink/junction watch-folder escapes."""
    violations: list[str] = []
    if not _is_valid_dir_input(app_install_dir):
        violations.append(f"{STORAGE_INSIDE_INSTALL_DIR_FORBIDDEN}:app_install_dir")
        return {"allowed": False, "violations": violations}
    inst_res = _fold_path_for_containment(Path(app_install_dir))
    for label, raw in (("storage_dir", storage_dir), ("watch_dir", watch_dir)):
        if raw is None:
            continue
        if not _is_valid_dir_input(raw):
            violations.append(f"{STORAGE_INSIDE_INSTALL_DIR_FORBIDDEN}:{label}")
            continue
        candidate = Path(raw)
        if _has_symlink_component(candidate):
            violations.append(f"{UNSAFE_WATCH_FOLDER_SYMLINK_FORBIDDEN}:{label}")
        cand_res = _fold_path_for_containment(candidate)
        if cand_res == inst_res or inst_res in cand_res.parents:
            violations.append(f"{STORAGE_INSIDE_INSTALL_DIR_FORBIDDEN}:{label}")
    return {"allowed": not violations, "violations": violations}


def write_resumable_dub_manifest_0600(manifest_path: str | Path, payload: dict[str, Any]) -> None:
    """Atomically write a bounded 0600 O_NOFOLLOW resume manifest anchored via dir_fd."""
    if not isinstance(payload, dict):
        raise ValueError("manifest payload must be a dict")
    if not _is_valid_dir_input(manifest_path):
        raise PermissionError(UNSAFE_WATCH_FOLDER_SYMLINK_FORBIDDEN)
    target = Path(manifest_path)
    if ".." in target.parts:
        raise PermissionError(UNSAFE_WATCH_FOLDER_SYMLINK_FORBIDDEN)
    abs_target = target if target.is_absolute() else (Path.cwd() / target)
    rel_parts = abs_target.parts[1:]
    if not rel_parts:
        raise PermissionError(UNSAFE_WATCH_FOLDER_SYMLINK_FORBIDDEN)
    for part in rel_parts:
        if part == ".":
            continue
        try:
            validate_safe_filename(part)
        except UnsafeFilenameError as exc:
            raise PermissionError(f"{UNSAFE_WATCH_FOLDER_SYMLINK_FORBIDDEN}: {exc}") from exc
    if _has_symlink_component(abs_target):
        raise PermissionError(UNSAFE_WATCH_FOLDER_SYMLINK_FORBIDDEN)
    raw = (json.dumps(payload, sort_keys=True, allow_nan=False) + "\n").encode("utf-8")
    if len(raw) > MAX_MANIFEST_BYTES:
        raise ValueError(f"manifest exceeds {MAX_MANIFEST_BYTES} bytes")
    root_anchor = Path(abs_target.anchor)
    clean_parts = tuple(p for p in rel_parts if p != ".")
    if sys.platform == "darwin" and len(clean_parts) >= 1 and Path("/") / clean_parts[0] in _DARWIN_SYSTEM_SYMLINKS:
        sys_prefix = (Path("/") / clean_parts[0]).resolve(strict=True)
        root_anchor = sys_prefix
        clean_parts = clean_parts[1:]
    try:
        atomic_write_under_root(root_anchor, clean_parts, raw, mode=0o600, parent_mode=0o700)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, getattr(errno, "ENOTDIR", -1), errno.EISDIR, getattr(errno, "ENXIO", -1)):
            raise PermissionError(UNSAFE_WATCH_FOLDER_SYMLINK_FORBIDDEN) from exc
        raise


def reconcile_progress_watermark(
    *,
    last_heartbeat_monotonic_s: float,
    now_monotonic_s: float,
    worker_alive: bool,
    max_stale_s: float = MAX_PROGRESS_STALE_AGE_S,
) -> dict[str, Any]:
    """Evict leftover progress marks from dead/finished runs (#4938 5-minute stall fix)."""
    try:
        if any(isinstance(v, bool) or not isinstance(v, (int, float)) for v in (last_heartbeat_monotonic_s, now_monotonic_s, max_stale_s)):
            raise ValueError("non-numeric watermark input")
        hb_f = float(last_heartbeat_monotonic_s)
        now_f = float(now_monotonic_s)
        max_f = float(max_stale_s)
        if not (math.isfinite(hb_f) and math.isfinite(now_f) and math.isfinite(max_f)) or max_f < 0.0:
            raise ValueError("non-finite or negative stale limit")
    except (ValueError, OverflowError):
        return {"active": False, "evicted": True, "code": STALE_PROGRESS_WATERMARK_EVICTED, "age_s": -1.0}
    age_raw = now_f - hb_f
    age_s = round(age_raw, 3) if math.isfinite(age_raw) else -1.0
    if worker_alive is not True or now_f < hb_f or not math.isfinite(age_raw):
        return {"active": False, "evicted": True, "code": STALE_PROGRESS_WATERMARK_EVICTED, "age_s": age_s}
    if age_raw > max_f:
        return {"active": False, "evicted": True, "code": STALE_PROGRESS_WATERMARK_EVICTED, "age_s": age_s}
    return {"active": True, "evicted": False, "code": "IN_FLIGHT_HEALTHY", "age_s": age_s}
