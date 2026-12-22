"""Content-addressed AXTree/A11y delta-diffing and bounded 0600 observation spill ring (stdlib-only).

Clean-room [TCE-CC-E1] implementation:
- Redacts PII/secrets/JWTs/PANs/OTPs/emails/passwords via `core.learning_engine.scrub_sensitive_telemetry`
  and `core.linear_jwt_scrubber.scrub_jwts_linear` BEFORE computing canonical `tree_sha256` or spilling.
- Structural node-ID delta encoder collapsing unchanged nodes while always preserving
  added, removed, focused, modal/dialog, alert, and value-mutated nodes.
- Bounded 0600 `safe_fs.py` spill ring (`max_inline_bytes=6144`, `<= 32 MiB`) with
  strict 64-hex `rehydrate_observation` drill-down (`SPILL_EVICTED` when evicted/missing).
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
import threading
import time
from collections import OrderedDict, deque
from pathlib import Path
from typing import Any

from core.learning_engine import scrub_sensitive_telemetry
from core.linear_jwt_scrubber import scrub_jwts_linear
from core.safe_fs import atomic_write_regular_file, read_contained_regular_file, read_regular_file

DEFAULT_MAX_INLINE_BYTES = 6144
MIN_INLINE_BYTES = 256
MAX_INLINE_BYTES = 65536
DEFAULT_MAX_SPILL_RING_BYTES = 32 * 1024 * 1024
MAX_MEMORY_BASELINES = 32
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_SECRET_KV_RE = re.compile(
    r"(?i)\b(bearer\s+[A-Za-z0-9._~+/-]+=*|basic\s+[A-Za-z0-9+/=]{12,}|sk-[A-Za-z0-9_-]{12,}|"
    r"ghp_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{16,}|AIza[0-9A-Za-z_-]{20,}|"
    r"GOCSPX-[A-Za-z0-9_-]{16,}|ya29\.[A-Za-z0-9._-]{16,})"
)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_OTP_RE = re.compile(r"(?<!\d)\d{4,8}(?!\d)")
_MODAL_ROLES = frozenset({"dialog", "alert", "modal", "alertdialog", "sheet", "popup", "toast"})


def _scrub_str(value: Any) -> str:
    if value is None:
        return ""
    s = str(value)
    s = scrub_jwts_linear(s)
    s = _SECRET_KV_RE.sub("[REDACTED_SECRET]", s)
    s = _EMAIL_RE.sub("[REDACTED_EMAIL]", s)
    s = _OTP_RE.sub("[REDACTED_OTP]", s)
    scrubbed = scrub_sensitive_telemetry(s)
    return str(scrubbed)


def _is_password_node(node: dict[str, Any], role: str, state_flags: list[str]) -> bool:
    role_l = role.lower()
    if (
        node.get("password")
        or node.get("is_password")
        or node.get("isPassword")
        or node.get("protected")
        or str(node.get("input_type") or "").lower() == "password"
        or str(node.get("type") or "").lower() == "password"
        or "password" in state_flags
        or "password" in role_l
        or "axsecuretextfield" in role_l
    ):
        return True
    return False


def _canonical_node_fields(node: dict[str, Any]) -> dict[str, Any]:
    safe_node = scrub_sensitive_telemetry(node)
    if not isinstance(safe_node, dict):
        safe_node = {}
    node_id = _scrub_str(safe_node.get("node_id") or safe_node.get("ref") or safe_node.get("id") or "")
    role = _scrub_str(safe_node.get("role") or safe_node.get("class") or safe_node.get("className") or "")
    raw_bounds = safe_node.get("bounds_norm") if "bounds_norm" in safe_node else safe_node.get("bounds")
    if isinstance(raw_bounds, (list, tuple)) and len(raw_bounds) == 4:
        bounds_norm = [
            round(float(v), 2)
            if isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(float(v))
            else 0.0
            for v in raw_bounds
        ]
    else:
        bounds_norm = []
    raw_flags = safe_node.get("state_flags") or safe_node.get("states") or []
    if isinstance(raw_flags, (list, tuple, set)):
        state_flags = sorted(_scrub_str(f).lower() for f in raw_flags if f is not None)
    else:
        state_flags = []
    is_pw = _is_password_node(node, role, state_flags)
    raw_label = (
        safe_node.get("label")
        if "label" in safe_node
        else (safe_node.get("text") or safe_node.get("content_desc") or safe_node.get("desc") or "")
    )
    raw_value = safe_node.get("value") if "value" in safe_node else ""
    label = "[REDACTED_PASSWORD]" if is_pw else _scrub_str(raw_label)
    value = "[REDACTED_PASSWORD]" if is_pw else _scrub_str(raw_value)
    parent_id = _scrub_str(safe_node.get("parent_id") or safe_node.get("parent") or "")
    focused = bool(node.get("focused") or ("focused" in state_flags))
    modal = bool(
        node.get("modal")
        or node.get("is_modal")
        or role.lower() in _MODAL_ROLES
        or any(tok in state_flags for tok in ("modal", "dialog", "alert"))
    )
    interactive = bool(
        node.get("clickable")
        or node.get("editable")
        or node.get("interactive")
        or any(tok in state_flags for tok in ("clickable", "editable", "focusable", "checkable"))
    )
    out: dict[str, Any] = {
        "node_id": node_id,
        "role": role,
        "bounds_norm": bounds_norm,
        "state_flags": state_flags,
        "label": label,
        "value": value,
        "focused": focused,
        "modal": modal,
        "interactive": interactive,
    }
    if parent_id:
        out["parent_id"] = parent_id
    return out


def _canonical_tuple(canon: dict[str, Any]) -> tuple[Any, ...]:
    return (
        canon["node_id"],
        canon["role"],
        tuple(canon["bounds_norm"]),
        tuple(canon["state_flags"]),
        canon["label"],
        canon["value"],
        canon.get("parent_id", ""),
        bool(canon.get("focused")),
        bool(canon.get("modal")),
        bool(canon.get("interactive")),
    )


def compute_tree_sha256(nodes: list[dict[str, Any]]) -> tuple[str, list[dict[str, Any]]]:
    """Redact node text/values first, then compute canonical sorted SHA-256."""
    canon_nodes = [_canonical_node_fields(n) for n in nodes if isinstance(n, dict)]
    tuples = sorted(_canonical_tuple(c) for c in canon_nodes)
    blob = json.dumps(tuples, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    return hashlib.sha256(blob).hexdigest(), canon_nodes


def _node_digest(canon: dict[str, Any]) -> str:
    blob = json.dumps(_canonical_tuple(canon), separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    return hashlib.sha256(blob).hexdigest()


class ObservationSpillRing:
    """Bounded 0600 safe_fs spill ring for oversized scrubbed observations."""

    def __init__(
        self,
        spill_dir: str | Path | None = None,
        *,
        max_total_bytes: int = DEFAULT_MAX_SPILL_RING_BYTES,
    ) -> None:
        base = Path(spill_dir) if spill_dir is not None else (Path.home() / ".chaos-control" / "state" / "obs_spills")
        self.spill_dir = base
        self.max_total_bytes = max(1024, int(max_total_bytes))
        self._manifest_path = self.spill_dir / "manifest.json"
        self._lock = threading.Lock()
        self._baselines: OrderedDict[str, tuple[str, list[dict[str, Any]]]] = OrderedDict()

    def _assert_safe_dir(self) -> None:
        if self.spill_dir.is_symlink():
            raise ValueError("REFUSED_SYMLINK_SPILL_DIR")

    def remember_baseline(self, tree_sha256: str, window_id: str, canon_nodes: list[dict[str, Any]]) -> None:
        if not _HEX64_RE.fullmatch(tree_sha256):
            return
        with self._lock:
            self._baselines[tree_sha256] = (window_id, list(canon_nodes))
            self._baselines.move_to_end(tree_sha256)
            while len(self._baselines) > MAX_MEMORY_BASELINES:
                self._baselines.popitem(last=False)

    def get_baseline(self, tree_sha256: str) -> tuple[str, list[dict[str, Any]]] | None:
        if not _HEX64_RE.fullmatch(tree_sha256):
            return None
        with self._lock:
            hit = self._baselines.get(tree_sha256)
            if hit is not None:
                self._baselines.move_to_end(tree_sha256)
                return hit[0], list(hit[1])
        return None

    def _scan_disk_entries_unlocked(self) -> list[dict[str, Any]]:
        if not self.spill_dir.is_dir() or self.spill_dir.is_symlink():
            return []
        found: list[tuple[float, dict[str, Any]]] = []
        for child in self.spill_dir.iterdir():
            if not child.name.endswith(".json") or child.name == "manifest.json":
                continue
            stem = child.name[:-5]
            if not _HEX64_RE.fullmatch(stem) or child.is_symlink():
                continue
            try:
                st = child.lstat()
            except OSError:
                continue
            found.append((st.st_mtime, {"spill_sha256": stem, "bytes": int(st.st_size), "ts_ms": int(st.st_mtime * 1000)}))
        found.sort(key=lambda pair: pair[0])
        return [item for _, item in found]

    def _load_manifest_unlocked(self) -> list[dict[str, Any]]:
        raw = read_regular_file(self._manifest_path, limit=1024 * 1024)
        if not raw:
            return self._scan_disk_entries_unlocked()
        try:
            doc = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return self._scan_disk_entries_unlocked()
        entries = doc.get("entries") if isinstance(doc, dict) else None
        if not isinstance(entries, list):
            return self._scan_disk_entries_unlocked()
        return [e for e in entries if isinstance(e, dict)]

    def _save_manifest_unlocked(self, entries: list[dict[str, Any]]) -> None:
        payload = json.dumps({"entries": entries}, separators=(",", ":"), sort_keys=True).encode("utf-8")
        atomic_write_regular_file(self._manifest_path, payload, mode=0o600, parent_mode=0o700)

    def spill(
        self,
        nodes: list[dict[str, Any]],
        *,
        tree_sha256: str,
        window_id: str = "",
    ) -> dict[str, Any]:
        self._assert_safe_dir()
        scrubbed_nodes = [_canonical_node_fields(n) if isinstance(n, dict) else {} for n in nodes]
        doc = {
            "schema": "chaos-obs-spill/v1",
            "tree_sha256": tree_sha256,
            "window_id": _scrub_str(window_id),
            "nodes": scrubbed_nodes,
        }
        payload = json.dumps(doc, separators=(",", ":"), sort_keys=True, ensure_ascii=True).encode("utf-8")
        spill_sha256 = hashlib.sha256(payload).hexdigest()
        focused_node = next((n for n in scrubbed_nodes if n.get("focused")), None)
        modal_alerts = [n for n in scrubbed_nodes if n.get("modal")][:10]
        landmarks = [n for n in scrubbed_nodes if n.get("interactive")][:25]
        if len(payload) > self.max_total_bytes:
            return {
                "spill_sha256": "",
                "spill_error": "SPILL_TOO_LARGE",
                "tree_sha256": tree_sha256,
                "focused_node": focused_node,
                "modal_alerts": modal_alerts,
                "interactive_landmarks_top25": landmarks,
                "total_nodes": len(scrubbed_nodes),
                "byte_len": len(payload),
            }
        target = self.spill_dir / f"{spill_sha256}.json"

        with self._lock:
            self._assert_safe_dir()
            entries = self._load_manifest_unlocked()
            entries = [e for e in entries if e.get("spill_sha256") != spill_sha256]
            entries.append({"spill_sha256": spill_sha256, "bytes": len(payload), "ts_ms": int(time.time() * 1000)})
            total = sum(int(e.get("bytes") or 0) for e in entries)
            while total > self.max_total_bytes and len(entries) > 1:
                oldest = entries.pop(0)
                old_sha = str(oldest.get("spill_sha256") or "")
                total -= int(oldest.get("bytes") or 0)
                if _HEX64_RE.fullmatch(old_sha):
                    old_path = self.spill_dir / f"{old_sha}.json"
                    try:
                        os.unlink(old_path)
                    except OSError:
                        pass
            atomic_write_regular_file(target, payload, mode=0o600, parent_mode=0o700)
            self._save_manifest_unlocked(entries)

        return {
            "spill_sha256": spill_sha256,
            "tree_sha256": tree_sha256,
            "focused_node": focused_node,
            "modal_alerts": modal_alerts,
            "interactive_landmarks_top25": landmarks,
            "total_nodes": len(scrubbed_nodes),
            "byte_len": len(payload),
        }

    def rehydrate_observation(
        self,
        spill_sha256: str,
        *,
        subtree_root_id: str | None = None,
        max_depth: Any = 3,
    ) -> dict[str, Any]:
        clean = str(spill_sha256 or "").strip()
        if not _HEX64_RE.fullmatch(clean):
            return {"ok": False, "error_code": "INVALID_SPILL_ID", "error": "spill_sha256 must be 64 lowercase hex chars"}
        try:
            depth_cap = 3 if isinstance(max_depth, bool) or max_depth is None else max(0, min(16, int(max_depth)))
        except (TypeError, ValueError):
            depth_cap = 3
        if self.spill_dir.is_symlink():
            return {"ok": False, "error_code": "SPILL_EVICTED", "spill_sha256": clean}
        path = self.spill_dir / f"{clean}.json"
        try:
            raw = read_contained_regular_file(path, self.spill_dir, limit=self.max_total_bytes, require_json=True)
        except (ValueError, FileNotFoundError):
            return {"ok": False, "error_code": "SPILL_EVICTED", "spill_sha256": clean}
        doc = json.loads(raw.decode("utf-8"))
        if not isinstance(doc, dict):
            return {"ok": False, "error_code": "SPILL_EVICTED", "spill_sha256": clean}
        nodes = [n for n in (doc.get("nodes") or []) if isinstance(n, dict)]
        if subtree_root_id:
            root_id = str(subtree_root_id)
            children_by_parent: dict[str, list[dict[str, Any]]] = {}
            by_id: dict[str, dict[str, Any]] = {}
            for node in nodes:
                nid = str(node.get("node_id") or "")
                if nid:
                    by_id[nid] = node
                pid = str(node.get("parent_id") or "")
                if pid:
                    children_by_parent.setdefault(pid, []).append(node)
            selected: list[dict[str, Any]] = []
            if root_id in by_id:
                queue: deque[tuple[dict[str, Any], int]] = deque([(by_id[root_id], 0)])
                seen: set[str] = set()
                while queue:
                    cur, depth = queue.popleft()
                    cid = str(cur.get("node_id") or "")
                    if cid and cid in seen:
                        continue
                    if cid:
                        seen.add(cid)
                    selected.append(cur)
                    if depth < depth_cap and cid:
                        for ch in children_by_parent.get(cid, ()):
                            queue.append((ch, depth + 1))
            nodes = selected
        return {
            "ok": True,
            "phase0_readonly": True,
            "spill_sha256": clean,
            "tree_sha256": doc.get("tree_sha256", ""),
            "window_id": doc.get("window_id", ""),
            "subtree_root_id": subtree_root_id or "",
            "max_depth": depth_cap,
            "nodes": nodes,
            "node_count": len(nodes),
        }


DEFAULT_SPILL_RING = ObservationSpillRing()


def _clamp_inline_bytes(val: Any) -> int:
    try:
        parsed = DEFAULT_MAX_INLINE_BYTES if isinstance(val, bool) or val is None else int(val)
    except (TypeError, ValueError):
        parsed = DEFAULT_MAX_INLINE_BYTES
    return max(MIN_INLINE_BYTES, min(MAX_INLINE_BYTES, parsed))


def encode_observation_delta(
    nodes: list[dict[str, Any]],
    *,
    prev_nodes: list[dict[str, Any]] | None = None,
    since_tree_sha256: str | None = None,
    window_id: str = "",
    prev_window_id: str | None = None,
    max_inline_bytes: int = DEFAULT_MAX_INLINE_BYTES,
    spill_ring: ObservationSpillRing | None = None,
) -> dict[str, Any]:
    """Compute canonical tree_sha256 + structural delta or spill envelope."""
    ring = spill_ring or DEFAULT_SPILL_RING
    inline_cap = _clamp_inline_bytes(max_inline_bytes)
    tree_sha256, canon_nodes = compute_tree_sha256(nodes)
    full_blob = json.dumps(canon_nodes, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    full_bytes = len(full_blob)

    baseline_nodes: list[dict[str, Any]] | None = None
    baseline_sha = ""
    baseline_win = prev_window_id
    if prev_nodes is not None:
        baseline_sha, baseline_nodes = compute_tree_sha256(prev_nodes)
    elif since_tree_sha256:
        hit = ring.get_baseline(str(since_tree_sha256).strip())
        if hit is not None:
            baseline_win, baseline_nodes = hit
            baseline_sha = str(since_tree_sha256).strip()

    ring.remember_baseline(tree_sha256, window_id, canon_nodes)

    window_changed = baseline_win is not None and window_id != baseline_win
    if baseline_nodes is None or window_changed or (since_tree_sha256 and since_tree_sha256 != baseline_sha):
        if full_bytes > inline_cap:
            spill_ref = ring.spill(canon_nodes, tree_sha256=tree_sha256, window_id=window_id)
            inline_bytes = len(json.dumps(spill_ref, separators=(",", ":")).encode("utf-8"))
            ratio = round(inline_bytes / max(1, full_bytes), 4)
            return {
                "ok": True,
                "mode": "spill",
                "tree_sha256": tree_sha256,
                "tree_base_sha256": "",
                "spill_ref": spill_ref,
                "delta_compression_ratio": ratio,
                "tokens_saved_estimate": max(0, (full_bytes - inline_bytes) // 4),
            }
        return {
            "ok": True,
            "mode": "full",
            "tree_sha256": tree_sha256,
            "tree_base_sha256": "",
            "nodes": canon_nodes,
            "delta_compression_ratio": 1.0,
            "tokens_saved_estimate": 0,
        }

    prev_map: dict[str, list[dict[str, Any]]] = {}
    for n in baseline_nodes:
        nid = n["node_id"] or f"__anon_{_node_digest(n)[:12]}"
        prev_map.setdefault(nid, []).append(n)
    cur_map: dict[str, list[dict[str, Any]]] = {}
    for n in canon_nodes:
        nid = n["node_id"] or f"__anon_{_node_digest(n)[:12]}"
        cur_map.setdefault(nid, []).append(n)

    changed_nodes: list[dict[str, Any]] = []
    unchanged_digests: list[str] = []
    unchanged_count = 0
    for nid, cur_list in cur_map.items():
        prev_list = prev_map.get(nid)
        for idx, cur in enumerate(cur_list):
            prev_match = prev_list[idx] if (prev_list and idx < len(prev_list)) else None
            always_emit = cur["focused"] or cur["modal"]
            if prev_match is not None and _canonical_tuple(prev_match) == _canonical_tuple(cur) and not always_emit:
                unchanged_count += 1
                unchanged_digests.append(_node_digest(cur)[:12])
            else:
                changed_nodes.append(cur)

    removed_ids = sorted(nid for nid in prev_map if nid not in cur_map)
    unchanged_summary = ""
    if unchanged_count:
        sum_sha = hashlib.sha256("|".join(sorted(unchanged_digests)).encode("ascii")).hexdigest()[:12]
        unchanged_summary = f"[unchanged subtree sha256={sum_sha} nodes={unchanged_count}]"

    delta_doc: dict[str, Any] = {
        "ok": True,
        "mode": "delta",
        "tree_sha256": tree_sha256,
        "tree_base_sha256": baseline_sha,
        "changed_nodes": changed_nodes,
        "removed_node_ids": removed_ids,
        "unchanged_summary": unchanged_summary,
        "unchanged_node_count": unchanged_count,
        "total_nodes": len(canon_nodes),
    }
    inline_bytes = len(json.dumps(delta_doc, separators=(",", ":"), ensure_ascii=True).encode("utf-8"))
    if inline_bytes > inline_cap:
        spill_ref = ring.spill(canon_nodes, tree_sha256=tree_sha256, window_id=window_id)
        env = {
            "ok": True,
            "mode": "spill",
            "tree_sha256": tree_sha256,
            "tree_base_sha256": baseline_sha,
            "spill_ref": spill_ref,
            "removed_node_ids": removed_ids[:50],
        }
        env_bytes = len(json.dumps(env, separators=(",", ":"), ensure_ascii=True).encode("utf-8"))
        env["delta_compression_ratio"] = round(env_bytes / max(1, full_bytes), 4)
        env["tokens_saved_estimate"] = max(0, (full_bytes - env_bytes) // 4)
        return env

    delta_doc["delta_compression_ratio"] = round(inline_bytes / max(1, full_bytes), 4)
    delta_doc["tokens_saved_estimate"] = max(0, (full_bytes - inline_bytes) // 4)
    return delta_doc


class ShownElementRegistry:
    """Tracks exact element IDs shown per (slot, scene_revision) to reject hallucinated IDs."""

    def __init__(self, *, max_revisions: int = 64) -> None:
        self._max_revisions = max(4, int(max_revisions))
        self._lock = threading.Lock()
        self._shown: OrderedDict[tuple[str, int], frozenset[str]] = OrderedDict()

    def record_shown(self, slot: str, scene_revision: int, element_ids: list[str] | set[str] | tuple[str, ...]) -> None:
        if isinstance(scene_revision, bool) or not isinstance(scene_revision, int) or scene_revision < 0:
            return
        key = (str(slot or "desktop").strip().lower(), scene_revision)
        clean_ids = frozenset(str(eid).strip() for eid in element_ids if str(eid).strip())
        with self._lock:
            self._shown[key] = clean_ids
            self._shown.move_to_end(key)
            while len(self._shown) > self._max_revisions:
                self._shown.popitem(last=False)

    def validate_element_id(self, slot: str, scene_revision: int, element_id: str) -> dict[str, Any]:
        eid = str(element_id or "").strip()
        if not eid or isinstance(scene_revision, bool) or not isinstance(scene_revision, int):
            return {"ok": False, "error_code": "INVALID_ELEMENT_ID", "element_id": eid}
        key = (str(slot or "desktop").strip().lower(), scene_revision)
        with self._lock:
            shown = self._shown.get(key)
        if shown is None or eid not in shown:
            return {
                "ok": False,
                "error_code": "INVALID_ELEMENT_ID",
                "slot": key[0],
                "scene_revision": scene_revision,
                "element_id": eid,
            }
        return {"ok": True, "element_id": eid, "slot": key[0], "scene_revision": scene_revision}


DEFAULT_SHOWN_REGISTRY = ShownElementRegistry()
