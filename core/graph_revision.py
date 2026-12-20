"""Monotonic graph_revision watermark paired with scene_revision fencing."""

from __future__ import annotations

import hashlib
from typing import Any, Iterable


def compute_graph_revision(
    *,
    repo_id: str,
    head_sha: str,
    wal_commit_seq: int,
    dirty_file_hashes: Iterable[str],
) -> str:
    if isinstance(wal_commit_seq, bool) or not isinstance(wal_commit_seq, int) or wal_commit_seq < 0:
        raise ValueError("wal_commit_seq must be a non-negative integer")
    material = "||".join(
        [
            str(repo_id),
            str(head_sha),
            str(wal_commit_seq),
            ",".join(sorted(str(x) for x in dirty_file_hashes)),
        ]
    )
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def fence_graph_and_scene(
    *,
    expected_graph_revision: str,
    live_graph_revision: str,
    expected_scene_revision: int,
    live_scene_revision: int,
) -> dict[str, Any]:
    if expected_graph_revision != live_graph_revision:
        return {
            "ok": False,
            "status": 409,
            "error_code": "graph_revision_stale",
            "current_graph_revision": live_graph_revision,
            "invalidate_reviewing": True,
        }
    if expected_scene_revision != live_scene_revision:
        return {
            "ok": False,
            "status": 409,
            "error_code": "NACK_STALE_SCENE_REVISION",
            "current_scene_revision": live_scene_revision,
            "invalidate_reviewing": True,
        }
    return {
        "ok": True,
        "status": 200,
        "graph_revision": live_graph_revision,
        "scene_revision": live_scene_revision,
    }
