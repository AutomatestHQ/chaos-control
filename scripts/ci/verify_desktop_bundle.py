#!/usr/bin/env python3
"""
verify_desktop_bundle.py - Desktop Release Bundle Builder & SHA-256 Manifest Verifier.

Builds a clean desktop bundle directory (excluding `__pycache__`, `*.pyc`, `.secrets`,
`secrets`), writes deterministic sorted `SHA256SUMS.txt`, verifies exact SHA-256 digests,
and validates `upgrade-desktop.sh` clean install, repeat idempotent install, 1-byte tamper
rejection, and unconditional preservation of secrets & `chaos-terminal.service`.
"""

from __future__ import annotations

import argparse
import errno
import hashlib
import hmac
import io
import json
import os
import re
import secrets
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import zipfile
from pathlib import Path
from typing import Any

REQUIRED_CORE_FILES: tuple[str, ...] = (
    "chaos-control",
    "mcp_server.py",
    "scripts/chaos_control.py",
    "scripts/chaos_control_tunnel.py",
    "scripts/fleet_doctor.py",
    "core/device_registry.py",
    "core/protocol_manifest.json",
    "core/version.py",
    "core/version_resolver.py",
    "security/chaos_crypto.py",
    "desktop-agent/chaos_desktop_daemon.py",
    "desktop-agent/install_service.py",
    "desktop-agent/shaft_mcp_client.py",
    "desktop-agent/guide_hud.py",
    "desktop-agent/ios_companion.py",
    "desktop-agent/capture_driver.py",
    "desktop-agent/input_takeover.py",
    "desktop-agent/visual_preflight.py",
    "desktop-agent/voice_duplex.py",
    "desktop-agent/gpu_readiness.py",
    "desktop-agent/local_gpu_workers.py",
    "desktop-agent/obs_capture_bridge.py",
    "desktop-agent/nle_batch_runner.py",
    "core/bench_runner.py",
    "core/os_predicates.py",
    "core/rfc8785.py",
    "core/agui_bridge.py",
    "core/codegraph_serve.py",
    "core/graph_revision.py",
    "core/timeout_reconcile.py",
    "core/surface_leases.py",
    "security/jws_bundle.py",
    "agent-client/offline_drive_sealer.py",
    "core/entitlements.py",
    "core/mobile_streaming.py",
    "core/permission_subset.py",
    "core/playbook_cache.py",
    "core/transport_guards.py",
    "core/multi_transport_failover.py",
    "core/recipe_verifier.py",
    "core/session_lock.py",
    "core/three_d_lease.py",
    "core/mcp_exec_guard.py",
    "security/dpop.py",
    "security/node_tokens.py",
    "desktop-agent/acp_worker_mux.py",
    "desktop-agent/browser_bridge.py",
    "desktop-agent/playwright_worker.py",
    "desktop-agent/sandbox_runner.py",
    "desktop-agent/session_resurrection.py",
    "desktop-agent/ipc_socket.py",
    "desktop-agent/pty_backpressure.py",
    "desktop-agent/watcher_tokens.py",
    "desktop-agent/wave_snapshot.py",
    "desktop-agent/pty_win32.py",
    "core/render_worker_supervisor.py",
    "core/cedar_mcp_args.py",
    "core/lsp_worker_lifecycle.py",
    "core/host_gateway_egress.py",
    "core/ephemeral_token_broker.py",
    "core/cswsh_origin_gate.py",
    "desktop-agent/browser_domain_guard.py",
    "desktop-agent/vault_secret_typer.py",
    "desktop-agent/browser_watchdog.py",
    "desktop-agent/ignore_guard.py",
    "desktop-agent/atomic_patch_applier.py",
    "desktop-agent/mcp_manifest_pin.py",
    "core/state_slice_guard.py",
    "desktop-agent/mcp_inspect_guard.py",
    "security/action_permission_matrix.py",
    "security/token_audience_guard.py",
    "security/attachment_handle_quarantine.py",
    "security/opaque_secret_placeholder.py",
    "security/egress_url_classifier.py",
    "core/bind_guard.py",
    "core/linear_jwt_scrubber.py",
    "core/overlay_runtime.py",
    "core/safe_settings_store.py",
    "core/streaming_lease_status.py",
    "core/terminal_hud_status.py",
    "core/tool_cred_isolation.py",
    "desktop-agent/cdp_trace_collector.py",
    "desktop-agent/dpr_bbox_clamp.py",
    "desktop-agent/gpusched_ctc_runner.py",
    "desktop-agent/kernel_sandbox_runner.py",
    "desktop-agent/sandbox_egress_proxy.py",
    "desktop-agent/sandbox_netns_bridge.py",
    "core/observation_delta.py",
    "core/receipt_journal.py",
    "core/earcon_sync_contract.py",
    "core/verification_harness_guard.py",
    "core/channel_registry.py",
    "core/lease_verifier.py",
    "core/mcp_socket_firewall.py",
    "core/plugin_child_confinement.py",
    "core/skill_lock_attestor.py",
    "desktop-agent/browser_guest_bridge.py",
    "desktop-agent/capture_evidence.py",
    "desktop-agent/github_broker.py",
    "desktop-agent/github_host_broker.py",
    "desktop-agent/ssh_stdio_worker.py",
    "desktop-agent/update_supervisor.py",
    "desktop-agent/voice_ptt_bridge.py",
    "relay-server/ssrf_and_oauth_guard.py",
    "core/adaptive_cascade.py",
    "core/knowledge_book_guard.py",
    "core/local_inference_guard.py",
    "core/staged_bakeoff_gate.py",
    "core/icm_stage_gate_guard.py",
    "core/exploratory_seed_guard.py",
    "core/nvme_kv_slot_guard.py",
    "core/voice_worker_and_mcp_guard.py",
    "core/codegraph_phase0_guard.py",
    "core/apple_tier1_client_contract.py",
    "core/headed_terminal_launcher.py",
    "core/ios_replaykit_and_guide_hud_guard.py",
    "desktop-agent/macos_host_parity_contract.py",
    "desktop-agent/ios_wireless_xpc_and_zeromac_ci_contract.py",
    "core/chaos_vr_session_and_byoa_guard.py",
    "core/pbr_shader_and_gpu_lookdev_guard.py",
    "desktop-agent/desktop_stream_backend.py",
    "desktop-agent/desktop_companion_ui.py",
    "core/byte_cap_media_and_clipboard_guard.py",
    "core/vr_cinema_intent_and_gpu_offload_guard.py",
    "core/mobile_back_gesture_and_diagnostics_contract.py",
    "core/strata_runtime_canary_and_failover_guard.py",
    "core/trace_workshop_sandbox_and_alias_guard.py",
    "core/eval_sandbox_and_trajectory_guard.py",
    "core/agent_done_receipt_and_lease_tamper_guard.py",
    "core/gesture_velocity_and_reduced_motion_guard.py",
    "core/vr_dad_copilot_bridge.py",
    "desktop-agent/vr_copilot_relay_bridge.py",
    "core/file_transfer_contract.py",
    "desktop-agent/file_transfer_backend.py",
    "core/fleet_app_updater.py",
    "core/dashboard_device_farm_telemetry_bridge.py",
    "core/cdp_design_md_extractor_and_ssrf_guard.py",
    "core/mcp_gateway_virtual_toolset_and_ssrf_guard.py",
    "core/skill_evaluator_bundle_guard.py",
    "core/private_bundle_preseal_hook.py",
    "core/release_presign_exposure_and_attestation_guard.py",
    "core/artifact_trap_admission_and_terminal_sanitizer.py",
    "core/centralized_approval_and_codeact_sandbox_fence.py",
    "core/bloodshot_spki_and_vulkan_dgpu_guard.py",
    "core/drive_claim_recovery.py",
    "core/voice_refinement_checkpoint_and_cors_guard.py",
    "core/webshot_studio_security_and_paid_gen_fence.py",
    "core/social_publish_draft_and_dsh_fence_guard.py",
    "core/articulatory_rig_and_vst_plugin_fence.py",
    "core/console_recomp_soak_and_byod_guard.py",
    "core/dory2_looped_runtime_and_vram_fence.py",
    "desktop-agent/gpu_arch_quant_admission_gate.py",
    "scripts/release/release_contract.py",
)

BUNDLE_TOP_FILES: tuple[str, ...] = (
    "chaos-control",
    "mcp_server.py",
    "upgrade-desktop.sh",
    "LICENSE",
    "README.md",
    "RELEASE_META.json",
)

BUNDLE_DIRS: tuple[str, ...] = (
    "scripts",
    "core",
    "security",
    "desktop-agent",
    "relay-server",
    "docs",
    "agent-client",
    "skills",
)

EXCLUDED_DIRS: frozenset[str] = frozenset({
    "__pycache__",
    ".pytest_cache",
    ".secrets",
    "secrets",
    ".git",
    "build",
    "dist",
    "node_modules",
})
EXCLUDED_SUFFIXES: tuple[str, ...] = (".pyc", ".pyo")
SHA256_LINE_RE = re.compile(r"^([0-9a-fA-F]{64})[ *]+(.+)$")
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)

ARCHIVE_EXPANDED_MAX = 25 * 1024 * 1024
ARCHIVE_CENTRAL_DIR_MAX = 4 * 1024 * 1024
ARCHIVE_MEMBER_MAX = 1_000_000
ARCHIVE_RATIO_MAX = 100.0
ARCHIVE_PARSE_BUDGET_S = 5.0
STAGING_URL_RE = re.compile(
    r"(?i)(?:\b[a-z0-9-]+\.trycloudflare\.com\b|nvcr\.io/nvstaging)"
)
ALLOWLISTED_BINARY_SUFFIXES = (".so", ".dll", ".dylib")
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)


def _supports_posix_dirfd() -> bool:
    return (
        os.name == "posix"
        and os.open in os.supports_dir_fd
        and os.rename in os.supports_dir_fd
        and os.unlink in os.supports_dir_fd
    )


def _assert_no_symlink_components_under(root: Path, target: Path) -> None:
    """Reject symlink or non-directory intermediates and non-regular leaves under root."""
    rel = target.relative_to(root)
    if not rel.parts:
        raise ValueError(f"Invalid destination equal to bundle root: {target}")
    cur = root
    for idx, part in enumerate(rel.parts):
        cur = cur / part
        if cur.is_symlink():
            raise ValueError(f"Refusing symlink component in desktop bundle output: {cur}")
        try:
            st = cur.lstat()
        except FileNotFoundError:
            return
        if idx < len(rel.parts) - 1:
            if not stat.S_ISDIR(st.st_mode):
                raise ValueError(f"Refusing non-directory intermediate in desktop bundle output: {cur}")
        elif not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Refusing non-regular destination in desktop bundle output: {cur}")


def _write_all_and_sync(fd: int, data: bytes, mode: int) -> None:
    view = memoryview(data)
    written = 0
    while written < len(view):
        n = os.write(fd, view[written:])
        if n <= 0:
            raise OSError(errno.EIO, "short write copying bundle file")
        written += n
    if os.name == "posix":
        os.fchmod(fd, mode)
    os.fsync(fd)


def _atomic_write_regular(dst: Path, data: bytes, mode: int) -> None:
    """Atomically write data via O_CREAT|O_EXCL|O_NOFOLLOW temp + fstat + fsync + os.replace."""
    if dst.is_symlink():
        raise ValueError(f"Refusing to overwrite symlink destination: {dst}")
    try:
        st = dst.lstat()
    except FileNotFoundError:
        pass
    else:
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Refusing to overwrite non-regular destination: {dst}")

    dst.parent.mkdir(parents=True, exist_ok=True)
    if _supports_posix_dirfd():
        dfd = os.open(dst.parent, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC)
        tmp_name: str | None = None
        try:
            wfd = -1
            for _ in range(16):
                cand = f".tmp-bundle-{secrets.token_hex(12)}"
                try:
                    wfd = os.open(
                        cand,
                        os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC,
                        mode,
                        dir_fd=dfd,
                    )
                    tmp_name = cand
                    break
                except FileExistsError:
                    continue
            if wfd < 0 or tmp_name is None:
                raise OSError(errno.EEXIST, "Failed to allocate unique temporary bundle file")
            try:
                if not stat.S_ISREG(os.fstat(wfd).st_mode):
                    raise ValueError(f"Refusing non-regular temporary bundle file: {dst}")
                _write_all_and_sync(wfd, data, mode)
            finally:
                os.close(wfd)
            os.replace(tmp_name, dst.name, src_dir_fd=dfd, dst_dir_fd=dfd)
            tmp_name = None
            try:
                os.fsync(dfd)
            except OSError as exc:
                if exc.errno not in (errno.EINVAL, errno.EBADF, errno.EROFS):
                    raise
        except BaseException:
            if tmp_name is not None:
                try:
                    os.unlink(tmp_name, dir_fd=dfd)
                except OSError:
                    pass
            raise
        finally:
            os.close(dfd)
        return

    fd, tmp_str = tempfile.mkstemp(dir=dst.parent, prefix=".tmp-bundle-")
    tmp_path = Path(tmp_str)
    try:
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise ValueError(f"Refusing non-regular temporary bundle file: {dst}")
            _write_all_and_sync(fd, data, mode)
        finally:
            os.close(fd)
        os.replace(tmp_path, dst)
    except BaseException:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def _assert_regular_nofollow(path: Path, *, label: str, required: bool = False) -> bool:
    """Return True if path exists as a non-symlink regular file; fail closed on symlinks/non-regulars."""
    if path.is_symlink():
        raise ValueError(f"Refusing symlink {label} in desktop bundle: {path}")
    try:
        st = path.lstat()
    except FileNotFoundError:
        if required:
            raise FileNotFoundError(f"Missing required {label} in repo: {path}")
        return False
    if not stat.S_ISREG(st.st_mode):
        raise ValueError(f"Refusing non-regular {label} in desktop bundle: {path}")
    return True


def _copy_regular_nofollow(src: Path, dst: Path, *, mode: int | None = None) -> None:
    """Copy a regular file without following symlinks or blocking on FIFOs."""
    if src.is_symlink():
        raise ValueError(f"Refusing symlink file in desktop bundle: {src}")
    rfd = os.open(src, os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC)
    try:
        st = os.fstat(rfd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Refusing non-regular file in desktop bundle: {src}")
        chunks: list[bytes] = []
        while True:
            chunk = os.read(rfd, 65536)
            if not chunk:
                break
            chunks.append(chunk)
        data = b"".join(chunks)
        dst_mode = (0o755 if (st.st_mode & stat.S_IXUSR) else 0o644) if mode is None else mode
    finally:
        os.close(rfd)

    _atomic_write_regular(dst, data, dst_mode)


def _is_excluded_rel(parts: tuple[str, ...]) -> bool:
    if not parts:
        return True
    if any(part in EXCLUDED_DIRS for part in parts):
        return True
    return parts[-1].endswith(EXCLUDED_SUFFIXES)


def sha256_file(path: Path) -> str:
    """Compute lowercase SHA-256 hex digest for a regular file."""
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest().lower()


def build_desktop_bundle(repo_root: Path, output_dir: Path) -> dict[str, Any]:
    """Assemble a clean desktop bundle directory and deterministic sorted SHA256SUMS.txt."""
    src_root = Path(repo_root).expanduser().resolve()
    out_raw = Path(output_dir).expanduser()
    if out_raw.is_symlink():
        raise ValueError(f"Refusing symlink output directory: {out_raw}")
    out_root = out_raw.resolve()

    for dname in BUNDLE_DIRS:
        src_d = src_root / dname
        if src_d.is_symlink():
            raise ValueError(f"Refusing symlink bundle directory: {src_d}")

    for req in REQUIRED_CORE_FILES:
        _assert_regular_nofollow(src_root / req, label="core file", required=True)
    _assert_regular_nofollow(src_root / "upgrade-desktop.sh", label="upgrade-desktop.sh", required=True)

    out_root.mkdir(parents=True, exist_ok=True)
    copied_rels: set[str] = set()

    for fname in BUNDLE_TOP_FILES:
        src_f = src_root / fname
        if _assert_regular_nofollow(src_f, label="top-level file"):
            dst_f = out_root / fname
            _assert_no_symlink_components_under(out_root, dst_f)
            exe_mode = 0o755 if fname in ("chaos-control", "upgrade-desktop.sh") else None
            _copy_regular_nofollow(src_f, dst_f, mode=exe_mode)
            copied_rels.add(fname)

    for dname in BUNDLE_DIRS:
        src_d = src_root / dname
        if src_d.is_symlink():
            raise ValueError(f"Refusing symlink directory in desktop bundle: {src_d}")
        if not src_d.is_dir():
            continue
        for cur_root, dirnames, filenames in os.walk(src_d, followlinks=False):
            cur_p = Path(cur_root)
            kept_dirs: list[str] = []
            for d in sorted(dirnames):
                cand = cur_p / d
                if cand.is_symlink():
                    raise ValueError(f"Refusing symlink directory in desktop bundle: {cand}")
                if d in EXCLUDED_DIRS:
                    continue
                kept_dirs.append(d)
            dirnames[:] = kept_dirs
            for fn in sorted(filenames):
                src_f = cur_p / fn
                if src_f.is_symlink():
                    raise ValueError(f"Refusing symlink file in desktop bundle: {src_f}")
                if fn.endswith(EXCLUDED_SUFFIXES):
                    continue
                st = src_f.lstat()
                if not stat.S_ISREG(st.st_mode):
                    raise ValueError(f"Refusing non-regular file in desktop bundle: {src_f}")
                rel = src_f.relative_to(src_root).as_posix()
                dst_f = out_root / rel
                _assert_no_symlink_components_under(out_root, dst_f)
                _copy_regular_nofollow(src_f, dst_f)
                copied_rels.add(rel)

    if "RELEASE_META.json" not in copied_rels and (src_root / ".git").exists():
        try:
            if str(src_root) not in sys.path:
                sys.path.insert(0, str(src_root))
            from core import version_resolver  # noqa: PLC0415

            meta = version_resolver.derive_from_git(src_root)
            meta_dst = out_root / "RELEASE_META.json"
            _assert_no_symlink_components_under(out_root, meta_dst)
            _atomic_write_regular(
                meta_dst,
                (json.dumps(meta, indent=2, sort_keys=True) + "\n").encode("utf-8"),
                0o644,
            )
            copied_rels.add("RELEASE_META.json")
        except Exception:
            pass

    sorted_rels = sorted(copied_rels)
    sum_lines = [f"{sha256_file(out_root / rel)}  {rel}" for rel in sorted_rels]
    manifest_path = out_root / "SHA256SUMS.txt"
    _assert_no_symlink_components_under(out_root, manifest_path)
    _atomic_write_regular(manifest_path, ("\n".join(sum_lines) + "\n").encode("utf-8"), 0o644)

    return {
        "ok": True,
        "output_dir": str(out_root),
        "manifest_path": str(manifest_path),
        "file_count": len(sorted_rels),
        "files": sorted_rels,
    }


def verify_bundle_manifest(bundle_dir: Path) -> dict[str, Any]:
    """Verify SHA256SUMS.txt digests, reject path traversal, and verify required core files."""
    root = Path(bundle_dir).expanduser().resolve()
    manifest_path = root / "SHA256SUMS.txt"
    if not manifest_path.is_file() or manifest_path.stat().st_size == 0:
        raise ValueError(f"Missing or empty SHA256SUMS.txt in {root}")

    verified: set[str] = set()
    for lineno, raw in enumerate(manifest_path.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw.strip()
        if not line:
            continue
        m = SHA256_LINE_RE.fullmatch(line)
        if not m:
            raise ValueError(f"Malformed SHA256SUMS.txt line {lineno}: {raw!r}")
        expected_hex = m.group(1).lower()
        rel = m.group(2)

        if rel.startswith("/") or rel.startswith("\\") or "\\" in rel:
            raise ValueError(f"Unsafe path in SHA256SUMS.txt line {lineno}: {rel!r}")
        parts = Path(rel).parts
        if not parts or any(p in ("", ".", "..") for p in parts):
            raise ValueError(f"Path traversal rejected in SHA256SUMS.txt line {lineno}: {rel!r}")

        target = root / rel
        resolved = target.resolve(strict=True)
        if resolved == root or root not in resolved.parents or not resolved.is_file():
            raise ValueError(f"Listed path escapes bundle root or is not a file: {rel!r}")

        actual_hex = sha256_file(resolved)
        if not hmac.compare_digest(actual_hex, expected_hex):
            raise ValueError(f"SHA-256 mismatch for {rel}: expected {expected_hex}, got {actual_hex}")
        verified.add("/".join(parts))

    if not verified:
        raise ValueError(f"SHA256SUMS.txt contains zero entries: {manifest_path}")

    for req in REQUIRED_CORE_FILES:
        if not (root / req).is_file():
            raise ValueError(f"Missing required core file in bundle: {req}")
        if req not in verified:
            raise ValueError(f"Required core file missing from SHA256SUMS.txt: {req}")

    for fname in BUNDLE_TOP_FILES:
        if (root / fname).is_file() and fname not in verified:
            raise ValueError(f"Unverified payload file missing from SHA256SUMS.txt: {fname}")

    for dname in BUNDLE_DIRS:
        dir_root = root / dname
        if not dir_root.is_dir():
            continue
        for cur_root, dirnames, filenames in os.walk(dir_root):
            dirnames[:] = sorted(d for d in dirnames if d not in EXCLUDED_DIRS)
            cur_p = Path(cur_root)
            for fn in sorted(filenames):
                src_f = cur_p / fn
                if not src_f.is_file():
                    continue
                rel = src_f.relative_to(root)
                if _is_excluded_rel(rel.parts):
                    continue
                rel_posix = rel.as_posix()
                if rel_posix not in verified:
                    raise ValueError(f"Unverified payload file missing from SHA256SUMS.txt: {rel_posix}")

    resources = collect_resource_digests(root)
    assert_no_staging_urls(root)
    return {
        "ok": True,
        "bundle_dir": str(root),
        "verified_count": len(verified),
        "resources": resources,
    }


def collect_resource_digests(bundle_dir: Path) -> list[dict[str, Any]]:
    root = Path(bundle_dir).expanduser().resolve()
    resources: list[dict[str, Any]] = []
    for cur_root, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in EXCLUDED_DIRS)
        cur_p = Path(cur_root)
        for fn in sorted(filenames):
            src = cur_p / fn
            if not src.is_file() or src.name.endswith(".jws") or src.name == "SHA256SUMS.txt":
                continue
            rel = src.relative_to(root).as_posix()
            if _is_excluded_rel(Path(rel).parts):
                continue
            data = src.read_bytes()
            resources.append({
                "name": rel,
                "algorithm": "sha256",
                "digest": hashlib.sha256(data).hexdigest(),
                "byte_len": len(data),
            })
    return resources


def verify_resource_drift(bundle_dir: Path, expected: list[dict[str, Any]]) -> None:
    live = {row["name"]: row for row in collect_resource_digests(bundle_dir)}
    for row in expected:
        name = str(row.get("name") or "")
        current = live.get(name)
        if current is None:
            raise ValueError(f"signed resource missing on disk: {name}")
        if current["digest"] != row.get("digest") or int(current["byte_len"]) != int(row.get("byte_len") or -1):
            raise ValueError(f"post-sign resource drift: {name}")
    extra = set(live) - {str(row.get("name") or "") for row in expected}
    if extra:
        raise ValueError(f"unsigned extra resources: {sorted(extra)}")


def assert_no_staging_urls(bundle_dir: Path) -> None:
    root = Path(bundle_dir).expanduser().resolve()
    for cur_root, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in EXCLUDED_DIRS)
        for fn in filenames:
            path = Path(cur_root) / fn
            if not path.is_file() or path.suffix.lower() not in {".py", ".md", ".json", ".txt", ".yml", ".yaml", ".sh"}:
                continue
            try:
                text = path.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError):
                continue
            if STAGING_URL_RE.search(text):
                raise ValueError(f"staging URL forbidden in sealed bundle: {path.relative_to(root)}")


def inspect_archive_bounds(archive_path: Path) -> dict[str, Any]:
    started = time.monotonic()
    path = Path(archive_path)
    expanded = 0
    members = 0
    if zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as zf:
            infos = zf.infolist()
            central = sum(len(info.filename.encode("utf-8")) + 46 for info in infos)
            if central > ARCHIVE_CENTRAL_DIR_MAX:
                raise ValueError("archive central directory exceeds 4 MiB")
            for info in infos:
                _assert_archive_member_name(info.filename)
                if info.is_dir():
                    continue
                if info.external_attr >> 16 & 0o170000 == 0o120000:
                    raise ValueError("archive symlink rejected")
                compressed = max(1, int(info.compress_size))
                size = int(info.file_size)
                if size > ARCHIVE_MEMBER_MAX and not info.filename.endswith(ALLOWLISTED_BINARY_SUFFIXES):
                    raise ValueError(f"archive member exceeds 1000000 bytes: {info.filename}")
                if size / compressed > ARCHIVE_RATIO_MAX:
                    raise ValueError(f"archive compression ratio exceeds 100:1: {info.filename}")
                expanded += size
                members += 1
                if expanded > ARCHIVE_EXPANDED_MAX:
                    raise ValueError("archive expanded size exceeds 25 MiB")
                if time.monotonic() - started > ARCHIVE_PARSE_BUDGET_S:
                    raise ValueError("archive inspection exceeded 5s")
    elif tarfile.is_tarfile(path):
        with tarfile.open(path) as tf:
            for member in tf.getmembers():
                _assert_archive_member_name(member.name)
                if member.issym() or member.islnk() or member.isfifo() or member.ischr() or member.isblk():
                    raise ValueError("archive special member rejected")
                if member.isdir():
                    continue
                size = int(member.size)
                if size > ARCHIVE_MEMBER_MAX and not member.name.endswith(ALLOWLISTED_BINARY_SUFFIXES):
                    raise ValueError(f"archive member exceeds 1000000 bytes: {member.name}")
                expanded += size
                members += 1
                if expanded > ARCHIVE_EXPANDED_MAX:
                    raise ValueError("archive expanded size exceeds 25 MiB")
                if time.monotonic() - started > ARCHIVE_PARSE_BUDGET_S:
                    raise ValueError("archive inspection exceeded 5s")
    else:
        raise ValueError("unsupported archive type")
    return {"ok": True, "members": members, "expanded_bytes": expanded}


def _assert_archive_member_name(name: str) -> None:
    if name.startswith("/") or name.startswith("\\") or ".." in Path(name).parts:
        raise ValueError(f"archive path traversal rejected: {name}")


def run_verify_temp(repo_root: Path) -> dict[str, Any]:
    """End-to-end temporary bundle, tamper rejection, and idempotent upgrade verification."""
    src_root = Path(repo_root).expanduser().resolve()
    with tempfile.TemporaryDirectory(prefix="cc_bundle_verify_") as td:
        tmp = Path(td)
        bundle_dir = tmp / "bundle"
        build_info = build_desktop_bundle(src_root, bundle_dir)
        verify_info = verify_bundle_manifest(bundle_dir)

        upgrader = bundle_dir / "upgrade-desktop.sh"
        p_verify = subprocess.run(
            ["bash", str(upgrader), "--source-dir", str(bundle_dir), "--verify-only"],
            capture_output=True,
            text=True,
        )
        if p_verify.returncode != 0:
            raise RuntimeError(
                f"upgrade-desktop.sh --verify-only failed:\n{p_verify.stdout}\n{p_verify.stderr}"
            )

        # 1-byte tamper rejection check
        tamper_dir = tmp / "tamper_bundle"
        shutil.copytree(bundle_dir, tamper_dir)
        target_file = tamper_dir / "core" / "device_registry.py"
        raw = bytearray(target_file.read_bytes())
        raw[-1] ^= 0x01
        target_file.write_bytes(bytes(raw))
        p_tamper = subprocess.run(
            ["bash", str(tamper_dir / "upgrade-desktop.sh"), "--source-dir", str(tamper_dir), "--verify-only"],
            capture_output=True,
            text=True,
        )
        if p_tamper.returncode == 0:
            raise RuntimeError("upgrade-desktop.sh failed to reject 1-byte tampered payload")

        # Clean install + idempotent repeat install + preservation checks
        fake_home = tmp / "fake_home"
        sec1 = fake_home / ".chaos-control" / "secrets"
        sec2 = fake_home / ".config" / "chaos-control" / ".secrets"
        term_unit = fake_home / ".config" / "systemd" / "user" / "chaos-terminal.service"
        sec1.mkdir(parents=True, mode=0o700)
        sec2.mkdir(parents=True, mode=0o700)
        term_unit.parent.mkdir(parents=True)
        (sec1 / "owner_signing_key.pem").write_text("SENTINEL_OWNER_KEY\n", encoding="utf-8")
        (sec2 / "legacy_secret.txt").write_text("SENTINEL_CFG_SECRET\n", encoding="utf-8")
        term_unit.write_text("[Unit]\nDescription=ChaosTerminal\n", encoding="utf-8")

        dest_dir = tmp / "install_dest"
        bin_dir = tmp / "bin"
        env = dict(os.environ)
        env["HOME"] = str(fake_home)
        env["XDG_CONFIG_HOME"] = str(fake_home / ".config")
        env["CHAOS_SKIP_SYSTEMCTL"] = "1"

        for pass_num in (1, 2):
            p_inst = subprocess.run(
                [
                    "bash",
                    str(upgrader),
                    "--source-dir",
                    str(bundle_dir),
                    "--dest",
                    str(dest_dir),
                    "--bin-dir",
                    str(bin_dir),
                ],
                env=env,
                capture_output=True,
                text=True,
            )
            if p_inst.returncode != 0:
                raise RuntimeError(
                    f"upgrade-desktop.sh install pass {pass_num} failed:\n{p_inst.stdout}\n{p_inst.stderr}"
                )

        symlink_path = bin_dir / "chaos-control"
        if not symlink_path.is_symlink() or symlink_path.resolve() != (dest_dir / "chaos-control").resolve():
            raise RuntimeError(f"Expected symlink {symlink_path} -> {dest_dir / 'chaos-control'}")

        if (sec1 / "owner_signing_key.pem").read_text(encoding="utf-8") != "SENTINEL_OWNER_KEY\n":
            raise RuntimeError("~/.chaos-control/secrets was modified during upgrade")
        if (sec2 / "legacy_secret.txt").read_text(encoding="utf-8") != "SENTINEL_CFG_SECRET\n":
            raise RuntimeError("~/.config/chaos-control/.secrets was modified during upgrade")
        if term_unit.read_text(encoding="utf-8") != "[Unit]\nDescription=ChaosTerminal\n":
            raise RuntimeError("chaos-terminal.service was modified during upgrade")

        venv_dir = (dest_dir / "venv").resolve()
        for forbidden_dir in ("__pycache__", ".secrets", "secrets"):
            matches = [
                p
                for p in dest_dir.rglob(forbidden_dir)
                if not (forbidden_dir == "__pycache__" and venv_dir in p.resolve().parents)
            ]
            if matches:
                raise RuntimeError(f"Forbidden directory {forbidden_dir} found inside {dest_dir}")

        p_cli = subprocess.run(
            [str(symlink_path), "--help"],
            env=env,
            capture_output=True,
            text=True,
        )
        if p_cli.returncode != 0:
            raise RuntimeError(
                f"Installed symlink wrapper {symlink_path} --help failed:\n{p_cli.stdout}\n{p_cli.stderr}"
            )

        return {
            "ok": True,
            "bundled_files": build_info["file_count"],
            "verified_files": verify_info["verified_count"],
            "tamper_rejected": True,
            "idempotent_install": True,
            "preserved_secrets_and_terminal": True,
        }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="ChaosControl Desktop Bundle Builder & SHA-256 Verifier")
    ap.add_argument(
        "--repo-root",
        default=str(Path(__file__).resolve().parents[2]),
        help="Repository root directory",
    )
    ap.add_argument("--output-dir", default="", help="Output bundle directory")
    ap.add_argument("--verify-only", action="store_true", help="Verify an existing --output-dir bundle")
    ap.add_argument(
        "--verify-temp",
        action="store_true",
        help="Build & verify bundle, tamper check, and idempotent upgrade in a temp directory",
    )
    ap.add_argument("--verify-jws", action="store_true", help="Verify detached ES256 JWS bundle manifest helpers")
    args = ap.parse_args(argv)
    repo_root = Path(args.repo_root).resolve()

    if args.verify_jws:
        if str(repo_root) not in sys.path:
            sys.path.insert(0, str(repo_root))
        from security.chaos_crypto import generate_p256_keypair
        from security.jws_bundle import sign_bundle_manifest, verify_bundle_manifest as verify_jws

        priv, spki = generate_p256_keypair()
        token = sign_bundle_manifest({"archive_name": "chaos-control-desktop.zip", "sha256": "0" * 64}, priv_pem=priv, spki_der=spki)
        payload = verify_jws(token, spki_der=spki)
        print(json.dumps({"ok": True, "jws": True, "archive_name": payload.get("archive_name")}, sort_keys=True))
        return 0

    if args.verify_temp:
        info = run_verify_temp(repo_root)
        print(
            f"[PASS] Desktop bundle ({info['verified_files']} files), 1-byte tamper rejection, "
            "idempotent upgrade, and secret/terminal preservation verified."
        )
        return 0

    if not args.output_dir:
        ap.error("Specify --verify-temp or --output-dir")

    out_raw = Path(args.output_dir).expanduser()
    if args.verify_only:
        out_dir = out_raw.resolve()
        info = verify_bundle_manifest(out_dir)
        print(f"[PASS] Verified desktop bundle ({info['verified_count']} files) at {out_dir}")
        return 0

    build_desktop_bundle(repo_root, out_raw)
    out_dir = out_raw.resolve()
    info = verify_bundle_manifest(out_dir)
    print(f"[PASS] Built & verified desktop bundle ({info['verified_count']} files) at {out_dir}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
