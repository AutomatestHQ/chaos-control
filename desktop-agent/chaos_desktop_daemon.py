#!/usr/bin/env python3
"""
chaos_desktop_daemon.py - Standalone Cross-Platform Desktop Queue Worker (`ChaosControl v3.1.0`).

Operates 100% independently of any paired Android phone, with optional live Relay v1.3.0 presence:
  - Sends periodic `POST /devices/heartbeat` (every 15s) when `--relay-url` + `CHAOS_RELAY_SECRET`
    (or pairing vault JSON) are configured.
  - Automatically adopts server-side nickname renames (`update_local_nickname`) initiated from the
    ChaosControl mobile app (`POST /devices/rename`).
  - Immediately pauses execution & closes active sessions when `disconnected_by_user == True`
    until reconnected (`--reconnect` or `./chaos-control reconnect-desktop`).
  - Polls `queue/<nickname>/` for unclaimed `task-*.json` `ChaosEnvelope v3` files, atomically
    claiming (`DONE_task-*.json`), verifying ECDSA P-256 + `BatchApprovalLease`, scrubbing PII,
    recording playbooks in `LearningEngine`, and reaping idle browser sessions after `90s`.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import hashlib
import hmac
import importlib.util
import json
import os
import random
import re
import ssl
import struct
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from core.device_registry import DeviceRegistry, validate_nickname  # noqa: E402
from core.learning_engine import LearningEngine, scrub_sensitive_telemetry  # noqa: E402
from core.safe_fs import atomic_write_regular_file, fsync_parent_dir, read_regular_file  # noqa: E402
from core.version import APP_VERSION  # noqa: E402
from security import chaos_crypto as cc  # noqa: E402

GOOGLE_AGENT_UA = (
    "Mozilla/5.0 (compatible; Google-Agent; "
    "+https://developers.google.com/crawling/docs/crawlers-fetchers/google-agent)"
)


def _load_bridge_module() -> Any:
    bridge_path = Path(__file__).resolve().parent / "shaft_mcp_bridge.py"
    spec = importlib.util.spec_from_file_location("chaos_desktop_shaft_mcp_bridge", bridge_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


_bridge = _load_bridge_module()
DesktopBatchExecutor = _bridge.DesktopBatchExecutor


_MAX_CONFIG_BYTES = 65_536
_MAX_SECRET_BYTES = 4_096
_MAX_TASK_BYTES = 2 * 1024 * 1024
_MAX_WS_MESSAGE_BYTES = 4 * 1024 * 1024
_WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
_WS_BACKOFF_SCHEDULE_S: tuple[float, ...] = (1.0, 2.0, 5.0, 15.0)
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_SAFE_TASK_ID_RE = re.compile(r"[^A-Za-z0-9._-]+")


def _der_read_tlv(buf: bytes, offset: int) -> tuple[int, int, int, int]:
    """Return (tag, header_end, value_end, next_offset) for one ASN.1 DER TLV."""
    if offset + 2 > len(buf):
        raise ValueError("Truncated DER TLV header")
    tag = buf[offset]
    first_len = buf[offset + 1]
    if first_len < 0x80:
        length = first_len
        hdr_end = offset + 2
    else:
        num_bytes = first_len & 0x7F
        if num_bytes == 0 or num_bytes > 4 or offset + 2 + num_bytes > len(buf):
            raise ValueError("Invalid DER length encoding")
        length = int.from_bytes(buf[offset + 2 : offset + 2 + num_bytes], "big")
        hdr_end = offset + 2 + num_bytes
    val_end = hdr_end + length
    if val_end > len(buf):
        raise ValueError("Truncated DER TLV payload")
    return tag, hdr_end, val_end, val_end


def _extract_cert_spki_sha256(cert_der: bytes) -> str:
    """Pure-stdlib X.509 DER SubjectPublicKeyInfo SHA-256 extractor."""
    tag, hdr_end, cert_end, _ = _der_read_tlv(cert_der, 0)
    if tag != 0x30 or cert_end != len(cert_der):
        raise ValueError("Certificate is not a valid DER SEQUENCE")
    tbs_tag, tbs_hdr, tbs_end, _ = _der_read_tlv(cert_der, hdr_end)
    if tbs_tag != 0x30:
        raise ValueError("Missing TBSCertificate SEQUENCE")
    pos = tbs_hdr
    first_tag, _, _, next_pos = _der_read_tlv(cert_der, pos)
    if first_tag == 0xA0:  # optional explicit [0] version
        pos = next_pos
    # Skip serialNumber, signature, issuer, validity, subject (5 fields).
    for _ in range(5):
        _, _, _, pos = _der_read_tlv(cert_der, pos)
    spki_tag, _, _, spki_end = _der_read_tlv(cert_der, pos)
    if spki_tag != 0x30 or spki_end > tbs_end:
        raise ValueError("Missing SubjectPublicKeyInfo SEQUENCE")
    return hashlib.sha256(cert_der[pos:spki_end]).hexdigest()


def _normalize_ws_url(raw_url: str) -> str:
    clean = (raw_url or "").strip()
    if not clean:
        return ""
    if clean.startswith("https://"):
        clean = "wss://" + clean[len("https://") :]
    elif clean.startswith("http://"):
        clean = "ws://" + clean[len("http://") :]
    parsed = urllib.parse.urlsplit(clean)
    if parsed.scheme.lower() not in ("ws", "wss") or not parsed.hostname:
        return ""
    path = (parsed.path or "").rstrip("/")
    if not path.endswith("/ws"):
        path = f"{path}/ws"
    return urllib.parse.urlunsplit((parsed.scheme.lower(), parsed.netloc, path, "", ""))


def resolve_desktop_relay_ws_url(
    secrets_dir: Path,
    *,
    explicit_relay_ws_url: str = "",
    explicit_relay_url: str = "",
    resolved_http_url: str = "",
) -> str:
    if explicit_relay_url == "__DISABLE__":
        return ""
    cand = (explicit_relay_ws_url or os.environ.get("CHAOS_RELAY_WS_URL", "")).strip()
    desk_cfg_doc: dict[str, Any] | None = None
    desk_cfg = secrets_dir / "desktop_relay_config.json"
    if not cand and os.path.lexists(desk_cfg):
        try:
            desk_cfg_doc = _read_json_safe(desk_cfg, _MAX_CONFIG_BYTES)
            if desk_cfg_doc is not None:
                cand = str(desk_cfg_doc.get("relay_ws_url") or "").strip()
        except Exception:
            pass
    vault_cfg = secrets_dir / "mobile_pairing_vault_v2.json"
    if not cand and os.path.lexists(vault_cfg):
        try:
            doc = _read_json_safe(vault_cfg, _MAX_CONFIG_BYTES)
            if doc is not None and (desk_cfg_doc is not None or explicit_relay_url or os.environ.get("CHAOS_RELAY_URL")):
                cand = str(doc.get("relay_ws_url") or "").strip()
        except Exception:
            pass
    if not cand:
        cand = (explicit_relay_url or resolved_http_url).strip()
    return _normalize_ws_url(cand)


def resolve_desktop_spki_pins(secrets_dir: Path) -> tuple[str, ...]:
    """Return explicit TLS SPKI SHA-256 pins to enforce (skipping local dummy placeholder keys)."""
    pins: list[str] = []
    for env_key in ("CHAOS_RELAY_SPKI_PIN_SHA256", "CHAOS_RELAY_NEXT_SPKI_PIN_SHA256"):
        val = os.environ.get(env_key, "").strip().lower()
        if _HEX64_RE.fullmatch(val):
            pins.append(val)
    if pins:
        return tuple(dict.fromkeys(pins))

    desk_cfg = secrets_dir / "desktop_relay_config.json"
    if os.path.lexists(desk_cfg):
        try:
            doc = _read_json_safe(desk_cfg, _MAX_CONFIG_BYTES)
            raw_pins = doc.get("relay_spki_pins") if isinstance(doc, dict) else None
            if isinstance(raw_pins, list):
                for item in raw_pins:
                    val = str(item or "").strip().lower()
                    if _HEX64_RE.fullmatch(val):
                        pins.append(val)
                if pins:
                    return tuple(dict.fromkeys(pins))
        except Exception:
            pass

    pins_file = secrets_dir / "relay_spki_pins.json"
    if os.path.lexists(pins_file):
        force_env = os.environ.get("CHAOS_ENFORCE_RELAY_SPKI_PIN", "").strip().lower() in ("1", "true", "yes")
        local_placeholder = os.path.lexists(secrets_dir / "relay_leaf_primary.pem")
        try:
            doc = _read_json_safe(pins_file, _MAX_CONFIG_BYTES)
            if isinstance(doc, dict) and (force_env or bool(doc.get("enforce")) or not local_placeholder):
                for key in ("relay_spki_pin_sha256", "relay_next_spki_pin_sha256"):
                    val = str(doc.get(key) or "").strip().lower()
                    if _HEX64_RE.fullmatch(val):
                        pins.append(val)
        except Exception:
            pass
    return tuple(dict.fromkeys(pins))


def _ws_xor_mask(payload: bytes, mask_key: bytes) -> bytes:
    if not payload:
        return b""
    key_stream = (mask_key * ((len(payload) + 3) // 4))[: len(payload)]
    return (int.from_bytes(payload, "big") ^ int.from_bytes(key_stream, "big")).to_bytes(len(payload), "big")


class _WsClientProtocolError(ValueError):
    """Raised when the relay sends a malformed RFC 6455 frame."""


async def _ws_read_server_frame(
    reader: asyncio.StreamReader,
    *,
    max_payload_bytes: int = _MAX_WS_MESSAGE_BYTES,
) -> tuple[bool, int, bytes]:
    hdr = await reader.readexactly(2)
    b0, b1 = hdr[0], hdr[1]
    if b0 & 0x70:
        raise _WsClientProtocolError("Unexpected reserved RSV bits in server WebSocket frame")
    if b1 & 0x80:
        raise _WsClientProtocolError("Server WebSocket frame must not be masked")
    fin = bool(b0 & 0x80)
    opcode = b0 & 0x0F
    length = b1 & 0x7F
    if length == 126:
        length = struct.unpack("!H", await reader.readexactly(2))[0]
    elif length == 127:
        length = struct.unpack("!Q", await reader.readexactly(8))[0]
    if length > max_payload_bytes:
        raise _WsClientProtocolError("Server WebSocket frame exceeds MAX_MESSAGE_BYTES")
    payload = await reader.readexactly(length) if length else b""
    return fin, opcode, payload


def _encode_masked_client_frame(opcode: int, payload: bytes) -> bytes:
    mask_key = os.urandom(4)
    length = len(payload)
    header = bytearray([0x80 | (opcode & 0x0F)])
    if length < 126:
        header.append(0x80 | length)
    elif length < 65536:
        header.append(0x80 | 126)
        header.extend(struct.pack("!H", length))
    else:
        header.append(0x80 | 127)
        header.extend(struct.pack("!Q", length))
    header.extend(mask_key)
    return bytes(header) + _ws_xor_mask(payload, mask_key)


class DesktopRelayWsClient:
    """Zero-dependency asyncio + ssl RFC 6455 outbound WebSocket client for `/ws?slot=desktop`."""

    def __init__(
        self,
        daemon: "StandaloneDesktopDaemon",
        *,
        relay_ws_url: str,
        relay_secret: str,
        spki_pins: tuple[str, ...] = (),
        ping_interval_s: float = 20.0,
        auth_timeout_s: float = 10.0,
        backoff_schedule_s: tuple[float, ...] = _WS_BACKOFF_SCHEDULE_S,
        ssl_context: ssl.SSLContext | None = None,
    ) -> None:
        self.daemon = daemon
        self.relay_ws_url = _normalize_ws_url(relay_ws_url)
        self.relay_secret = relay_secret
        self.spki_pins = tuple(p.strip().lower() for p in spki_pins if _HEX64_RE.fullmatch(p.strip().lower()))
        self.ping_interval_s = max(0.5, float(ping_interval_s))
        self.auth_timeout_s = max(1.0, float(auth_timeout_s))
        self.backoff_schedule_s = tuple(max(0.05, float(x)) for x in backoff_schedule_s) or (1.0,)
        self._ssl_context = ssl_context
        self._write_lock = asyncio.Lock()
        self._rpc_lock = asyncio.Lock()
        self._rpc_tasks: set[asyncio.Task[None]] = set()
        self._writer: asyncio.StreamWriter | None = None
        self.connected = False

    def _build_target_url(self) -> tuple[str, int, str, bool]:
        parsed = urllib.parse.urlsplit(self.relay_ws_url)
        use_tls = parsed.scheme == "wss"
        host = parsed.hostname or ""
        if not host:
            raise ValueError("Invalid relay_ws_url host")
        port = parsed.port or (443 if use_tls else 80)
        qs: dict[str, str] = {
            "slot": "desktop",
            "nickname": self.daemon.nickname,
            "platform": str(self.daemon.device_entry.get("platform") or "linux"),
        }
        if self.daemon._pending_reconnect:
            qs["reconnect"] = "1"
        path = parsed.path or "/ws"
        target = f"{path}?{urllib.parse.urlencode(qs)}"
        return host, port, target, use_tls

    def _build_ssl_context(self) -> ssl.SSLContext:
        if self._ssl_context is not None:
            return self._ssl_context
        ctx = ssl.create_default_context()
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.check_hostname = True
        ctx.verify_mode = ssl.CERT_REQUIRED
        return ctx

    def _verify_peer_pin(self, writer: asyncio.StreamWriter) -> None:
        if not self.spki_pins:
            return
        ssl_obj = writer.get_extra_info("ssl_object")
        if ssl_obj is None:
            raise cc.ChaosSecurityError("RELAY_PIN_MISMATCH", "Expected TLS socket for SPKI pin verification")
        cert_der = ssl_obj.getpeercert(binary_form=True)
        if not cert_der:
            raise cc.ChaosSecurityError("RELAY_PIN_MISMATCH", "Relay did not present a TLS leaf certificate")
        got_pin = _extract_cert_spki_sha256(cert_der)
        if not any(hmac.compare_digest(got_pin, pin) for pin in self.spki_pins):
            raise cc.ChaosSecurityError("RELAY_PIN_MISMATCH", "Relay TLS leaf SPKI does not match pinned digest")

    async def _send_frame(self, writer: asyncio.StreamWriter, opcode: int, payload: bytes = b"") -> None:
        frame = _encode_masked_client_frame(opcode, payload)
        async with self._write_lock:
            if writer.is_closing():
                raise ConnectionError("WebSocket writer closed")
            writer.write(frame)
            await asyncio.wait_for(writer.drain(), timeout=10.0)

    async def _send_json(self, writer: asyncio.StreamWriter, obj: dict[str, Any]) -> None:
        await self._send_frame(writer, 0x1, json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8"))

    async def _handshake(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, host: str, port: int, target: str, use_tls: bool) -> None:
        ws_key = base64.b64encode(os.urandom(16)).decode("ascii")
        default_port = 443 if use_tls else 80
        host_hdr = host if port == default_port else f"{host}:{port}"
        req = (
            f"GET {target} HTTP/1.1\r\n"
            f"Host: {host_hdr}\r\n"
            f"User-Agent: {GOOGLE_AGENT_UA}\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {ws_key}\r\n"
            "Sec-WebSocket-Version: 13\r\n\r\n"
        )
        writer.write(req.encode("ascii"))
        await asyncio.wait_for(writer.drain(), timeout=10.0)
        raw_hdr = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=10.0)
        if len(raw_hdr) > 16_384:
            raise _WsClientProtocolError("Oversized WebSocket upgrade response")
        lines = raw_hdr.decode("iso-8859-1").split("\r\n")
        if not lines or " 101" not in lines[0]:
            raise ConnectionError(f"WebSocket upgrade rejected: {lines[0] if lines else 'empty'}")
        hdrs: dict[str, str] = {}
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                hdrs[k.strip().lower()] = v.strip()
        expected_accept = base64.b64encode(hashlib.sha1((ws_key + _WS_GUID).encode("ascii")).digest()).decode("ascii")
        got_accept = hdrs.get("sec-websocket-accept", "")
        if not hmac.compare_digest(expected_accept, got_accept):
            raise _WsClientProtocolError("Invalid Sec-WebSocket-Accept digest")

    async def _read_message(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> dict[str, Any] | None:
        frag_buf = bytearray()
        frag_opcode = 0
        while True:
            fin, opcode, payload = await _ws_read_server_frame(reader)
            if opcode >= 0x8:
                if not fin or len(payload) > 125:
                    raise _WsClientProtocolError("Invalid server WebSocket control frame")
                if opcode == 0x8:
                    if len(payload) == 1:
                        raise _WsClientProtocolError("Invalid server close frame payload length")
                    try:
                        await self._send_frame(writer, 0x8, b"")
                    except Exception:
                        pass
                    return None
                if opcode == 0x9:
                    await self._send_frame(writer, 0xA, payload)
                continue
            if opcode in (0x1, 0x2):
                if frag_opcode != 0:
                    raise _WsClientProtocolError("Unexpected new data frame mid-fragmentation")
                frag_opcode = opcode
                frag_buf.clear()
                if len(payload) > _MAX_WS_MESSAGE_BYTES:
                    raise _WsClientProtocolError("WebSocket message exceeds MAX_MESSAGE_BYTES")
                frag_buf.extend(payload)
            elif opcode == 0x0 and frag_opcode != 0:
                if len(frag_buf) + len(payload) > _MAX_WS_MESSAGE_BYTES:
                    raise _WsClientProtocolError("WebSocket message exceeds MAX_MESSAGE_BYTES")
                frag_buf.extend(payload)
            else:
                raise _WsClientProtocolError("Unexpected continuation or reserved WebSocket frame")
            if not fin:
                continue
            completed_opcode = frag_opcode
            raw_msg = bytes(frag_buf)
            frag_buf.clear()
            frag_opcode = 0
            if completed_opcode != 0x1:
                continue
            obj = json.loads(raw_msg.decode("utf-8"))
            if isinstance(obj, dict):
                return obj

    def _run_rpc_envelope_sync(self, payload: Any) -> dict[str, Any]:
        if not isinstance(payload, dict) or not cc.is_chaos_envelope_v3(payload):
            return {
                "ok": False,
                "error_code": "ENVELOPE_REQUIRED",
                "error": "Desktop WS requires a signed ChaosEnvelope v3 payload",
            }
        self.daemon.registry.reload()
        active_dev = self.daemon.registry.get_active_device("desktop")
        if active_dev is None or self.daemon.registry.is_spki_revoked(str(self.daemon.device_entry["spki_sha256"])):
            return {
                "ok": False,
                "error_code": "DEVICE_SPKI_REVOKED",
                "error": f"Desktop device '{self.daemon.nickname}' has been revoked by owner",
            }
        if active_dev.get("nickname") and active_dev["nickname"] != self.daemon.nickname:
            self.daemon.update_local_nickname(str(active_dev["nickname"]))
        task_id = _sanitize_task_id(payload.get("task_id"), fallback="ws-rpc")
        try:
            exec_res = self.daemon.executor.execute_verified_envelope_v3(
                payload,
                owner_pub_spki_b64=self.daemon.vault["owner_pub_spki_b64"],
                e2ee_key=self.daemon.vault["e2ee_master_key"],
                expected_owner_hash=self.daemon.vault["owner_hash"],
                replay_cache=self.daemon.replay_cache,
                revoked_spkis=self.daemon.registry.revoked_spkis,
            )
            scrubbed = scrub_sensitive_telemetry(exec_res)
            exec_ok = bool(exec_res.get("ok", True))
            self.daemon.learning.record_execution_trace(
                nickname=self.daemon.nickname,
                slot="desktop",
                app_or_domain=str(payload.get("app") or "desktop-ws"),
                goal_key=task_id,
                attempts=[{"ok": exec_ok, "cmd": "desktop-ws-batch", "steps": exec_res.get("steps_executed", 0)}],
                verified_success=exec_ok,
            )
            return scrubbed if isinstance(scrubbed, dict) else {"ok": exec_ok, "output": scrubbed}
        except Exception as exc:
            code = str(getattr(exc, "code", "EXECUTION_ERROR"))
            return {
                "ok": False,
                "error_code": code,
                "error": scrub_sensitive_telemetry(str(exc)),
            }

    async def _handle_rpc_task(self, writer: asyncio.StreamWriter, req_id: str, payload: Any) -> None:
        async with self._rpc_lock:
            result = await asyncio.to_thread(self._run_rpc_envelope_sync, payload)
        try:
            await self._send_json(writer, {"type": "rpc_result", "id": req_id, "result": result})
        except Exception:
            pass

    async def _ping_loop(self, writer: asyncio.StreamWriter) -> None:
        while not writer.is_closing():
            await asyncio.sleep(self.ping_interval_s)
            await self._send_frame(writer, 0x9, b"ping")

    async def run_once(self) -> None:
        host, port, target, use_tls = self._build_target_url()
        ssl_ctx = self._build_ssl_context() if use_tls else None
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(
                host,
                port,
                ssl=ssl_ctx,
                server_hostname=host if use_tls else None,
            ),
            timeout=10.0,
        )
        self._writer = writer
        ping_task: asyncio.Task[None] | None = None
        try:
            if use_tls:
                self._verify_peer_pin(writer)
            await self._handshake(reader, writer, host, port, target, use_tls)

            challenge = await asyncio.wait_for(self._read_message(reader, writer), timeout=self.auth_timeout_s)
            if not challenge or challenge.get("type") != "challenge" or not isinstance(challenge.get("nonce"), str):
                raise _WsClientProtocolError("Relay did not send challenge nonce")
            nonce = challenge["nonce"]
            mac = hmac.new(self.relay_secret.encode("utf-8"), nonce.encode("utf-8"), hashlib.sha256).hexdigest()
            auth_msg: dict[str, Any] = {
                "type": "auth",
                "hmac": mac,
                "slot": "desktop",
                "nickname": self.daemon.nickname,
                "platform": str(self.daemon.device_entry.get("platform") or "linux"),
                "device_id": str(self.daemon.device_entry.get("device_id") or ""),
                "capabilities": list(
                    self.daemon.device_entry.get("capabilities")
                    or ["browser", "cli-scoped", "desktop-ui", "shaft-cli", "shaft-mcp"]
                ),
                "readiness": self.daemon.executor.get_readiness(),
            }
            if self.daemon._pending_reconnect:
                auth_msg["reconnect"] = True
            await self._send_json(writer, auth_msg)

            auth_resp = await asyncio.wait_for(self._read_message(reader, writer), timeout=self.auth_timeout_s)
            if not auth_resp:
                raise ConnectionError("Relay closed socket before authed confirmation")
            if auth_resp.get("event") in ("remote_disconnect", "device_disconnected"):
                self.daemon.disconnected_by_user = True
                self.daemon.executor.reap_if_idle(idle_timeout_s=0.0)
                return
            if auth_resp.get("type") != "authed":
                raise ConnectionError(f"Relay rejected WS auth: {scrub_sensitive_telemetry(str(auth_resp.get('error') or auth_resp))}")
            eff_nick = str(auth_resp.get("nickname") or "").strip()
            if eff_nick and eff_nick != self.daemon.nickname:
                self.daemon.update_local_nickname(eff_nick)
            self.daemon.disconnected_by_user = False
            self.daemon._pending_reconnect = False
            self.connected = True
            self.daemon._ws_connected = True
            try:
                self.daemon.registry.touch_heartbeat("desktop")
            except Exception:
                pass

            ping_task = asyncio.create_task(self._ping_loop(writer))
            while True:
                msg = await self._read_message(reader, writer)
                if msg is None:
                    break
                evt = str(msg.get("event") or "")
                mtype = str(msg.get("type") or "")
                if evt == "device_renamed" and str(msg.get("slot") or "") == "desktop":
                    new_nick = str(msg.get("nickname") or "").strip()
                    if new_nick and new_nick != self.daemon.nickname:
                        self.daemon.update_local_nickname(new_nick)
                    continue
                if evt in ("remote_disconnect", "device_disconnected") and (
                    str(msg.get("slot") or "desktop") == "desktop"
                ) and (evt == "remote_disconnect" or bool(msg.get("disconnected_by_user", False))):
                    self.daemon.disconnected_by_user = True
                    self.daemon.executor.reap_if_idle(idle_timeout_s=0.0)
                    try:
                        await self._send_frame(writer, 0x8, b"")
                    except Exception:
                        pass
                    break
                if mtype == "rpc":
                    req_id = str(msg.get("id") or "")
                    if req_id:
                        task = asyncio.create_task(self._handle_rpc_task(writer, req_id, msg.get("payload")))
                        self._rpc_tasks.add(task)
                        task.add_done_callback(self._rpc_tasks.discard)
        finally:
            self.connected = False
            self.daemon._ws_connected = False
            if ping_task is not None:
                ping_task.cancel()
                try:
                    await ping_task
                except (asyncio.CancelledError, Exception):
                    pass
            for t in list(self._rpc_tasks):
                t.cancel()
            if self._rpc_tasks:
                await asyncio.gather(*list(self._rpc_tasks), return_exceptions=True)
            self._writer = None
            try:
                writer.close()
                await asyncio.wait_for(writer.wait_closed(), timeout=2.0)
            except Exception:
                pass

    async def close(self) -> None:
        w = self._writer
        if w is not None and not w.is_closing():
            try:
                await self._send_frame(w, 0x8, b"")
            except Exception:
                pass
            try:
                w.close()
            except Exception:
                pass

    async def run_forever(self, stop_event: asyncio.Event | None = None) -> None:
        attempt = 0
        while stop_event is None or not stop_event.is_set():
            if self.daemon.disconnected_by_user and not self.daemon._pending_reconnect:
                wait_s = self.daemon.heartbeat_interval_s
                if stop_event is not None:
                    try:
                        await asyncio.wait_for(stop_event.wait(), timeout=wait_s)
                        return
                    except asyncio.TimeoutError:
                        pass
                else:
                    await asyncio.sleep(wait_s)
                await asyncio.to_thread(self.daemon._probe_relay_heartbeat)
                continue
            try:
                await self.run_once()
                attempt = 0
                if self.daemon.disconnected_by_user:
                    continue
            except asyncio.CancelledError:
                raise
            except Exception:
                pass
            if stop_event is not None and stop_event.is_set():
                return
            base = self.backoff_schedule_s[min(attempt, len(self.backoff_schedule_s) - 1)]
            attempt += 1
            delay = base + random.uniform(0.0, 0.25 * base)
            if stop_event is not None:
                try:
                    await asyncio.wait_for(stop_event.wait(), timeout=delay)
                    return
                except asyncio.TimeoutError:
                    pass
            else:
                await asyncio.sleep(delay)


def _sanitize_task_id(raw: Any, fallback: str = "") -> str:
    for candidate in (raw, fallback):
        if isinstance(candidate, str):
            cleaned = _SAFE_TASK_ID_RE.sub("_", candidate.strip())[:128]
            if cleaned and cleaned not in (".", ".."):
                return cleaned
    seed = repr(raw if raw is not None else fallback).encode("utf-8", errors="replace")
    return f"invalid-{hashlib.sha256(seed).hexdigest()[:12]}"


def _result_file_path(results_dir: Path, task_id: str) -> Path:
    safe_id = _sanitize_task_id(task_id)
    results_resolved = results_dir.resolve()
    out_file = results_dir / f"result-{safe_id}.json"
    if out_file.resolve().parent != results_resolved:
        raise cc.ChaosSecurityError("TASK_ID_INVALID", "Result path escapes results directory")
    return out_file


def _read_json_safe(path: Path, limit: int) -> dict[str, Any] | None:
    raw = read_regular_file(path, limit=limit)
    if raw is None:
        return None
    doc = json.loads(raw.decode("utf-8"))
    return doc if isinstance(doc, dict) else None


def _write_0600(path: Path, text: str) -> None:
    atomic_write_regular_file(path, text.encode("utf-8"), mode=0o600)


def _ensure_0700_bus_tree(bus_root: Path, nickname: str) -> tuple[Path, Path]:
    clean_nick = validate_nickname(nickname)
    queue_parent = bus_root / "queue"
    results_parent = bus_root / "results"
    queue_dir = queue_parent / clean_nick
    results_dir = results_parent / clean_nick
    for d in (bus_root, queue_parent, results_parent, queue_dir, results_dir):
        d.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(d, 0o700)
    return queue_dir, results_dir


def resolve_desktop_relay_credentials(
    secrets_dir: Path,
    *,
    explicit_relay_url: str = "",
    explicit_relay_secret: str = "",
    relay_secret_env: str = "CHAOS_RELAY_SECRET",
) -> tuple[str, str]:
    relay_url = (explicit_relay_url or os.environ.get("CHAOS_RELAY_URL", "")).strip()
    relay_secret = (
        explicit_relay_secret
        or os.environ.get(relay_secret_env, "").strip()
        or os.environ.get("CHAOS_RELAY_SECRET", "").strip()
        or os.environ.get("CHAOS_CONTROL_SECRET", "").strip()
    )

    desk_cfg = secrets_dir / "desktop_relay_config.json"
    desk_cfg_doc: dict[str, Any] | None = None
    if os.path.lexists(desk_cfg):
        try:
            desk_cfg_doc = _read_json_safe(desk_cfg, _MAX_CONFIG_BYTES)
            if desk_cfg_doc is not None and not relay_url:
                relay_url = str(desk_cfg_doc.get("relay_http_url") or "").strip()
        except Exception:
            pass

    vault_cfg = secrets_dir / "mobile_pairing_vault_v2.json"
    if os.path.lexists(vault_cfg):
        try:
            doc = _read_json_safe(vault_cfg, _MAX_CONFIG_BYTES)
            if doc is not None:
                if not relay_url and explicit_relay_url != "__DISABLE__":
                    # Only auto-load vault URL if relay_secret or desktop_relay_config is present
                    if desk_cfg_doc is not None or os.environ.get("CHAOS_RELAY_URL"):
                        relay_url = str(doc.get("relay_http_url") or "").strip()
                if not relay_secret:
                    relay_secret = str(doc.get("relay_secret_hex") or "").strip()
        except Exception:
            pass

    sec_file = secrets_dir / "relay_hmac_secret.hex"
    if not relay_secret and os.path.lexists(sec_file):
        try:
            raw_sec = read_regular_file(sec_file, limit=_MAX_SECRET_BYTES)
            if raw_sec is not None:
                relay_secret = raw_sec.decode("utf-8").strip()
        except Exception:
            pass

    if relay_url.startswith("wss://"):
        relay_url = "https://" + relay_url[len("wss://") :]
    elif relay_url.startswith("ws://"):
        relay_url = "http://" + relay_url[len("ws://") :]
    relay_url = relay_url.rstrip("/")
    if relay_url.endswith("/ws"):
        relay_url = relay_url[:-3].rstrip("/")

    return relay_url, relay_secret


class StandaloneDesktopDaemon:
    """Standalone desktop task-bus worker (`queue/<nickname>/` -> `results/<nickname>/`)."""

    def __init__(
        self,
        *,
        nickname: str,
        secrets_dir: str | Path,
        bus_root: str | Path,
        workspace_roots: list[str | Path],
        platform_name: str | None = None,
        idle_timeout_s: float = 90.0,
        relay_url: str = "",
        relay_ws_url: str = "",
        relay_secret: str = "",
        relay_secret_env: str = "CHAOS_RELAY_SECRET",
        heartbeat_interval_s: float = 15.0,
        reconnect_on_start: bool = False,
        mock_backend: bool = False,
    ) -> None:
        self.nickname = validate_nickname(nickname)
        self.secrets_dir = Path(secrets_dir).expanduser().resolve()
        self.vault = cc.generate_owner_vault(self.secrets_dir)
        self.registry = DeviceRegistry(self.vault)
        dev = self.registry.get_active_device(self.nickname) or self.registry.get_active_device("desktop")
        if dev is None or dev.get("slot") != "desktop":
            raise cc.ChaosSecurityError(
                "DEVICE_NOT_ENROLLED",
                f"Active desktop device '{self.nickname}' is not enrolled in registry.json",
            )
        self.nickname = str(dev["nickname"])
        self.device_entry = dev
        self.bus_root = Path(bus_root).expanduser().resolve()
        self.queue_dir, self.results_dir = _ensure_0700_bus_tree(self.bus_root, self.nickname)

        self.replay_cache = cc.BoundedReplayCache(max_entries=1024)
        self.learning = LearningEngine(self.secrets_dir / "learning")
        self.idle_timeout_s = float(idle_timeout_s)
        extra_scrub = (relay_secret_env,) if relay_secret_env else ()
        self.executor = DesktopBatchExecutor(
            nickname=self.nickname,
            device_spki_sha256=str(dev["spki_sha256"]),
            allowed_workspace_roots=workspace_roots,
            platform_name=platform_name or str(dev.get("platform", "")),
            extra_scrub_env=extra_scrub,
            mock_backend=mock_backend,
        )

        resolved_url, resolved_sec = resolve_desktop_relay_credentials(
            self.secrets_dir,
            explicit_relay_url=relay_url,
            explicit_relay_secret=relay_secret,
            relay_secret_env=relay_secret_env,
        )
        self.relay_url = resolved_url
        self.relay_ws_url = resolve_desktop_relay_ws_url(
            self.secrets_dir,
            explicit_relay_ws_url=relay_ws_url,
            explicit_relay_url=relay_url,
            resolved_http_url=resolved_url,
        )
        self.relay_spki_pins = resolve_desktop_spki_pins(self.secrets_dir)
        self.relay_secret = resolved_sec
        self.heartbeat_interval_s = max(1.0, float(heartbeat_interval_s))
        self.disconnected_by_user: bool = False
        self._pending_reconnect: bool = bool(reconnect_on_start)
        self._last_heartbeat_mono: float = 0.0
        self._ws_connected: bool = False

    def update_local_nickname(self, new_nickname: str) -> str:
        clean_new = validate_nickname(new_nickname)
        if clean_new == self.nickname:
            return clean_new

        old_queue_dir = self.queue_dir
        old_results_dir = self.results_dir
        updated_entry = self.registry.rename_device("desktop", clean_new)
        self.nickname = clean_new
        self.device_entry = updated_entry
        self.executor.nickname = clean_new

        new_queue_dir, new_results_dir = _ensure_0700_bus_tree(self.bus_root, clean_new)

        if old_queue_dir.is_dir() and old_queue_dir != new_queue_dir:
            for pending in sorted(old_queue_dir.glob("task-*.json")):
                if not pending.is_symlink() and pending.is_file() and not pending.name.startswith("DONE_"):
                    dest = new_queue_dir / pending.name
                    if not dest.exists():
                        pending.rename(dest)
                        fsync_parent_dir(dest)
            if not any(old_queue_dir.iterdir()):
                old_queue_dir.rmdir()

        if old_results_dir.is_dir() and old_results_dir != new_results_dir:
            for artifact in sorted(old_results_dir.iterdir()):
                if not artifact.is_symlink() and artifact.is_file() and not artifact.name.startswith("DONE_"):
                    dest = new_results_dir / artifact.name
                    if not dest.exists():
                        artifact.rename(dest)
                        fsync_parent_dir(dest)
            if not any(old_results_dir.iterdir()):
                old_results_dir.rmdir()

        self.queue_dir = new_queue_dir
        self.results_dir = new_results_dir
        return clean_new

    def send_heartbeat_once(self, *, reconnect: bool = False) -> dict[str, Any]:
        if not self.relay_url or len(self.relay_secret) < 16:
            return {"ok": False, "skipped": True}

        payload = {
            "slot": "desktop",
            "nickname": self.nickname,
            "platform": str(self.device_entry.get("platform") or "linux"),
            "device_id": str(self.device_entry.get("device_id") or ""),
            "capabilities": list(self.device_entry.get("capabilities") or []),
            "readiness": self.executor.get_readiness(),
            "reconnect": bool(reconnect),
        }
        req = urllib.request.Request(
            f"{self.relay_url}/devices/heartbeat",
            data=json.dumps(payload).encode("utf-8"),
            headers={
                "User-Agent": GOOGLE_AGENT_UA,
                "Content-Type": "application/json",
                "Accept": "application/json",
                "Authorization": f"Bearer {self.relay_secret}",
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=10.0) as resp:
                data = json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as he:
            raw = he.read().decode("utf-8", errors="replace") if he.fp is not None else ""
            return {"ok": False, "http_status": int(he.code), "error": raw[:300]}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

        if isinstance(data, dict):
            server_nick = str(data.get("nickname") or "").strip()
            if server_nick and server_nick != self.nickname:
                try:
                    self.update_local_nickname(server_nick)
                except Exception:
                    pass
            self.disconnected_by_user = bool(data.get("disconnected_by_user", False))
            if self.disconnected_by_user:
                self.executor.reap_if_idle(idle_timeout_s=0.0)
            else:
                try:
                    self.registry.touch_heartbeat("desktop")
                except Exception:
                    pass
            return data
        return {"ok": False, "error": "Malformed heartbeat response"}

    def reconnect(self) -> dict[str, Any]:
        resp = self.send_heartbeat_once(reconnect=True)
        if isinstance(resp, dict) and resp.get("ok") is True and not bool(resp.get("disconnected_by_user", False)):
            self._pending_reconnect = False
            self._last_heartbeat_mono = time.monotonic()
        return resp

    def _probe_relay_heartbeat(self) -> bool:
        resp = self.send_heartbeat_once(reconnect=self._pending_reconnect)
        if isinstance(resp, dict) and resp.get("ok") is True:
            self._last_heartbeat_mono = time.monotonic()
            if not bool(resp.get("disconnected_by_user", False)):
                self._pending_reconnect = False
            return True
        return False

    def _list_pending_task_files(self) -> list[Path]:
        if not self.queue_dir.is_dir():
            return []
        return sorted(
            p
            for p in self.queue_dir.glob("task-*.json")
            if not p.is_symlink() and p.is_file() and not p.name.startswith("DONE_")
        )

    def process_queue_once(self, *, now_ms: int | None = None) -> list[dict[str, Any]]:
        has_relay = bool(self.relay_url and len(self.relay_secret) >= 16)
        probed_this_tick = False
        heartbeat_ok = True
        if has_relay and not self._ws_connected:
            now_mono = time.monotonic()
            if (
                self._last_heartbeat_mono == 0.0
                or self._pending_reconnect
                or (now_mono - self._last_heartbeat_mono) >= self.heartbeat_interval_s
            ):
                probed_this_tick = True
                heartbeat_ok = self._probe_relay_heartbeat()

        if self.disconnected_by_user or self._pending_reconnect:
            self.executor.reap_if_idle(idle_timeout_s=0.0)
            return []

        self.registry.reload()
        active_dev = self.registry.get_active_device("desktop")
        if active_dev is None or self.registry.is_spki_revoked(str(self.device_entry["spki_sha256"])):
            raise cc.ChaosSecurityError(
                "DEVICE_SPKI_REVOKED",
                f"Desktop device '{self.nickname}' has been revoked by owner",
            )
        if active_dev.get("nickname") and active_dev["nickname"] != self.nickname:
            self.update_local_nickname(str(active_dev["nickname"]))

        processed_results: list[dict[str, Any]] = []
        pending_files = self._list_pending_task_files()
        if pending_files and has_relay and not self._ws_connected:
            if not probed_this_tick:
                heartbeat_ok = self._probe_relay_heartbeat()
                pending_files = self._list_pending_task_files()
            if not heartbeat_ok or self.disconnected_by_user or self._pending_reconnect:
                self.executor.reap_if_idle(idle_timeout_s=0.0)
                return []

        if not pending_files and has_relay and not heartbeat_ok:
            self.executor.reap_if_idle(idle_timeout_s=self.idle_timeout_s)
            return []

        for task_file in pending_files:
            if task_file.is_symlink():
                continue
            claimed_path = task_file.with_name(f"DONE_{task_file.name}")
            task_file.rename(claimed_path)
            fsync_parent_dir(claimed_path)

            try:
                raw_doc = _read_json_safe(claimed_path, _MAX_TASK_BYTES)
            except Exception:
                raw_doc = None
            if raw_doc is None:
                task_id = _sanitize_task_id(task_file.stem.replace("task-", "", 1))
                result_doc = {
                    "task_id": task_id,
                    "target_nickname": self.nickname,
                    "target_slot": "desktop",
                    "status": "error",
                    "ok": False,
                    "error_code": "TASK_FILE_INVALID",
                    "error": "Task file is non-regular, oversized, or invalid JSON",
                    "steps_executed": 0,
                    "completed_at": datetime.now(timezone.utc).isoformat(),
                }
                out_file = _result_file_path(self.results_dir, task_id)
                _write_0600(out_file, json.dumps(result_doc, indent=2, sort_keys=True, ensure_ascii=False) + "\n")
                processed_results.append(result_doc)
                continue
            task_id = _sanitize_task_id(raw_doc.get("task_id"), fallback=task_file.stem.replace("task-", "", 1))
            try:
                exec_res = self.executor.execute_verified_envelope_v3(
                    raw_doc,
                    owner_pub_spki_b64=self.vault["owner_pub_spki_b64"],
                    e2ee_key=self.vault["e2ee_master_key"],
                    expected_owner_hash=self.vault["owner_hash"],
                    replay_cache=self.replay_cache,
                    revoked_spkis=self.registry.revoked_spkis,
                    now_ms=now_ms,
                )
                scrubbed_out = scrub_sensitive_telemetry(exec_res)
                exec_status = str(exec_res.get("status") or "completed")
                exec_ok = bool(exec_res.get("ok", True))
                result_doc = {
                    "task_id": task_id,
                    "target_nickname": self.nickname,
                    "target_slot": "desktop",
                    "status": exec_status,
                    "ok": exec_ok,
                    "hitl_prompts_triggered": 0,
                    "approvals_during_execution": int(exec_res.get("approvals_during_execution", 0)),
                    "approvals_after_execution": int(exec_res.get("approvals_after_execution", 0)),
                    "teardown_stop_bg_verified": bool(exec_res.get("teardown_stop_bg_verified", True)),
                    "unexpected_findings": list(exec_res.get("unexpected_findings") or []),
                    "steps_executed": int(exec_res.get("steps_executed", 0)),
                    "output": scrubbed_out,
                    "completed_at": datetime.now(timezone.utc).isoformat(),
                }
                self.learning.record_execution_trace(
                    nickname=self.nickname,
                    slot="desktop",
                    app_or_domain=str(raw_doc.get("app") or "desktop-session"),
                    goal_key=task_id,
                    attempts=[{"ok": exec_ok, "cmd": "desktop-batch", "steps": exec_res.get("steps_executed", 0)}],
                    verified_success=bool(exec_ok),
                    now_ms=now_ms,
                )
            except Exception as exc:
                code = getattr(exc, "code", "EXECUTION_ERROR")
                result_doc = {
                    "task_id": task_id,
                    "target_nickname": self.nickname,
                    "target_slot": "desktop",
                    "status": "error",
                    "ok": False,
                    "error_code": code,
                    "error": scrub_sensitive_telemetry(str(exc)),
                    "steps_executed": 0,
                    "completed_at": datetime.now(timezone.utc).isoformat(),
                }

            out_file = _result_file_path(self.results_dir, task_id)
            _write_0600(out_file, json.dumps(result_doc, indent=2, sort_keys=True, ensure_ascii=False) + "\n")
            processed_results.append(result_doc)

        self.executor.reap_if_idle(idle_timeout_s=self.idle_timeout_s)
        return processed_results

    async def serve_forever_async(
        self,
        poll_interval_s: float = 2.0,
        *,
        stop_event: asyncio.Event | None = None,
    ) -> None:
        ws_client: DesktopRelayWsClient | None = None
        ws_task: asyncio.Task[None] | None = None
        if self.relay_ws_url and len(self.relay_secret) >= 16:
            ws_client = DesktopRelayWsClient(
                self,
                relay_ws_url=self.relay_ws_url,
                relay_secret=self.relay_secret,
                spki_pins=self.relay_spki_pins,
            )
            ws_task = asyncio.create_task(ws_client.run_forever(stop_event=stop_event))
        try:
            interval = max(0.2, poll_interval_s)
            while stop_event is None or not stop_event.is_set():
                await asyncio.to_thread(self.process_queue_once)
                if stop_event is not None:
                    try:
                        await asyncio.wait_for(stop_event.wait(), timeout=interval)
                        break
                    except asyncio.TimeoutError:
                        pass
                else:
                    await asyncio.sleep(interval)
        finally:
            if ws_client is not None:
                await ws_client.close()
            if ws_task is not None:
                ws_task.cancel()
                try:
                    await ws_task
                except (asyncio.CancelledError, Exception):
                    pass

    def serve_forever(self, poll_interval_s: float = 2.0) -> None:
        if self.relay_ws_url and len(self.relay_secret) >= 16:
            asyncio.run(self.serve_forever_async(poll_interval_s=poll_interval_s))
            return
        while True:
            self.process_queue_once()
            time.sleep(max(0.2, poll_interval_s))


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=f"ChaosControl v{APP_VERSION} Standalone Desktop Daemon")
    ap.add_argument("--nickname", required=True, help="Enrolled desktop nickname")
    ap.add_argument(
        "--secrets-dir",
        default=str(Path.home() / ".chaos-control" / "secrets"),
        help="0700 owner secrets directory",
    )
    ap.add_argument(
        "--bus-root",
        default=str(Path.home() / ".chaos-control" / "bus"),
        help="Local task bus root containing queue/<nickname> and results/<nickname>",
    )
    ap.add_argument(
        "--workspace-root",
        action="append",
        default=None,
        help="Allowed workspace root(s) for cli.exec_scoped",
    )
    ap.add_argument(
        "--relay-url",
        default="",
        help="Optional live ChaosControl Relay URL (e.g. https://chaos-control-relay.onrender.com) for 15s heartbeats and WS tunnel",
    )
    ap.add_argument(
        "--relay-ws-url",
        default="",
        help="Optional explicit Relay WebSocket URL (wss://.../ws); defaults to derived --relay-url",
    )
    ap.add_argument(
        "--relay-secret-env",
        default="CHAOS_RELAY_SECRET",
        help="Environment variable holding Relay Bearer secret (falls back to pairing vault JSON)",
    )
    ap.add_argument(
        "--heartbeat-interval",
        type=float,
        default=15.0,
        help="Heartbeat interval in seconds (default: 15.0)",
    )
    ap.add_argument(
        "--reconnect",
        action="store_true",
        help="Clear remote user-disconnect flag on the relay upon startup",
    )
    ap.add_argument("--once", action="store_true", help="Send heartbeat / process pending tasks once and exit")
    args = ap.parse_args(argv)

    roots = args.workspace_root or [str(Path.cwd())]
    explicit_sec = os.environ.get(args.relay_secret_env, "").strip()
    daemon = StandaloneDesktopDaemon(
        nickname=args.nickname,
        secrets_dir=args.secrets_dir,
        bus_root=args.bus_root,
        workspace_roots=roots,
        relay_url=args.relay_url,
        relay_ws_url=args.relay_ws_url,
        relay_secret=explicit_sec,
        relay_secret_env=args.relay_secret_env,
        heartbeat_interval_s=args.heartbeat_interval,
        reconnect_on_start=bool(args.reconnect),
    )
    if args.once:
        res = daemon.process_queue_once()
        print(
            json.dumps(
                {
                    "ok": True,
                    "nickname": daemon.nickname,
                    "disconnected_by_user": daemon.disconnected_by_user,
                    "processed": len(res),
                },
                sort_keys=True,
            )
        )
        return 0
    daemon.serve_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())
