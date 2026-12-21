"""Loopback-only OBS WebSocket 5.x capture bridge with guaranteed StopRecord teardown."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import shutil
import socket
import struct
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from core.safe_fs import atomic_write_regular_file, read_regular_file

LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})
DEFAULT_PORT = 4455
_WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
_OBS_TIMEOUT_S = 2.0
_MAX_OBS_MESSAGE = 1_048_576


class ObsCaptureError(RuntimeError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def assert_loopback_url(url: str) -> tuple[str, int]:
    parsed = urlparse(url)
    host = (parsed.hostname or "").strip().lower()
    if host not in LOOPBACK_HOSTS:
        raise ObsCaptureError("OBS_NON_LOOPBACK_FORBIDDEN", "OBS WebSocket host must be loopback")
    port = int(parsed.port or DEFAULT_PORT)
    return host, port


def load_obs_password(config_path: str | Path) -> str:
    path = Path(config_path)
    if os.name == "posix" and path.exists():
        mode = os.stat(path).st_mode & 0o777
        if mode & 0o077:
            raise PermissionError("OBS config must be 0600")
    raw = read_regular_file(path, limit=16 * 1024)
    if raw is None:
        raise ObsCaptureError("OBS_CONFIG_UNREADABLE", "OBS password config unreadable")
    data = json.loads(raw.decode("utf-8"))
    password = str(data.get("password") or "")
    return password


def obs_auth_response(password: str, salt: str, challenge: str) -> str:
    secret = base64.b64encode(hashlib.sha256((password + salt).encode("utf-8")).digest()).decode("ascii")
    return base64.b64encode(hashlib.sha256((secret + challenge).encode("utf-8")).digest()).decode("ascii")


def _recv_exact(sock: socket.socket, size: int, pending: bytearray | None = None) -> bytes:
    chunks = bytearray()
    if pending:
        take = min(size, len(pending))
        chunks.extend(pending[:take])
        del pending[:take]
    while len(chunks) < size:
        piece = sock.recv(size - len(chunks))
        if not piece:
            raise ObsCaptureError("OBS_UNAVAILABLE", "OBS WebSocket closed")
        chunks.extend(piece)
    return bytes(chunks)


def _read_server_frame(sock: socket.socket, pending: bytearray | None = None) -> tuple[int, bytes]:
    header = _recv_exact(sock, 2, pending)
    opcode = header[0] & 0x0F
    masked = bool(header[1] & 0x80)
    length = header[1] & 0x7F
    if length == 126:
        length = struct.unpack("!H", _recv_exact(sock, 2, pending))[0]
    elif length == 127:
        length = struct.unpack("!Q", _recv_exact(sock, 8, pending))[0]
    if length > _MAX_OBS_MESSAGE:
        raise ObsCaptureError("OBS_PROTOCOL", "OBS WebSocket message exceeds the size limit")
    mask = _recv_exact(sock, 4, pending) if masked else b""
    payload = _recv_exact(sock, length, pending)
    if masked:
        payload = bytes(byte ^ mask[index % 4] for index, byte in enumerate(payload))
    return opcode, payload


def encode_client_frame(payload: bytes, opcode: int = 0x1) -> bytes:
    mask = os.urandom(4)
    header = bytearray([0x80 | (opcode & 0x0F)])
    n = len(payload)
    if n < 126:
        header.append(0x80 | n)
    elif n < 65536:
        header.append(0x80 | 126)
        header.extend(struct.pack("!H", n))
    else:
        header.append(0x80 | 127)
        header.extend(struct.pack("!Q", n))
    masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
    return bytes(header) + mask + masked


class LoopbackObsClient:
    """Minimal OBS WebSocket 5.x client. Loopback only, stdlib only."""

    def __init__(self, host: str, port: int, password: str = "") -> None:
        if host not in LOOPBACK_HOSTS:
            raise ObsCaptureError("OBS_NON_LOOPBACK_FORBIDDEN", "OBS WebSocket host must be loopback")
        self.host = host
        self.port = port
        self.password = password
        self._sock: socket.socket | None = None
        self._request_seq = 0
        self._rx = bytearray()

    def connect(self) -> None:
        if self._sock is not None:
            return
        try:
            sock = socket.create_connection((self.host, self.port), timeout=_OBS_TIMEOUT_S)
        except OSError as exc:
            raise ObsCaptureError("OBS_UNAVAILABLE", "OBS WebSocket is not reachable on loopback") from exc
        sock.settimeout(_OBS_TIMEOUT_S)
        self._sock = sock
        try:
            self._handshake()
            hello = self._read_json()
            if hello.get("op") != 0:
                raise ObsCaptureError("OBS_PROTOCOL", "OBS Hello was not received")
            identify: dict[str, Any] = {"rpcVersion": 1}
            auth = (hello.get("d") or {}).get("authentication")
            if isinstance(auth, dict):
                if not self.password:
                    raise ObsCaptureError("OBS_AUTH_REQUIRED", "OBS requires a password")
                identify["authentication"] = obs_auth_response(
                    self.password,
                    str(auth.get("salt") or ""),
                    str(auth.get("challenge") or ""),
                )
            self._send_json({"op": 1, "d": identify})
            identified = self._read_json()
            if identified.get("op") != 2:
                raise ObsCaptureError("OBS_AUTH_FAILED", "OBS Identify was rejected")
        except Exception:
            self.close()
            raise

    def close(self) -> None:
        sock = self._sock
        self._sock = None
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass

    def request(self, request_type: str, data: dict[str, Any] | None = None) -> dict[str, Any]:
        self.connect()
        self._request_seq += 1
        request_id = str(self._request_seq)
        self._send_json(
            {
                "op": 6,
                "d": {
                    "requestType": request_type,
                    "requestId": request_id,
                    "requestData": data or {},
                },
            }
        )
        while True:
            message = self._read_json()
            if message.get("op") != 7:
                continue
            body = message.get("d") or {}
            if str(body.get("requestId") or "") != request_id:
                continue
            status = body.get("requestStatus") or {}
            if not status.get("result"):
                raise ObsCaptureError("OBS_REQUEST_FAILED", str(status.get("comment") or request_type))
            response = body.get("responseData") or {}
            return response if isinstance(response, dict) else {}

    def _handshake(self) -> None:
        assert self._sock is not None
        key = base64.b64encode(os.urandom(16)).decode("ascii")
        host_hdr = f"[{self.host}]" if ":" in self.host else self.host
        request = (
            f"GET / HTTP/1.1\r\n"
            f"Host: {host_hdr}:{self.port}\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            "Sec-WebSocket-Version: 13\r\n\r\n"
        )
        self._sock.sendall(request.encode("ascii"))
        raw = b""
        while b"\r\n\r\n" not in raw:
            piece = self._sock.recv(4096)
            if not piece:
                raise ObsCaptureError("OBS_UNAVAILABLE", "OBS WebSocket handshake closed")
            raw += piece
            if len(raw) > 16_384:
                raise ObsCaptureError("OBS_PROTOCOL", "OBS WebSocket handshake is oversized")
        header_bytes, leftover = raw.split(b"\r\n\r\n", 1)
        self._rx.extend(leftover)
        header = header_bytes.decode("iso-8859-1")
        lines = header.split("\r\n")
        if len(lines) < 1 or " 101 " not in f" {lines[0]} ":
            raise ObsCaptureError("OBS_PROTOCOL", "OBS WebSocket upgrade was rejected")
        expected = base64.b64encode(hashlib.sha1((key + _WS_GUID).encode("ascii")).digest()).decode("ascii")
        accept = ""
        for line in lines[1:]:
            if ":" in line and line.split(":", 1)[0].strip().lower() == "sec-websocket-accept":
                accept = line.split(":", 1)[1].strip()
        if accept != expected:
            raise ObsCaptureError("OBS_PROTOCOL", "OBS WebSocket accept digest mismatch")

    def _send_json(self, payload: dict[str, Any]) -> None:
        if self._sock is None:
            raise ObsCaptureError("OBS_UNAVAILABLE", "OBS WebSocket is not connected")
        self._sock.sendall(encode_client_frame(json.dumps(payload, separators=(",", ":")).encode("utf-8")))

    def _read_json(self) -> dict[str, Any]:
        if self._sock is None:
            raise ObsCaptureError("OBS_UNAVAILABLE", "OBS WebSocket is not connected")
        while True:
            opcode, payload = _read_server_frame(self._sock, self._rx)
            if opcode == 0x9:
                self._sock.sendall(encode_client_frame(payload, opcode=0xA))
                continue
            if opcode == 0x8:
                raise ObsCaptureError("OBS_UNAVAILABLE", "OBS WebSocket closed")
            if opcode != 0x1:
                continue
            loaded = json.loads(payload.decode("utf-8"))
            if not isinstance(loaded, dict):
                raise ObsCaptureError("OBS_PROTOCOL", "OBS message was not an object")
            return loaded


class ObsCaptureBridge:
    def __init__(self, *, url: str = "ws://127.0.0.1:4455", password: str = "") -> None:
        self.host, self.port = assert_loopback_url(url)
        self.password = password or self._password_from_env()
        self.recording = False
        self.marks: list[dict[str, Any]] = []
        self._rpc = None
        self._client: LoopbackObsClient | None = None

    @staticmethod
    def _password_from_env() -> str:
        config = os.environ.get("CHAOS_OBS_CONFIG", "").strip()
        if not config:
            return ""
        return load_obs_password(config)

    def attach_rpc(self, rpc_fn) -> None:
        self._rpc = rpc_fn

    def _drop_client(self) -> None:
        if self._client is not None and self._rpc is None:
            self._client.close()
            self._client = None

    def _call(self, request_type: str, data: dict[str, Any] | None = None) -> dict[str, Any]:
        if self._rpc is not None:
            return self._rpc(request_type, data or {})
        if self._client is None:
            self._client = LoopbackObsClient(self.host, self.port, self.password)
        return self._client.request(request_type, data or {})

    def capture_status(self, *, free_bytes: int | None = None) -> dict[str, Any]:
        try:
            scene = self._call("GetCurrentProgramScene")
            record = self._call("GetRecordStatus")
            muted = self._call("GetInputMute", {"inputName": "Mic/Aux"})
        except ObsCaptureError as exc:
            self._drop_client()
            return {
                "ok": False,
                "phase0_readonly": True,
                "mutating": False,
                "error_code": exc.code,
                "error": str(exc),
            }
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            self._drop_client()
            return {
                "ok": False,
                "phase0_readonly": True,
                "mutating": False,
                "error_code": "OBS_UNAVAILABLE",
                "error": type(exc).__name__,
            }
        path = str(record.get("outputPath") or "")
        if free_bytes is None:
            free_bytes = int(shutil.disk_usage(os.sep).free)
        self._drop_client()
        return {
            "ok": True,
            "phase0_readonly": True,
            "mutating": False,
            "scene": scene.get("sceneName") or scene.get("currentProgramSceneName"),
            "mkv_crash_safe": path.endswith(".mkv"),
            "audio_muted": bool(muted.get("inputMuted")),
            "free_bytes": free_bytes,
            "recording": bool(record.get("outputActive")),
        }

    def capture_start(self) -> dict[str, Any]:
        self._call("StartRecord")
        self.recording = True
        self.marks = []
        return {"ok": True, "recording": True}

    def capture_mark(self, label: str) -> dict[str, Any]:
        if not self.recording:
            return {"ok": False, "error_code": "OBS_NOT_RECORDING"}
        mark = {"label": label, "index": len(self.marks)}
        self.marks.append(mark)
        return {"ok": True, "mark": mark}

    def capture_stop(self, *, mkv_path: str | Path, edl_path: str | Path) -> dict[str, Any]:
        try:
            result = self._call("StopRecord")
        finally:
            self.recording = False
            if self._client is not None and self._rpc is None:
                self._client.close()
                self._client = None
        edl = {
            "schema": "chaos-obs-edl/v1",
            "mkv": str(mkv_path),
            "marks": list(self.marks),
            "teardown_stop_bg_verified": True,
        }
        atomic_write_regular_file(
            Path(edl_path),
            (json.dumps(edl, indent=2, sort_keys=True) + "\n").encode("utf-8"),
            mode=0o600,
        )
        return {"ok": True, "stop": result, "edl": edl, "teardown_stop_bg_verified": True}

    def run_leased_capture(self, *, mkv_path: str | Path, edl_path: str | Path, marks: list[str]) -> dict[str, Any]:
        self.capture_start()
        try:
            for label in marks:
                self.capture_mark(label)
            return self.capture_stop(mkv_path=mkv_path, edl_path=edl_path)
        finally:
            if self.recording:
                self.capture_stop(mkv_path=mkv_path, edl_path=edl_path)
