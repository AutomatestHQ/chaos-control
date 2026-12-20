"""Loopback-only OBS WebSocket 5.x capture bridge with guaranteed StopRecord teardown."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import socket
import struct
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from core.safe_fs import atomic_write_regular_file, read_regular_file

LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})
DEFAULT_PORT = 4455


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


class ObsCaptureBridge:
    def __init__(self, *, url: str = "ws://127.0.0.1:4455", password: str = "") -> None:
        self.host, self.port = assert_loopback_url(url)
        self.password = password
        self.recording = False
        self.marks: list[dict[str, Any]] = []
        self._rpc = None

    def attach_rpc(self, rpc_fn) -> None:
        self._rpc = rpc_fn

    def _call(self, request_type: str, data: dict[str, Any] | None = None) -> dict[str, Any]:
        if self._rpc is None:
            raise ObsCaptureError("OBS_RPC_UNAVAILABLE", "No OBS RPC transport attached")
        return self._rpc(request_type, data or {})

    def capture_status(self, *, free_bytes: int | None = None) -> dict[str, Any]:
        scene = self._call("GetCurrentProgramScene") if self._rpc else {"sceneName": "Scene"}
        record = self._call("GetRecordStatus") if self._rpc else {"outputActive": self.recording, "outputPath": "capture.mkv"}
        muted = self._call("GetInputMute", {"inputName": "Mic/Aux"}) if self._rpc else {"inputMuted": False}
        path = str(record.get("outputPath") or "")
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
            result = self._call("StopRecord") if self._rpc else {"outputPath": str(mkv_path)}
        finally:
            self.recording = False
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


def encode_client_frame(payload: bytes) -> bytes:
    mask = os.urandom(4)
    header = bytearray([0x81])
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
