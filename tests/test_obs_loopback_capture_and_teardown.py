#!/usr/bin/env python3
"""#121 loopback OBS capture and StopRecord teardown."""

from __future__ import annotations

import importlib.util
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]


def _load():
    spec = importlib.util.spec_from_file_location("obs_capture_bridge", REPO_ROOT / "desktop-agent" / "obs_capture_bridge.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    if str(REPO_ROOT) not in sys.path:
        sys.path.insert(0, str(REPO_ROOT))
    spec.loader.exec_module(mod)
    return mod


obs = _load()


class ObsLoopbackCaptureTests(unittest.TestCase):
    def test_non_loopback_rejected_and_leased_teardown(self) -> None:
        with self.assertRaises(obs.ObsCaptureError):
            obs.assert_loopback_url("ws://8.8.8.8:4455")
        calls = []

        def rpc(request_type, data):
            calls.append(request_type)
            if request_type == "GetCurrentProgramScene":
                return {"sceneName": "Main"}
            if request_type == "GetRecordStatus":
                return {"outputActive": True, "outputPath": "session.mkv"}
            if request_type == "GetInputMute":
                return {"inputMuted": False}
            if request_type == "StopRecord":
                return {"outputPath": "session.mkv"}
            return {"ok": True}

        bridge = obs.ObsCaptureBridge(url="ws://127.0.0.1:4455", password="x")
        bridge.attach_rpc(rpc)
        status = bridge.capture_status(free_bytes=1024)
        self.assertTrue(status["phase0_readonly"])
        self.assertTrue(status["mkv_crash_safe"])
        with tempfile.TemporaryDirectory() as td:
            mkv = Path(td) / "session.mkv"
            edl = Path(td) / "edl.json"
            result = bridge.run_leased_capture(mkv_path=mkv, edl_path=edl, marks=["step-1"])
            self.assertTrue(result["teardown_stop_bg_verified"])
            self.assertTrue(edl.is_file())
            self.assertEqual(edl.stat().st_mode & 0o777, 0o600)
        self.assertIn("StopRecord", calls)
        self.assertFalse(bridge.recording)

    def test_missing_transport_fails_closed(self) -> None:
        bridge = obs.ObsCaptureBridge(url="ws://127.0.0.1:1")
        status = bridge.capture_status()
        self.assertFalse(status["ok"])
        self.assertEqual(status["error_code"], "OBS_UNAVAILABLE")
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(obs.ObsCaptureError):
                bridge.capture_stop(mkv_path=Path(td) / "missing.mkv", edl_path=Path(td) / "edl.json")
            self.assertFalse((Path(td) / "edl.json").exists())

    def test_loopback_client_reads_obs_status(self) -> None:
        import base64
        import hashlib
        import json
        import socket
        import threading

        ready = threading.Event()
        port_box: list[int] = []

        def serve() -> None:
            server = socket.socket()
            server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            server.bind(("127.0.0.1", 0))
            server.listen(1)
            port_box.append(server.getsockname()[1])
            ready.set()
            conn, _addr = server.accept()
            raw = b""
            while b"\r\n\r\n" not in raw:
                raw += conn.recv(4096)
            key = ""
            for line in raw.decode("iso-8859-1").split("\r\n"):
                if line.lower().startswith("sec-websocket-key:"):
                    key = line.split(":", 1)[1].strip()
            accept = base64.b64encode(
                hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode("ascii")).digest()
            ).decode("ascii")
            conn.sendall(
                (
                    "HTTP/1.1 101 Switching Protocols\r\n"
                    "Upgrade: websocket\r\n"
                    "Connection: Upgrade\r\n"
                    f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
                ).encode("ascii")
            )

            def recv_exact(size: int) -> bytes:
                buf = b""
                while len(buf) < size:
                    piece = conn.recv(size - len(buf))
                    if not piece:
                        raise ConnectionError("client closed")
                    buf += piece
                return buf

            def send_json(payload: dict) -> None:
                data = json.dumps(payload).encode("utf-8")
                if len(data) < 126:
                    header = bytes([0x81, len(data)])
                else:
                    header = bytes([0x81, 126]) + len(data).to_bytes(2, "big")
                conn.sendall(header + data)

            def read_json() -> dict:
                header = recv_exact(2)
                length = header[1] & 0x7F
                if length == 126:
                    length = int.from_bytes(recv_exact(2), "big")
                mask = recv_exact(4)
                payload = bytearray(recv_exact(length))
                for index in range(length):
                    payload[index] ^= mask[index % 4]
                return json.loads(payload.decode("utf-8"))

            send_json({"op": 0, "d": {"obsWebSocketVersion": "5.0.0", "rpcVersion": 1}})
            identify = read_json()
            if identify.get("op") != 1:
                conn.close()
                server.close()
                return
            send_json({"op": 2, "d": {"negotiatedRpcVersion": 1}})
            replies = {
                "GetCurrentProgramScene": {"currentProgramSceneName": "Main"},
                "GetRecordStatus": {"outputActive": False, "outputPath": "session.mkv"},
                "GetInputMute": {"inputMuted": True},
            }
            for _ in range(3):
                request = read_json()
                body = request.get("d") or {}
                send_json(
                    {
                        "op": 7,
                        "d": {
                            "requestType": body.get("requestType"),
                            "requestId": body.get("requestId"),
                            "requestStatus": {"result": True, "code": 100},
                            "responseData": replies.get(str(body.get("requestType")), {}),
                        },
                    }
                )
            conn.close()
            server.close()

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        self.assertTrue(ready.wait(2))
        bridge = obs.ObsCaptureBridge(url=f"ws://127.0.0.1:{port_box[0]}")
        status = bridge.capture_status(free_bytes=2048)
        self.assertTrue(status["ok"], status)
        self.assertEqual(status["scene"], "Main")
        self.assertTrue(status["mkv_crash_safe"])
        self.assertTrue(status["audio_muted"])
        thread.join(2)

    def test_pipelined_extended_hello_is_read_from_handshake_leftover(self) -> None:
        import base64
        import hashlib
        import json
        import socket
        import threading

        ready = threading.Event()
        port_box: list[int] = []
        hello = {
            "op": 0,
            "d": {"obsWebSocketVersion": "5.5.0-" + ("x" * 140), "rpcVersion": 1},
        }
        hello_payload = json.dumps(hello).encode("utf-8")
        self.assertGreaterEqual(len(hello_payload), 126)

        def serve() -> None:
            server = socket.socket()
            server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            server.bind(("127.0.0.1", 0))
            server.listen(1)
            port_box.append(server.getsockname()[1])
            ready.set()
            conn, _addr = server.accept()
            raw = b""
            while b"\r\n\r\n" not in raw:
                raw += conn.recv(4096)
            key = ""
            for line in raw.decode("iso-8859-1").split("\r\n"):
                if line.lower().startswith("sec-websocket-key:"):
                    key = line.split(":", 1)[1].strip()
            accept = base64.b64encode(
                hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode("ascii")).digest()
            ).decode("ascii")
            hello_frame = bytes([0x81, 126]) + len(hello_payload).to_bytes(2, "big") + hello_payload
            conn.sendall(
                (
                    "HTTP/1.1 101 Switching Protocols\r\n"
                    "Upgrade: websocket\r\n"
                    "Connection: Upgrade\r\n"
                    f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
                ).encode("ascii")
                + hello_frame
            )

            def recv_exact(size: int) -> bytes:
                buf = b""
                while len(buf) < size:
                    piece = conn.recv(size - len(buf))
                    if not piece:
                        raise ConnectionError("client closed")
                    buf += piece
                return buf

            def send_json(payload: dict) -> None:
                data = json.dumps(payload).encode("utf-8")
                if len(data) < 126:
                    header = bytes([0x81, len(data)])
                else:
                    header = bytes([0x81, 126]) + len(data).to_bytes(2, "big")
                conn.sendall(header + data)

            def read_json() -> dict:
                header = recv_exact(2)
                length = header[1] & 0x7F
                if length == 126:
                    length = int.from_bytes(recv_exact(2), "big")
                mask = recv_exact(4)
                payload = bytearray(recv_exact(length))
                for index in range(length):
                    payload[index] ^= mask[index % 4]
                return json.loads(payload.decode("utf-8"))

            identify = read_json()
            if identify.get("op") != 1:
                conn.close()
                server.close()
                return
            send_json({"op": 2, "d": {"negotiatedRpcVersion": 1}})
            replies = {
                "GetCurrentProgramScene": {"currentProgramSceneName": "Main"},
                "GetRecordStatus": {"outputActive": False, "outputPath": "session.mkv"},
                "GetInputMute": {"inputMuted": True},
            }
            for _ in range(3):
                request = read_json()
                body = request.get("d") or {}
                send_json(
                    {
                        "op": 7,
                        "d": {
                            "requestType": body.get("requestType"),
                            "requestId": body.get("requestId"),
                            "requestStatus": {"result": True, "code": 100},
                            "responseData": replies.get(str(body.get("requestType")), {}),
                        },
                    }
                )
            conn.close()
            server.close()

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        self.assertTrue(ready.wait(2))
        bridge = obs.ObsCaptureBridge(url=f"ws://127.0.0.1:{port_box[0]}")
        status = bridge.capture_status(free_bytes=2048)
        self.assertTrue(status["ok"], status)
        self.assertEqual(status["scene"], "Main")
        thread.join(2)


if __name__ == "__main__":
    unittest.main()
