"""PDCA-1 Slice D E2E verification tests (#410 Cross-OS E2EE Bidirectional File Transfer)."""

from __future__ import annotations

import asyncio
import base64
import contextlib
import hashlib
import hmac
import importlib.util
import json
import os
import secrets
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
CORE_DIR = REPO_ROOT / "core"
DESKTOP_DIR = REPO_ROOT / "desktop-agent"
RELAY_DIR = REPO_ROOT / "relay-server"
ANDROID_JAVA_DIR = REPO_ROOT / "android-app" / "src" / "main" / "java" / "org" / "automatest" / "chaoscontrol"

for d in (REPO_ROOT, CORE_DIR, DESKTOP_DIR, RELAY_DIR):
    if str(d) not in sys.path:
        sys.path.insert(0, str(d))

from core import file_transfer_contract as ftc  # noqa: E402
import file_transfer_backend as ftb  # noqa: E402
import chaos_control_relay as relay_mod  # noqa: E402


async def _ws_connect_and_auth(port: int, secret_hex: str, slot: str, nick: str, dev_id: str):
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    key = base64.b64encode(secrets.token_bytes(16)).decode("ascii")
    req = (
        f"GET /ws HTTP/1.1\r\n"
        f"Host: 127.0.0.1:{port}\r\n"
        f"Upgrade: websocket\r\n"
        f"Connection: Upgrade\r\n"
        f"Sec-WebSocket-Key: {key}\r\n"
        f"Sec-WebSocket-Version: 13\r\n\r\n"
    )
    writer.write(req.encode("ascii"))
    await writer.drain()
    hdr = await reader.readuntil(b"\r\n\r\n")
    assert b"101 Switching Protocols" in hdr, hdr
    chal = await _ws_recv_json(reader)
    assert chal.get("type") == "challenge" and chal.get("nonce"), chal
    sig = hmac.new(
        secret_hex.encode("utf-8"),
        str(chal["nonce"]).encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    auth_msg = {
        "type": "auth",
        "hmac": sig,
        "slot": slot,
        "nickname": nick,
        "device_id": dev_id,
        "platform": "linux" if slot == "desktop" else "android",
    }
    await _ws_send_masked_json(writer, auth_msg)
    ack = await _ws_recv_json(reader)
    assert ack.get("type") == "authed", ack
    return reader, writer


async def _ws_send_masked_json(writer: asyncio.StreamWriter, obj: dict) -> None:
    payload = json.dumps(obj, separators=(",", ":")).encode("utf-8")
    mask = secrets.token_bytes(4)
    n = len(payload)
    if n < 126:
        hdr = bytes([0x81, 0x80 | n])
    elif n < 65536:
        hdr = struct.pack("!BBH", 0x81, 0x80 | 126, n)
    else:
        hdr = struct.pack("!BBQ", 0x81, 0x80 | 127, n)
    masked = bytes(b ^ mask[i & 3] for i, b in enumerate(payload))
    writer.write(hdr + mask + masked)
    await writer.drain()


async def _ws_recv_json(reader: asyncio.StreamReader) -> dict:
    while True:
        _fin, op, data = await relay_mod._ws_read_frame(reader, max_payload_bytes=2 * 1024 * 1024)
        if op == 0x1:
            return json.loads(data.decode("utf-8"))
        if op == 0x8:
            raise EOFError("ws closed")


class TestSliceD410FileTransfer(unittest.TestCase):
    def test_01_live_loopback_relay_e2ee_roundtrip_0b_1kib_and_5mib(self) -> None:
        async def _run() -> None:
            secret_hex = secrets.token_hex(32)
            e2ee_key = secrets.token_bytes(32)
            with tempfile.TemporaryDirectory() as tmp:
                tmp_path = Path(tmp)
                relay_dir = tmp_path / "relay_state"
                relay_dir.mkdir()
                dl_root = tmp_path / "Downloads"
                drop_dir = dl_root / "ChaosControl"
                dl_root.mkdir()
                drop_dir.mkdir()

                backend = ftb.DesktopFileTransferBackend(
                    approved_roots=[dl_root, drop_dir],
                    default_upload_dir=drop_dir,
                )
                state = relay_mod.RelayState(
                    secret_hex=secret_hex,
                    devices_state_path=relay_dir / "devices.json",
                )
                server = await asyncio.start_server(
                    lambda r, w: relay_mod.handle_client(state, r, w),
                    "127.0.0.1",
                    0,
                )
                port = server.sockets[0].getsockname()[1]
                desk_reader = desk_writer = mob_reader = mob_writer = None
                desk_task = None
                try:
                    desk_reader, desk_writer = await _ws_connect_and_auth(
                        port, secret_hex, "desktop", "workstation", "slot:desktop:workstation"
                    )
                    mob_reader, mob_writer = await _ws_connect_and_auth(
                        port, secret_hex, "mobile", "phone1", "slot:mobile:phone1"
                    )

                    wire_observed_frames: list[dict] = []

                    async def _desktop_responder() -> None:
                        while True:
                            try:
                                incoming = await _ws_recv_json(desk_reader)
                            except (EOFError, asyncio.IncompleteReadError, ConnectionError):
                                break
                            mtype = str(incoming.get("type") or "")
                            if mtype in ftc.FILE_TRANSFER_VERBS:
                                wire_observed_frames.append(incoming)
                                res = backend.handle_command(mtype, incoming, e2ee_key=e2ee_key)
                                await _ws_send_masked_json(
                                    desk_writer,
                                    {
                                        "type": "file.response",
                                        "dst_device_id": str(incoming.get("src_device_id") or ""),
                                        "request_id": str(incoming.get("request_id") or ""),
                                        "payload": res,
                                    },
                                )

                    desk_task = asyncio.create_task(_desktop_responder())

                    async def _call(verb: str, body: dict) -> dict:
                        req_id = f"req-{secrets.token_hex(6)}"
                        msg_body = {
                            "type": verb,
                            "dst_device_id": "slot:desktop:workstation",
                            "request_id": req_id,
                            **body,
                        }
                        await _ws_send_masked_json(mob_writer, msg_body)
                        while True:
                            resp = await asyncio.wait_for(_ws_recv_json(mob_reader), timeout=10.0)
                            if resp.get("type") == "file.response" and resp.get("request_id") == req_id:
                                return resp["payload"]

                    # Test 0 B, 1 KiB, and >= 5 MiB (5.25 MiB = 21 chunks of 256 KiB)
                    test_cases = [
                        ("empty.bin", b""),
                        ("small_1k.bin", b"CHAOS_E2EE_MARKER_" + secrets.token_bytes(1024 - 18)),
                        ("large_5mb.bin", secrets.token_bytes(5 * 1024 * 1024 + 256 * 1024)),
                    ]
                    for fname, raw_data in test_cases:
                        sha_expected = hashlib.sha256(raw_data).hexdigest()
                        init_r = await _call(
                            "file.upload.init",
                            {"filename": fname, "size": len(raw_data), "sha256": sha_expected},
                        )
                        self.assertTrue(init_r["ok"], init_r)
                        tid = init_r["transfer_id"]
                        csize = init_r["chunk_size"]
                        seq = 0
                        for off in range(0, len(raw_data), csize):
                            piece = raw_data[off : off + csize]
                            enc = ftc.encrypt_file_chunk(e2ee_key, tid, seq, piece)
                            cr = await _call("file.upload.chunk", {"transfer_id": tid, "seq": seq, **enc})
                            self.assertTrue(cr["ok"], cr)
                            seq += 1
                        commit_r = await _call("file.upload.commit", {"transfer_id": tid, "sha256": sha_expected})
                        self.assertTrue(commit_r["ok"], commit_r)
                        self.assertEqual(commit_r["sha256"], sha_expected)
                        self.assertEqual(commit_r["size"], len(raw_data))

                        # Browse via file.list
                        list_r = await _call("file.list", {"path": str(drop_dir)})
                        self.assertTrue(list_r["ok"], list_r)
                        names = [e["name"] for e in list_r["entries"]]
                        self.assertIn(fname, names)

                        # Download back via E2EE chunks & verify SHA-256
                        d_init = await _call("file.download.init", {"path": str(drop_dir / fname)})
                        self.assertTrue(d_init["ok"], d_init)
                        dtid = d_init["transfer_id"]
                        self.assertEqual(d_init["sha256"], sha_expected)
                        rebuilt = bytearray()
                        for dseq in range(d_init["total_chunks"]):
                            dchunk = await _call("file.download.chunk", {"transfer_id": dtid, "seq": dseq})
                            self.assertTrue(dchunk["ok"], dchunk)
                            self.assertEqual(dchunk["e2ee_alg"], ftc.E2EE_ALG)
                            plain = ftc.decrypt_file_chunk(
                                e2ee_key,
                                dtid,
                                dseq,
                                dchunk["e2ee_nonce_b64"],
                                dchunk["e2ee_ciphertext_b64"],
                                expected_chunk_sha256=dchunk["chunk_sha256"],
                            )
                            rebuilt.extend(plain)
                        actual_sha = hashlib.sha256(rebuilt).hexdigest()
                        self.assertEqual(actual_sha, sha_expected)
                        self.assertEqual(bytes(rebuilt), raw_data)
                        d_ver = await _call("file.download.verify", {"transfer_id": dtid, "sha256": actual_sha})
                        self.assertTrue(d_ver["ok"] and d_ver["verified"], d_ver)

                    # Relay zero-knowledge proof: no plaintext marker in forwarded frames, zero payload files on relay disk
                    for frame in wire_observed_frames:
                        self.assertNotIn("CHAOS_E2EE_MARKER_", json.dumps(frame))
                    relay_files = [p.name for p in relay_dir.iterdir()]
                    self.assertFalse(any(n.endswith(".bin") or n.endswith(".part") for n in relay_files))

                    # Relay offline enforcement
                    offline_r = await _call("file.list", {"dst_device_id": "slot:desktop:ghost"})
                    self.assertFalse(offline_r["ok"])
                    self.assertEqual(offline_r["error_code"], "ERR_TARGET_OFFLINE")
                finally:
                    if desk_task is not None:
                        desk_task.cancel()
                        with contextlib.suppress(asyncio.CancelledError):
                            await desk_task
                    for w in (mob_writer, desk_writer):
                        if w is not None:
                            w.close()
                    server.close()
                    await server.wait_closed()
                    backend.close_all()

        asyncio.run(_run())

    def test_02_security_denials_traversal_symlink_secret_tamper_and_cancel(self) -> None:
        e2ee_key = secrets.token_bytes(32)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dl = root / "Downloads"
            drop = dl / "ChaosControl"
            outside = root / "outside_secret.txt"
            dl.mkdir()
            drop.mkdir()
            outside.write_text("TOP_SECRET_OUTSIDE", encoding="utf-8")

            # Create symlink inside approved root pointing outside
            sym_escape = dl / "escape_link.txt"
            os.symlink(str(outside), str(sym_escape))

            # Create secret files inside approved root to test secret firewall
            (dl / ".env").write_text("API_KEY=redacted", encoding="utf-8")
            ssh_dir = dl / ".ssh"
            ssh_dir.mkdir()
            (ssh_dir / "id_rsa").write_text("PRIVATE KEY", encoding="utf-8")
            (dl / "server.pem").write_text("CERT", encoding="utf-8")

            backend = ftb.DesktopFileTransferBackend(approved_roots=[dl, drop], default_upload_dir=drop)
            try:
                # 1. Parent traversal `../`
                r_trav = backend.handle_command("file.download.init", {"path": str(dl) + "/../outside_secret.txt"})
                self.assertFalse(r_trav["ok"])
                self.assertEqual(r_trav["error_code"], ftc.ERR_PATH_FORBIDDEN)

                # 2. Symlink escape refused (`O_NOFOLLOW` + pre-check)
                r_sym = backend.handle_command("file.download.init", {"path": str(sym_escape)})
                self.assertFalse(r_sym["ok"])
                self.assertEqual(r_sym["error_code"], ftc.ERR_SYMLINK_REFUSED)

                # 3. Secret-path firewall (`.env`, `.ssh/id_rsa`, `*.pem`, `~/.chaos-control/secrets`)
                for secret_target in (
                    str(dl / ".env"),
                    str(ssh_dir / "id_rsa"),
                    str(dl / "server.pem"),
                    str(dl / ".chaos-control" / "secrets" / "vault.json"),
                ):
                    r_sec = backend.handle_command("file.download.init", {"path": secret_target})
                    self.assertFalse(r_sec["ok"], secret_target)
                    self.assertEqual(r_sec["error_code"], ftc.ERR_SECRET_PATH_BLOCKED, secret_target)

                # Listing skips symlinks and secret files
                r_list = backend.handle_command("file.list", {"path": str(dl)})
                self.assertTrue(r_list["ok"])
                listed_names = {e["name"] for e in r_list["entries"]}
                self.assertNotIn("escape_link.txt", listed_names)
                self.assertNotIn(".env", listed_names)
                self.assertNotIn(".ssh", listed_names)
                self.assertNotIn("server.pem", listed_names)

                # 4. Tampered chunk ciphertext rejected (`HASH_MISMATCH`)
                payload = b"integrity-check-payload-12345"
                good_sha = hashlib.sha256(payload).hexdigest()
                u_init = backend.handle_command(
                    "file.upload.init", {"filename": "tamper.bin", "size": len(payload), "sha256": good_sha}
                )
                self.assertTrue(u_init["ok"])
                tid = u_init["transfer_id"]
                enc = ftc.encrypt_file_chunk(e2ee_key, tid, 0, payload)
                bad_ct = bytearray(base64.b64decode(enc["e2ee_ciphertext_b64"]))
                bad_ct[0] ^= 0xFF
                r_tamper = backend.handle_command(
                    "file.upload.chunk",
                    {
                        "transfer_id": tid,
                        "seq": 0,
                        "e2ee_alg": ftc.E2EE_ALG,
                        "e2ee_nonce_b64": enc["e2ee_nonce_b64"],
                        "e2ee_ciphertext_b64": base64.b64encode(bytes(bad_ct)).decode("ascii"),
                        "chunk_sha256": enc["chunk_sha256"],
                    },
                    e2ee_key=e2ee_key,
                )
                self.assertFalse(r_tamper["ok"])
                self.assertEqual(r_tamper["error_code"], ftc.ERR_HASH_MISMATCH)

                # 5. Mid-transfer cancel leaves ZERO corrupt target file and ZERO leftover temp file
                r_cancel = backend.handle_command("file.cancel", {"transfer_id": tid})
                self.assertTrue(r_cancel["ok"] and r_cancel["cancelled"])
                self.assertEqual(r_cancel["error_code"], ftc.ERR_CANCELLED)
                self.assertFalse((drop / "tamper.bin").exists())
                self.assertEqual([p.name for p in drop.glob("*.part")], [])

                # 6. Wrong final SHA-256 on commit leaves ZERO corrupt target file
                wrong_sha = "0" * 64
                u2 = backend.handle_command(
                    "file.upload.init", {"filename": "badhash.bin", "size": len(payload), "sha256": wrong_sha}
                )
                tid2 = u2["transfer_id"]
                enc2 = ftc.encrypt_file_chunk(e2ee_key, tid2, 0, payload)
                self.assertTrue(
                    backend.handle_command("file.upload.chunk", {"transfer_id": tid2, "seq": 0, **enc2}, e2ee_key=e2ee_key)["ok"]
                )
                c2 = backend.handle_command("file.upload.commit", {"transfer_id": tid2})
                self.assertFalse(c2["ok"])
                self.assertEqual(c2["error_code"], ftc.ERR_HASH_MISMATCH)
                self.assertFalse((drop / "badhash.bin").exists())
                self.assertEqual([p.name for p in drop.glob("*.part")], [])

                # Audit log never contains raw file bytes
                audit_json = json.dumps(backend.audit_entries())
                self.assertNotIn("integrity-check-payload", audit_json)
            finally:
                backend.close_all()

    def test_03_pure_jdk_android_file_transfer_client_crypto_and_policy(self) -> None:
        javac = shutil.which("javac")
        java = shutil.which("java")
        if not javac or not java:
            self.skipTest("JDK 17 (javac/java) not available")

        driver_src = r"""
package org.automatest.chaoscontrol;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;

public final class FileTransferClientDriver {
    private static void check(boolean cond, String msg) {
        if (!cond) throw new AssertionError("FAIL: " + msg);
    }

    public static void main(String[] args) throws Exception {
        byte[] key = new byte[32];
        for (int i = 0; i < 32; i++) key[i] = (byte) (i + 7);
        byte[] raw = "Cross-OS E2EE AES-256-GCM File Transfer Test Payload".getBytes(StandardCharsets.UTF_8);

        FileTransferClient.EncryptedChunk enc = FileTransferClient.encryptChunk(key, "up-test1234", 0, raw);
        check("AES-256-GCM".equals(enc.e2eeAlg), "alg");
        byte[] dec = FileTransferClient.decryptChunk(key, "up-test1234", 0, enc.nonceB64, enc.ciphertextB64, enc.chunkSha256);
        check(Arrays.equals(raw, dec), "roundtrip bytes match");

        boolean aadFailed = false;
        try {
            FileTransferClient.decryptChunk(key, "up-test1234", 1, enc.nonceB64, enc.ciphertextB64, enc.chunkSha256);
        } catch (Exception expected) {
            aadFailed = true;
        }
        check(aadFailed, "AAD seq mismatch must fail closed");

        // Secret path firewall & filename validation
        check(FileTransferClient.isSecretPath("/home/user/.ssh/id_rsa"), ".ssh blocked");
        check(FileTransferClient.isSecretPath("/home/user/.ssh./id_dsa"), "trailing-dot .ssh. & id_dsa blocked");
        check(FileTransferClient.isSecretPath("Downloads/.env.production"), ".env.* blocked");
        check(FileTransferClient.isSecretPath("Documents/key.pem."), "trailing-dot *.pem. blocked");
        check(!FileTransferClient.isSecretPath("Downloads/ChaosControl/report.pdf"), "normal file allowed");
        check(FileTransferClient.validateUploadFilename("../evil.txt") == null, "traversal filename rejected");
        check(FileTransferClient.validateUploadFilename(".env") == null, "secret filename rejected");
        check("notes.pdf".equals(FileTransferClient.validateUploadFilename("notes.pdf")), "valid filename accepted");
        check("PATH_FORBIDDEN".equals(FileTransferClient.sanitizeRemotePathOrError("/Downloads/../etc/passwd")), "remote .. blocked");
        check("PATH_FORBIDDEN".equals(FileTransferClient.sanitizeRemotePathOrError("Downloads/doc.txt:hidden")), "ADS colon blocked");
        check("SECRET_PATH_BLOCKED".equals(FileTransferClient.sanitizeRemotePathOrError("/Downloads/.env")), "remote .env blocked");

        // Cross-language file_req_mac parity vector (verified against Python ftc.compute_file_request_mac)
        String reqMac = FileTransferClient.computeFileRequestMac(
                key,
                "file.upload.init",
                "slot:desktop:workstation",
                "abcd1234",
                "req-42",
                "",
                "",
                "",
                "report.pdf",
                "1024",
                "deadbeef",
                "");
        check(reqMac.length() == 64, "MAC must be 64 hex chars");
        System.out.println("JAVA_REQ_MAC=" + reqMac);

        // Caliber progress label formatting
        String prog = FileTransferClient.formatProgressLabel(512L * 1024L, 1024L * 1024L);
        check(prog.startsWith("50% • "), "progress percent formatted: " + prog);
        System.out.println("FILE_TRANSFER_JDK_PASS");
    }
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            src_dir = tmp_path / "src" / "org" / "automatest" / "chaoscontrol"
            cls_dir = tmp_path / "classes"
            src_dir.mkdir(parents=True)
            cls_dir.mkdir(parents=True)
            shutil.copy2(ANDROID_JAVA_DIR / "FileTransferClient.java", src_dir / "FileTransferClient.java")
            (src_dir / "FileTransferClientDriver.java").write_text(driver_src, encoding="utf-8")
            sources = [str(p) for p in src_dir.glob("*.java")]
            c = subprocess.run([javac, "--release", "17", "-d", str(cls_dir), *sources], capture_output=True, text=True)
            self.assertEqual(c.returncode, 0, c.stderr)
            r = subprocess.run(
                [java, "-cp", str(cls_dir), "org.automatest.chaoscontrol.FileTransferClientDriver"],
                capture_output=True,
                text=True,
            )
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("FILE_TRANSFER_JDK_PASS", r.stdout)
            py_key = bytes((i + 7) & 0xFF for i in range(32))
            py_mac = ftc.compute_file_request_mac(
                py_key,
                verb="file.upload.init",
                target_host="slot:desktop:workstation",
                viewer_spki_sha256="abcd1234",
                request_id="req-42",
                filename="report.pdf",
                size=1024,
                sha256="deadbeef",
            )
            self.assertIn(f"JAVA_REQ_MAC={py_mac}", r.stdout)

    def test_04_cli_file_upload_list_download_e2e(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            local_root = root / "remote_downloads"
            local_root.mkdir()
            src_file = root / "sample.bin"
            dl_file = root / "downloaded.bin"
            payload = secrets.token_bytes(300 * 1024)  # multi-chunk (> 256 KiB)
            src_file.write_bytes(payload)
            expected_sha = hashlib.sha256(payload).hexdigest()

            cli = str(REPO_ROOT / "scripts" / "chaos_control.py")
            up = subprocess.run(
                [sys.executable, cli, "file", "upload", "--src", str(src_file), "--local-root", str(local_root)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(up.returncode, 0, up.stderr + up.stdout)
            up_json = json.loads(up.stdout)
            self.assertTrue(up_json["ok"])
            self.assertEqual(up_json["sha256"], expected_sha)

            ls = subprocess.run(
                [
                    sys.executable,
                    cli,
                    "file",
                    "list",
                    "--path",
                    str(local_root / "ChaosControl"),
                    "--local-root",
                    str(local_root),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(ls.returncode, 0, ls.stderr + ls.stdout)
            ls_json = json.loads(ls.stdout)
            self.assertIn("sample.bin", [e["name"] for e in ls_json["entries"]])

            dn = subprocess.run(
                [
                    sys.executable,
                    cli,
                    "file",
                    "download",
                    "--remote",
                    str(local_root / "ChaosControl" / "sample.bin"),
                    "--dst",
                    str(dl_file),
                    "--local-root",
                    str(local_root),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(dn.returncode, 0, dn.stderr + dn.stdout)
            dn_json = json.loads(dn.stdout)
            self.assertTrue(dn_json["ok"] and dn_json["verified"])
            self.assertEqual(dl_file.read_bytes(), payload)

    def test_05_swift_ios_parity_module_and_xtool_gate(self) -> None:
        bridge = (REPO_ROOT / "ios-app" / "Sources" / "ChaosControlCore" / "FileTransferBridge.swift").read_text(
            encoding="utf-8"
        )
        tests = (REPO_ROOT / "ios-app" / "Tests" / "ChaosControlCoreTests" / "FileTransferBridgeTests.swift").read_text(
            encoding="utf-8"
        )
        for verb in ftc.FILE_TRANSFER_VERBS:
            self.assertIn(f'"{verb}"', bridge)
        for code in (
            ftc.ERR_PATH_FORBIDDEN,
            ftc.ERR_SYMLINK_REFUSED,
            ftc.ERR_SECRET_PATH_BLOCKED,
            ftc.ERR_HASH_MISMATCH,
            ftc.ERR_SIZE_LIMIT_EXCEEDED,
            ftc.ERR_CANCELLED,
        ):
            self.assertIn(f'"{code}"', bridge)
        self.assertIn("pureSwiftSHA256Hex", bridge)
        self.assertIn("FileTransferBridgeTests", tests)

        # Verify ios-app xtool structural gate passes
        spec = importlib.util.spec_from_file_location(
            "check_ios_xtool_package",
            str(REPO_ROOT / "scripts" / "ci" / "check_ios_xtool_package.py"),
        )
        assert spec and spec.loader
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        self.assertEqual(mod.audit_ios_xtool_package(REPO_ROOT), [])

    def test_06_r1_hardening_spki_mac_fifo_ttl_relay_spoof_and_cli_fail_closed(self) -> None:
        e2ee_key = secrets.token_bytes(32)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dl = root / "Downloads"
            drop = dl / "ChaosControl"
            dl.mkdir()
            drop.mkdir()

            # 1. Trailing-dot / space secret firewall & id_dsa
            self.assertTrue(ftc.is_secret_path(str(dl / ".ssh." / "id_dsa")))
            self.assertTrue(ftc.is_secret_path(str(dl / "server.pem.")))
            self.assertTrue(ftc.is_secret_path(str(dl / ".env. ")))

            # 2. FIFO non-regular file refused without hanging (`O_NONBLOCK` + `S_ISREG`)
            backend = ftb.DesktopFileTransferBackend(approved_roots=[dl, drop], default_upload_dir=drop)
            try:
                if hasattr(os, "mkfifo"):
                    fifo_path = dl / "named_pipe.fifo"
                    os.mkfifo(str(fifo_path))
                    r_fifo = backend.handle_command("file.download.init", {"path": str(fifo_path)})
                    self.assertFalse(r_fifo["ok"])
                    self.assertEqual(r_fifo["error_code"], ftc.ERR_NOT_REGULAR_FILE)

                # 3. Per-transfer owner_spki binding denies cross-SPKI hijack
                payload = b"owner-bound-secret-doc"
                sha = hashlib.sha256(payload).hexdigest()
                u_init = backend.handle_command(
                    "file.upload.init",
                    {"filename": "bound.bin", "size": len(payload), "sha256": sha},
                    owner_spki="spki-alice",
                )
                self.assertTrue(u_init["ok"])
                tid = u_init["transfer_id"]
                enc = ftc.encrypt_file_chunk(e2ee_key, tid, 0, payload)
                hijack_chunk = backend.handle_command(
                    "file.upload.chunk",
                    {"transfer_id": tid, "seq": 0, **enc},
                    e2ee_key=e2ee_key,
                    owner_spki="spki-mallory",
                )
                self.assertFalse(hijack_chunk["ok"])
                self.assertEqual(hijack_chunk["error_code"], ftc.ERR_TRANSFER_NOT_FOUND)
                hijack_cancel = backend.handle_command(
                    "file.cancel", {"transfer_id": tid}, owner_spki="spki-mallory"
                )
                self.assertFalse(hijack_cancel["ok"])
                self.assertEqual(hijack_cancel["error_code"], ftc.ERR_TRANSFER_NOT_FOUND)

                # 4. Stale idle transfer TTL eviction cleans up `.part` and frees slot
                with backend._lock:
                    backend._uploads[tid].last_activity_mono -= (ftb.TRANSFER_IDLE_TTL_S + 10.0)
                r_after_ttl = backend.handle_command(
                    "file.upload.commit", {"transfer_id": tid}, owner_spki="spki-alice"
                )
                self.assertFalse(r_after_ttl["ok"])
                self.assertEqual(r_after_ttl["error_code"], ftc.ERR_TRANSFER_NOT_FOUND)
                self.assertEqual(list(drop.glob("*.part")), [])

                # 5. Request MAC verification rejects tampered verb/path/filename/spki
                good_mac = ftc.compute_file_request_mac(
                    e2ee_key,
                    verb="file.download.init",
                    target_host="slot:desktop:workstation",
                    viewer_spki_sha256="spki-alice",
                    request_id="req-99",
                    path=str(drop / "bound.bin"),
                )
                self.assertTrue(
                    ftc.verify_file_request_mac(
                        e2ee_key,
                        good_mac,
                        verb="file.download.init",
                        target_host="slot:desktop:workstation",
                        viewer_spki_sha256="spki-alice",
                        request_id="req-99",
                        path=str(drop / "bound.bin"),
                    )
                )
                self.assertFalse(
                    ftc.verify_file_request_mac(
                        e2ee_key,
                        good_mac,
                        verb="file.download.init",
                        target_host="slot:desktop:workstation",
                        viewer_spki_sha256="spki-alice",
                        request_id="req-99",
                        path=str(drop / "other.bin"),
                    )
                )
                # Length-prefixed MAC prevents pipe-delimiter field-shifting collisions
                mac_pipe_a = ftc.compute_file_request_mac(
                    e2ee_key,
                    verb="file.upload.init",
                    target_host="slot:desktop:workstation",
                    viewer_spki_sha256="spki-alice",
                    request_id="r1",
                    path="a|b",
                    filename="",
                )
                mac_pipe_b = ftc.compute_file_request_mac(
                    e2ee_key,
                    verb="file.upload.init",
                    target_host="slot:desktop:workstation",
                    viewer_spki_sha256="spki-alice",
                    request_id="r1",
                    path="a",
                    filename="b",
                )
                self.assertNotEqual(mac_pipe_a, mac_pipe_b)

                # envelope_v3:owner and empty-owner tenant isolation (no wildcard hijack)
                self.assertFalse(ftb.DesktopFileTransferBackend._owner_matches("", "spki-alice"))
                self.assertFalse(ftb.DesktopFileTransferBackend._owner_matches("envelope_v3:owner", "spki-alice"))
                self.assertFalse(ftb.DesktopFileTransferBackend._owner_matches("spki-alice", ""))
                self.assertTrue(ftb.DesktopFileTransferBackend._owner_matches("envelope_v3:owner", "envelope_v3:owner"))
                self.assertTrue(ftb.DesktopFileTransferBackend._owner_matches("", ""))

                # Daemon verify_file_transfer_request_mac + handle_file_transfer_command direct checks
                import chaos_desktop_daemon as daemon_mod  # noqa: E402

                stub_daemon = daemon_mod.StandaloneDesktopDaemon.__new__(daemon_mod.StandaloneDesktopDaemon)
                stub_daemon.vault = {"e2ee_master_key": e2ee_key}
                stub_daemon.file_transfer_backend = backend
                self.assertTrue(
                    stub_daemon.verify_file_transfer_request_mac(
                        "file.download.init",
                        {"request_id": "req-99", "path": str(drop / "bound.bin"), "file_req_mac": good_mac},
                        viewer_spki_sha256="spki-alice",
                        target_host="slot:desktop:workstation",
                    )
                )
                self.assertFalse(
                    stub_daemon.verify_file_transfer_request_mac(
                        "file.download.init",
                        {"request_id": "req-99", "path": str(drop / "bound.bin"), "file_req_mac": "0" * 64},
                        viewer_spki_sha256="spki-alice",
                        target_host="slot:desktop:workstation",
                    )
                )
                env_init = stub_daemon.handle_file_transfer_command(
                    "file.upload.init",
                    {"filename": "env_only.bin", "size": len(payload), "sha256": sha},
                    owner_spki="envelope_v3:owner",
                )
                self.assertTrue(env_init["ok"])
                env_hijack = stub_daemon.handle_file_transfer_command(
                    "file.cancel",
                    {"transfer_id": env_init["transfer_id"]},
                    owner_spki="spki-alice",
                )
                self.assertFalse(env_hijack["ok"])
                self.assertEqual(env_hijack["error_code"], ftc.ERR_TRANSFER_NOT_FOUND)
                env_clean = stub_daemon.handle_file_transfer_command(
                    "file.cancel",
                    {"transfer_id": env_init["transfer_id"]},
                    owner_spki="envelope_v3:owner",
                )
                self.assertTrue(env_clean["ok"])
            finally:
                backend.close_all()

            # 6. CLI without `--local-root` fails closed with `LOCAL_ROOT_REQUIRED`
            cli = str(REPO_ROOT / "scripts" / "chaos_control.py")
            cli_fail = subprocess.run(
                [sys.executable, cli, "file", "list", "--target", "workstation"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(cli_fail.returncode, 0)
            cli_err = json.loads(cli_fail.stdout)
            self.assertEqual(cli_err["error_code"], "LOCAL_ROOT_REQUIRED")

        # 7. Relay anti-spoofing, plaintext-leak denial, self-route denial, target mismatch, duplicate req_id isolation, and unsolicited file.response drop
        async def _relay_checks() -> None:
            secret_hex = secrets.token_hex(32)
            with tempfile.TemporaryDirectory() as rtmp:
                state = relay_mod.RelayState(
                    secret_hex=secret_hex,
                    devices_state_path=Path(rtmp) / "devices.json",
                )
                server = await asyncio.start_server(
                    lambda r, w: relay_mod.handle_client(state, r, w),
                    "127.0.0.1",
                    0,
                )
                port = server.sockets[0].getsockname()[1]
                desk_r = desk_w = mob_r = mob_w = mob2_r = mob2_w = None
                try:
                    desk_r, desk_w = await _ws_connect_and_auth(
                        port, secret_hex, "desktop", "workstation", "slot:desktop:workstation"
                    )
                    mob_r, mob_w = await _ws_connect_and_auth(
                        port, secret_hex, "mobile", "phone1", "slot:mobile:phone1"
                    )
                    mob2_r, mob2_w = await _ws_connect_and_auth(
                        port, secret_hex, "mobile", "phone2", "slot:mobile:phone2"
                    )

                    # Self-route rejected
                    await _ws_send_masked_json(
                        mob_w,
                        {
                            "type": "file.list",
                            "dst_device_id": "slot:mobile:phone1",
                            "request_id": "req-self",
                        },
                    )
                    self_resp = await asyncio.wait_for(_ws_recv_json(mob_r), timeout=5.0)
                    self.assertEqual(self_resp["payload"]["error_code"], "ERR_SELF_ROUTE_FORBIDDEN")

                    # Conflicting host_device_id vs dst_device_id rejected
                    await _ws_send_masked_json(
                        mob_w,
                        {
                            "type": "file.list",
                            "dst_device_id": "slot:desktop:workstation",
                            "host_device_id": "slot:desktop:other_box",
                            "request_id": "req-mismatch",
                        },
                    )
                    mm_resp = await asyncio.wait_for(_ws_recv_json(mob_r), timeout=5.0)
                    self.assertEqual(mm_resp["payload"]["error_code"], "ERR_TARGET_MISMATCH")

                    # Plaintext chunk rejected (`E2EE_REQUIRED`)
                    await _ws_send_masked_json(
                        mob_w,
                        {
                            "type": "file.upload.chunk",
                            "dst_device_id": "slot:desktop:workstation",
                            "request_id": "req-plain",
                            "transfer_id": "up-1",
                            "seq": 0,
                            "data": "PLAINTEXT_LEAK",
                        },
                    )
                    plain_resp = await asyncio.wait_for(_ws_recv_json(mob_r), timeout=5.0)
                    self.assertEqual(plain_resp["payload"]["error_code"], "E2EE_REQUIRED")

                    # Spoofed src_device_id rejected
                    await _ws_send_masked_json(
                        mob_w,
                        {
                            "type": "file.list",
                            "src_device_id": "slot:mobile:impostor",
                            "dst_device_id": "slot:desktop:workstation",
                            "request_id": "req-spoof",
                        },
                    )
                    spoof_resp = await asyncio.wait_for(_ws_recv_json(mob_r), timeout=5.0)
                    self.assertEqual(spoof_resp["payload"]["error_code"], "ERR_SENDER_IDENTITY_SPOOFED")

                    # Duplicate req_id from two different mobile peers does NOT overwrite each other
                    await _ws_send_masked_json(
                        mob_w,
                        {"type": "file.list", "dst_device_id": "slot:desktop:workstation", "request_id": "shared-req-1"},
                    )
                    await _ws_send_masked_json(
                        mob2_w,
                        {"type": "file.list", "dst_device_id": "slot:desktop:workstation", "request_id": "shared-req-1"},
                    )
                    d_in1 = await asyncio.wait_for(_ws_recv_json(desk_r), timeout=5.0)
                    d_in2 = await asyncio.wait_for(_ws_recv_json(desk_r), timeout=5.0)
                    self.assertEqual({d_in1["src_device_id"], d_in2["src_device_id"]}, {"slot:mobile:phone1", "slot:mobile:phone2"})
                    await _ws_send_masked_json(
                        desk_w,
                        {"type": "file.response", "dst_device_id": "slot:mobile:phone1", "request_id": "shared-req-1", "payload": {"ok": True, "for": "phone1"}},
                    )
                    await _ws_send_masked_json(
                        desk_w,
                        {"type": "file.response", "dst_device_id": "slot:mobile:phone2", "request_id": "shared-req-1", "payload": {"ok": True, "for": "phone2"}},
                    )
                    p1_r = await asyncio.wait_for(_ws_recv_json(mob_r), timeout=5.0)
                    p2_r = await asyncio.wait_for(_ws_recv_json(mob2_r), timeout=5.0)
                    self.assertEqual(p1_r["payload"]["for"], "phone1")
                    self.assertEqual(p2_r["payload"]["for"], "phone2")

                    # Unsolicited `file.response` from desktop with unknown request_id is dropped by relay
                    await _ws_send_masked_json(
                        desk_w,
                        {
                            "type": "file.response",
                            "dst_device_id": "slot:mobile:phone1",
                            "request_id": "unsolicited-999",
                            "payload": {"ok": True, "spoofed": True},
                        },
                    )
                    # Follow with a valid self-route error to flush the socket and verify unsolicited was NOT delivered
                    await _ws_send_masked_json(
                        mob_w,
                        {
                            "type": "file.list",
                            "dst_device_id": "slot:mobile:phone1",
                            "request_id": "req-flush",
                        },
                    )
                    flush_resp = await asyncio.wait_for(_ws_recv_json(mob_r), timeout=5.0)
                    self.assertEqual(flush_resp.get("request_id"), "req-flush")
                finally:
                    for w in (mob2_w, mob_w, desk_w):
                        if w is not None:
                            w.close()
                    server.close()
                    await server.wait_closed()

        asyncio.run(_relay_checks())


if __name__ == "__main__":
    unittest.main()
