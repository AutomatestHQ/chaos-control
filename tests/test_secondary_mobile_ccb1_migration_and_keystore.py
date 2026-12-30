#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Regression & E2E proofs for secondary-mobile sealing, canonical keystore, per-device CCB1, and upgrade migration."""

from __future__ import annotations

import contextlib
import http.server
import importlib.util
import io
import json
import os
import queue
import secrets
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from core.device_registry import DeviceRegistry
from core.multi_transport_failover import (
    CCB1_DEFAULT_TUNNEL_TTL_MS,
    decode_ccb1_beacon,
    derive_ccb1_ntfy_topic,
)
from security import chaos_crypto as cc

ANDROID_PKG_DIR = REPO_ROOT / "android-app" / "src" / "main" / "java" / "org" / "automatest" / "chaoscontrol"
QUICK_SUFFIX = ".trycloudflare" + ".com"


def _load_mod(name: str, rel_path: str) -> Any:
    spec = importlib.util.spec_from_file_location(name, REPO_ROOT / rel_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


cli_mod = _load_mod("chaos_control_secfix_test", "scripts/chaos_control.py")
tunnel_mod = _load_mod("chaos_control_tunnel_secfix_test", "scripts/chaos_control_tunnel.py")


class _MockNtfyServer:
    """Real loopback HTTP server implementing ntfy POST publish + GET /<topic>/json?poll=1."""

    def __init__(self) -> None:
        self.received: list[dict[str, Any]] = []
        self.by_topic: dict[str, list[str]] = {}
        self._cond = threading.Condition()
        self._server: http.server.ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def base_url(self) -> str:
        assert self._server is not None
        host, port = self._server.server_address
        return f"http://{host}:{port}"

    def wait_for_topic_count(self, topic: str, count: int, timeout: float = 6.0) -> bool:
        deadline = time.monotonic() + timeout
        with self._cond:
            while len(self.by_topic.get(topic, [])) < count:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return False
                self._cond.wait(timeout=remaining)
            return True

    def __enter__(self) -> "_MockNtfyServer":
        parent = self

        class _Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                n = int(self.headers.get("Content-Length") or "0")
                body = self.rfile.read(n).decode("utf-8", errors="replace")
                topic = self.path.strip("/").split("/")[0]
                with parent._cond:
                    parent.received.append({"topic": topic, "path": self.path, "body": body})
                    parent.by_topic.setdefault(topic, []).append(body)
                    parent._cond.notify_all()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"id":"ok"}')

            def do_GET(self) -> None:  # noqa: N802
                clean_path = self.path.split("?", 1)[0].strip("/")
                parts = clean_path.split("/")
                topic = parts[0] if parts else ""
                with parent._cond:
                    msgs = list(parent.by_topic.get(topic, []))
                lines = [
                    json.dumps({"id": f"m{idx}", "event": "message", "topic": topic, "message": m})
                    for idx, m in enumerate(msgs, start=1)
                ]
                payload = ("\n".join(lines) + ("\n" if lines else "")).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/x-ndjson")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

        self._server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, *args: Any) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=2.0)


class _QueueStderr:
    def __init__(self) -> None:
        self._q: queue.Queue[str | None] = queue.Queue()

    def push(self, line: str) -> None:
        self._q.put(line)

    def close(self) -> None:
        self._q.put(None)

    def __iter__(self) -> "_QueueStderr":
        return self

    def __next__(self) -> str:
        item = self._q.get()
        if item is None:
            raise StopIteration
        return item


class _FakeProc:
    def __init__(self) -> None:
        self.returncode: int | None = None
        self.stderr = _QueueStderr()

    def poll(self) -> int | None:
        return self.returncode

    def terminate(self) -> None:
        self.returncode = 0
        self.stderr.close()

    def kill(self) -> None:
        self.returncode = -9
        self.stderr.close()

    def wait(self, timeout: float | None = None) -> int:
        if self.returncode is None:
            self.returncode = 0
        return self.returncode


def _write_minimal_android_stubs(stubs_dir: Path) -> list[Path]:
    files = {
        "android/content/Context.java": (
            "package android.content;\n"
            "public abstract class Context {\n"
            "  public static final int MODE_PRIVATE = 0;\n"
            "  public Context getApplicationContext() { return this; }\n"
            "  public abstract SharedPreferences getSharedPreferences(String name, int mode);\n"
            "}\n"
        ),
        "android/content/SharedPreferences.java": (
            "package android.content;\n"
            "public interface SharedPreferences {\n"
            "  interface Editor {\n"
            "    Editor putString(String key, String value);\n"
            "    Editor putBoolean(String key, boolean value);\n"
            "    Editor putLong(String key, long value);\n"
            "    void apply();\n"
            "    boolean commit();\n"
            "  }\n"
            "  String getString(String key, String defValue);\n"
            "  boolean getBoolean(String key, boolean defValue);\n"
            "  long getLong(String key, long defValue);\n"
            "  Editor edit();\n"
            "}\n"
        ),
        "org/json/JSONObject.java": (
            "package org.json;\n"
            "import java.util.*;\n"
            "public class JSONObject {\n"
            "  private final Map<String, Object> m = new LinkedHashMap<>();\n"
            "  public JSONObject() {}\n"
            "  public JSONObject(String raw) {}\n"
            "  public boolean has(String k) { return m.containsKey(k); }\n"
            "  public String optString(String k, String d) { Object v = m.get(k); return v == null ? d : String.valueOf(v); }\n"
            "  public boolean optBoolean(String k, boolean d) { Object v = m.get(k); return v instanceof Boolean ? (Boolean) v : d; }\n"
            "  public JSONObject put(String k, Object v) { m.put(k, v); return this; }\n"
            "}\n"
        ),
    }
    paths: list[Path] = []
    for rel, content in files.items():
        p = stubs_dir / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
        paths.append(p)
    return paths


class SecondaryMobileAndCcb1FixTests(unittest.TestCase):
    def test_01_render_sealed_pairing_defaults_and_secondary_tunnel_classification(self) -> None:
        qt_host = f"sec-alpha{QUICK_SUFFIX}"
        qt_http = f"https://{qt_host}"
        qt_ws = f"wss://{qt_host}/ws"
        lan_ws = "wss://192.168.1.42:8765/ws"

        rendered = cli_mod.render_sealed_pairing_defaults_java(
            ws_url="",
            secret_hex="ab" * 32,
            e2ee_key_hex="cd" * 32,
            device_nickname="op13",
            device_spki_sha256="ef" * 32,
            tunnel_ws_url=qt_ws,
            lan_ws_url=lan_ws,
            ccb1_beacon="CCB1.test_token\nInjected",
            ccb1_auto_fetch_enabled=True,
        )
        self.assertIn('static final String DEFAULT_WS_URL = "";', rendered)
        self.assertIn(f'static final String DEFAULT_TUNNEL_WS_URL = "{qt_ws}";', rendered)
        self.assertIn(f'static final String DEFAULT_LAN_WS_URL = "{lan_ws}";', rendered)
        self.assertIn('static final String DEFAULT_CCB1_BEACON = "CCB1.test_tokenInjected";', rendered)
        self.assertIn("static final boolean DEFAULT_CCB1_AUTO_FETCH_ENABLED = true;", rendered)

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            secrets_dir = root / "secrets"
            out_dir = root / "dist"
            xdg_empty = root / "xdg_empty"

            prev_xdg = os.environ.get("XDG_CONFIG_HOME")
            os.environ["XDG_CONFIG_HOME"] = str(xdg_empty)
            try:
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    rc = cli_mod.main([
                        "init-and-seal",
                        "--owner-email", "owner@example.com",
                        "--relay-url", "https://relay.example.com",
                        "--device-nickname", "phone",
                        "--secrets-dir", str(secrets_dir),
                        "--output", str(out_dir / "phone.apk"),
                        "--verify-only",
                    ])
                self.assertEqual(rc, 0)
                primary_vault_path = secrets_dir / "mobile_pairing_vault_v2.json"
                primary_before = primary_vault_path.read_bytes()
                primary_doc = json.loads(primary_before.decode("utf-8"))

                # Case A: Passing Quick Tunnel URL via --relay-url MUST classify it as KIND_TUNNEL, NOT KIND_RELAY!
                res_a = cli_mod._seal_secondary_mobile_device(
                    secrets_dir=secrets_dir,
                    owner_email="owner@example.com",
                    raw_nickname="op13",
                    relay_url=qt_http,
                    lan_ws_url=lan_ws,
                    output_path=out_dir / "op13.apk",
                    bundle_sealed_source=True,
                )
                self.assertTrue(res_a["ok"])
                self.assertEqual(primary_vault_path.read_bytes(), primary_before)

                op13_vault = json.loads((secrets_dir / "mobile_pairing_vault_op13.json").read_text(encoding="utf-8"))
                self.assertEqual(op13_vault["relay_ws_url"], "")
                self.assertEqual(op13_vault["relay_http_url"], "")
                self.assertEqual(op13_vault["tunnel_http_url"], qt_http)
                self.assertEqual(op13_vault["tunnel_ws_url"], qt_ws)
                self.assertEqual(op13_vault["lan_ws_url"], lan_ws)
                self.assertTrue(op13_vault["ccb1_beacon"].startswith("CCB1."))
                self.assertNotEqual(op13_vault["e2ee_master_key_hex"], primary_doc["e2ee_master_key_hex"])

                # Verify rendered SealedPairingDefaults.java inside sealed source bundle
                bundle_path = out_dir / "op13-sealed-source.tar.gz"
                self.assertTrue(bundle_path.is_file())
                with tarfile.open(bundle_path, "r:gz") as tf:
                    member = tf.getmember(
                        "android-app/src/main/java/org/automatest/chaoscontrol/SealedPairingDefaults.java"
                    )
                    extracted = tf.extractfile(member)
                    assert extracted is not None
                    defaults_java = extracted.read().decode("utf-8")

                self.assertIn('static final String DEFAULT_WS_URL = "";', defaults_java)
                self.assertIn(f'static final String DEFAULT_TUNNEL_WS_URL = "{qt_ws}";', defaults_java)
                self.assertIn(f'static final String DEFAULT_LAN_WS_URL = "{lan_ws}";', defaults_java)
                self.assertIn(f'static final String DEFAULT_CCB1_BEACON = "{op13_vault["ccb1_beacon"]}";', defaults_java)
                self.assertIn("static final boolean DEFAULT_CCB1_AUTO_FETCH_ENABLED = true;", defaults_java)

                # Initial CCB1 beacon decrypts ONLY with op13's isolated key, NOT primary key!
                dec = decode_ccb1_beacon(
                    op13_vault["ccb1_beacon"],
                    e2ee_master_key=bytes.fromhex(op13_vault["e2ee_master_key_hex"]),
                    owner_hash=op13_vault["owner_hash"],
                )
                kinds = [t.kind for t in dec.transports]
                self.assertIn("tunnel", kinds)
                self.assertNotIn("relay", kinds)
                with self.assertRaises(cc.ChaosSecurityError):
                    decode_ccb1_beacon(
                        op13_vault["ccb1_beacon"],
                        e2ee_master_key=bytes.fromhex(primary_doc["e2ee_master_key_hex"]),
                        owner_hash=primary_doc["owner_hash"],
                    )

                # Case B: Named tunnel matching desktop_relay_config maps strictly to DEFAULT_TUNNEL_WS_URL
                named_http = "https://named-tunnel.example.org"
                named_ws = "wss://named-tunnel.example.org/ws"
                (secrets_dir / "desktop_relay_config.json").write_text(
                    json.dumps({"tunnel_http_url": named_http, "tunnel_ws_url": named_ws}),
                    encoding="utf-8",
                )
                os.chmod(secrets_dir / "desktop_relay_config.json", 0o600)
                res_b = cli_mod._seal_secondary_mobile_device(
                    secrets_dir=secrets_dir,
                    owner_email="owner@example.com",
                    raw_nickname="tab9",
                    relay_url=named_http,
                    output_path=out_dir / "tab9.apk",
                    verify_only=True,
                )
                self.assertTrue(res_b["ok"])
                tab9_vault = json.loads((secrets_dir / "mobile_pairing_vault_tab9.json").read_text(encoding="utf-8"))
                self.assertEqual(tab9_vault["relay_ws_url"], "")
                self.assertEqual(tab9_vault["tunnel_ws_url"], named_ws)
                # Case C: Explicit Quick Tunnel --relay-url overrides stale desktop_relay_config tunnel URL,
                # and strips trailing FQDN dot / default :443 port cleanly!
                fresh_qt_http = f"https://fresh-qt{QUICK_SUFFIX}.:443"
                expected_clean_qt_ws = f"wss://fresh-qt{QUICK_SUFFIX}/ws"
                res_c = cli_mod._seal_secondary_mobile_device(
                    secrets_dir=secrets_dir,
                    owner_email="owner@example.com",
                    raw_nickname="pixel9",
                    relay_url=fresh_qt_http,
                    output_path=out_dir / "pixel9.apk",
                    verify_only=True,
                )
                self.assertTrue(res_c["ok"])
                pixel9_vault = json.loads((secrets_dir / "mobile_pairing_vault_pixel9.json").read_text(encoding="utf-8"))
                self.assertEqual(pixel9_vault["relay_ws_url"], "")
                self.assertEqual(pixel9_vault["tunnel_ws_url"], expected_clean_qt_ws)
                manifest_c = json.loads(Path(res_c["manifest_path"]).read_text(encoding="utf-8"))
                self.assertNotIn("tunnel_ws_url", manifest_c)
                self.assertTrue(manifest_c["has_tunnel_ws_url"])

                # Case D: :443 / trailing-dot named tunnel deduplication + permissive desktop_relay_config rejected
                desk_cfg_p = secrets_dir / "desktop_relay_config.json"
                desk_cfg_p.write_text(
                    json.dumps({"tunnel_http_url": "https://named-tunnel.example.org:443", "tunnel_ws_url": "wss://named-tunnel.example.org:443/ws"}),
                    encoding="utf-8",
                )
                os.chmod(desk_cfg_p, 0o600)
                dedup = cli_mod._resolve_sealed_transport_urls(
                    secrets_dir,
                    relay_url="https://named-tunnel.example.org.",
                    inherit_from_primary=True,
                )
                self.assertEqual(dedup["relay_ws_url"], "")
                self.assertEqual(dedup["tunnel_ws_url"], "wss://named-tunnel.example.org/ws")

                if os.name == "posix":
                    os.chmod(desk_cfg_p, 0o644)
                    self.assertEqual(
                        cli_mod._read_optional_json_dict(desk_cfg_p, label="desktop relay config"),
                        {},
                    )
                    os.chmod(desk_cfg_p, 0o600)

                # Userinfo URLs MUST remain rejected fail-closed (never stripped by canonicalization)
                with self.assertRaises(SystemExit):
                    cli_mod._derive_optional_url_pair("", "wss://user:pass@relay.example.com/ws")
            finally:
                if prev_xdg is None:
                    os.environ.pop("XDG_CONFIG_HOME", None)
                else:
                    os.environ["XDG_CONFIG_HOME"] = prev_xdg

    def test_02_resolve_signing_keystore_canonical_xdg_and_security_guards(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            secrets_dir = root / "secrets"
            secrets_dir.mkdir(mode=0o700)
            xdg = root / "xdg"
            canon_dir = xdg / "chaos-control" / ".secrets"
            canon_dir.mkdir(parents=True, mode=0o700)
            os.chmod(canon_dir, 0o700)

            p12 = canon_dir / "chaos-control-release-signing.p12"
            meta = canon_dir / "chaos-control-release-signing.json"
            secret_pw = "pass-" + secrets.token_hex(12)
            p12.write_bytes(b"canonical-p12-stub")
            os.chmod(p12, 0o600)
            meta.write_text(
                json.dumps({"keystore_password": secret_pw, "key_alias": "cc_release"}),
                encoding="utf-8",
            )
            os.chmod(meta, 0o600)

            prev_xdg = os.environ.get("XDG_CONFIG_HOME")
            prev_pass = os.environ.get("CHAOS_KS_PASS")
            os.environ["XDG_CONFIG_HOME"] = str(xdg)
            os.environ.pop("CHAOS_KS_PASS", None)
            try:
                # 1. Resolves canonical ~/.config/chaos-control/.secrets/chaos-control-release-signing.p12
                got_p12, got_pw, got_alias = cli_mod._resolve_signing_keystore(secrets_dir)
                self.assertEqual(got_p12, p12.resolve())
                self.assertEqual(got_pw, secret_pw)
                self.assertEqual(got_alias, "cc_release")
                self.assertFalse((secrets_dir / "android_release_keystore.p12").exists())

                # 2. Explicit --existing-p12 reads sibling .json metadata when CHAOS_KS_PASS unset
                got_p12_e, got_pw_e, got_alias_e = cli_mod._resolve_signing_keystore(
                    secrets_dir, existing_p12=str(p12)
                )
                self.assertEqual(got_p12_e, p12.resolve())
                self.assertEqual(got_pw_e, secret_pw)
                self.assertEqual(got_alias_e, "cc_release")

                # 3. Fail-closed on overly permissive file/dir mode (POSIX)
                if os.name == "posix":
                    os.chmod(p12, 0o644)
                    with self.assertRaises(PermissionError):
                        cli_mod._resolve_signing_keystore(secrets_dir)
                    os.chmod(p12, 0o600)

                    os.chmod(canon_dir, 0o755)
                    with self.assertRaises(PermissionError):
                        cli_mod._resolve_signing_keystore(secrets_dir)
                    os.chmod(canon_dir, 0o700)

                # 4. Fail-closed on conflicting key_alias + alias
                meta.write_text(
                    json.dumps({"keystore_password": secret_pw, "key_alias": "a", "alias": "b"}),
                    encoding="utf-8",
                )
                os.chmod(meta, 0o600)
                with self.assertRaises(ValueError):
                    cli_mod._resolve_signing_keystore(secrets_dir)

                # 5. Fail-closed when .json metadata is missing alongside .p12
                meta.unlink()
                with self.assertRaises(FileNotFoundError):
                    cli_mod._resolve_signing_keystore(secrets_dir)

                # 6. Fail-closed on symlinked .p12
                p12.unlink()
                real_target = root / "real.p12"
                real_target.write_bytes(b"real-p12")
                os.chmod(real_target, 0o600)
                p12.symlink_to(real_target)
                meta.write_text(json.dumps({"keystore_password": secret_pw}), encoding="utf-8")
                os.chmod(meta, 0o600)
                with self.assertRaises(PermissionError):
                    cli_mod._resolve_signing_keystore(secrets_dir)
                with self.assertRaises(PermissionError):
                    cli_mod._resolve_signing_keystore(secrets_dir, existing_p12=str(p12))

                # 6b. Fail-closed on --existing-p12 with permissive 0644 mode and --keystore-alias option injection
                os.chmod(real_target, 0o644)
                with self.assertRaises(PermissionError):
                    cli_mod._resolve_signing_keystore(secrets_dir, existing_p12=str(real_target))
                os.chmod(real_target, 0o600)
                with self.assertRaises(ValueError):
                    cli_mod._resolve_signing_keystore(
                        secrets_dir, existing_p12=str(real_target), keystore_alias="-bad"
                    )
                with self.assertRaises(ValueError):
                    cli_mod._resolve_signing_keystore(secrets_dir, keystore_alias="-bad")

                # 7. Clean fallback to secrets_dir/android_release_keystore.p12 when canonical dir absent
                os.environ["XDG_CONFIG_HOME"] = str(root / "xdg_missing")
                fb_p12, fb_pw, fb_alias = cli_mod._resolve_signing_keystore(secrets_dir)
                self.assertEqual(fb_p12, secrets_dir / "android_release_keystore.p12")
                self.assertTrue(fb_p12.is_file())
                self.assertGreaterEqual(len(fb_pw), 32)
                self.assertEqual(fb_alias, cli_mod.KEYSTORE_ALIAS)
            finally:
                if prev_xdg is None:
                    os.environ.pop("XDG_CONFIG_HOME", None)
                else:
                    os.environ["XDG_CONFIG_HOME"] = prev_xdg
                if prev_pass is None:
                    os.environ.pop("CHAOS_KS_PASS", None)
                else:
                    os.environ["CHAOS_KS_PASS"] = prev_pass

    def test_03_tunnel_publisher_per_named_devices_ccb1_isolation_and_rotation(self) -> None:
        host_a = f"rot-one{QUICK_SUFFIX}"
        host_b = f"rot-two{QUICK_SUFFIX}"

        with tempfile.TemporaryDirectory() as td, _MockNtfyServer() as ntfy:
            root = Path(td)
            secrets_dir = root / "secrets"
            out_dir = root / "dist"
            prev_xdg = os.environ.get("XDG_CONFIG_HOME")
            os.environ["XDG_CONFIG_HOME"] = str(root / "xdg_empty")
            try:
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    rc = cli_mod.main([
                        "init-and-seal",
                        "--owner-email", "owner@example.com",
                        "--relay-url", f"https://{host_a}",
                        "--device-nickname", "phone",
                        "--secrets-dir", str(secrets_dir),
                        "--output", str(out_dir / "phone.apk"),
                        "--verify-only",
                    ])
                self.assertEqual(rc, 0)

                for nick in ("op13", "tab9", "oldphone"):
                    cli_mod._seal_secondary_mobile_device(
                        secrets_dir=secrets_dir,
                        owner_email="owner@example.com",
                        raw_nickname=nick,
                        relay_url=f"https://{host_a}",
                        output_path=out_dir / f"{nick}.apk",
                        verify_only=True,
                    )

                vault = cc.generate_owner_vault(secrets_dir)
                reg = DeviceRegistry(vault)
                reg.revoke_device("oldphone")

                primary_key = bytes(vault["e2ee_master_key"])
                op13_vault_path = secrets_dir / "mobile_pairing_vault_op13.json"
                tab9_vault_path = secrets_dir / "mobile_pairing_vault_tab9.json"
                old_vault_path = secrets_dir / "mobile_pairing_vault_oldphone.json"
                op13_key = bytes.fromhex(json.loads(op13_vault_path.read_text(encoding="utf-8"))["e2ee_master_key_hex"])
                tab9_key = bytes.fromhex(json.loads(tab9_vault_path.read_text(encoding="utf-8"))["e2ee_master_key_hex"])
                old_key = bytes.fromhex(json.loads(old_vault_path.read_text(encoding="utf-8"))["e2ee_master_key_hex"])

                topic_primary = derive_ccb1_ntfy_topic(primary_key, vault["owner_hash"])
                topic_op13 = derive_ccb1_ntfy_topic(op13_key, vault["owner_hash"])
                topic_tab9 = derive_ccb1_ntfy_topic(tab9_key, vault["owner_hash"])
                topic_old = derive_ccb1_ntfy_topic(old_key, vault["owner_hash"])
                self.assertEqual(len({topic_primary, topic_op13, topic_tab9, topic_old}), 4)

                fake_proc = _FakeProc()
                fake_proc.stderr.push(f"INF | https://{host_a} |\n")
                stop_ev = threading.Event()
                stderr_buf = io.StringIO()

                def _driver() -> None:
                    if ntfy.wait_for_topic_count(topic_op13, 1, timeout=6.0):
                        fake_proc.stderr.push(f"INF | https://{host_b} |\n")
                        ntfy.wait_for_topic_count(topic_op13, 2, timeout=6.0)
                    stop_ev.set()

                thr = threading.Thread(target=_driver, daemon=True)
                thr.start()
                with contextlib.redirect_stderr(stderr_buf):
                    rc_sup = tunnel_mod.run_tunnel_supervisor(
                        secrets_dir=secrets_dir,
                        local_port=10000,
                        mode="quick",
                        ntfy_base_url=ntfy.base_url,
                        refresh_interval_s=3600.0,
                        stop_event=stop_ev,
                        popen_factory=lambda *a, **k: fake_proc,
                    )
                thr.join(timeout=2.0)
                self.assertEqual(rc_sup, 0)

                # Zero revoked publishes; exact isolated publishes for primary, op13, tab9
                self.assertEqual(len(ntfy.by_topic.get(topic_old, [])), 0)
                self.assertGreaterEqual(len(ntfy.by_topic.get(topic_primary, [])), 2)
                self.assertGreaterEqual(len(ntfy.by_topic.get(topic_op13, [])), 2)
                self.assertGreaterEqual(len(ntfy.by_topic.get(topic_tab9, [])), 2)

                # Zero URL/topic/key leak in logs
                logs = stderr_buf.getvalue()
                for forbidden in (host_a, host_b, topic_primary, topic_op13, topic_tab9):
                    self.assertNotIn(forbidden, logs)

                # Cross-device cryptographic isolation proofs
                op13_msg_2 = ntfy.by_topic[topic_op13][-1]
                tab9_msg_2 = ntfy.by_topic[topic_tab9][-1]
                prim_msg_2 = ntfy.by_topic[topic_primary][-1]

                dec_op13 = decode_ccb1_beacon(op13_msg_2, e2ee_master_key=op13_key, owner_hash=vault["owner_hash"])
                dec_tab9 = decode_ccb1_beacon(tab9_msg_2, e2ee_master_key=tab9_key, owner_hash=vault["owner_hash"])
                self.assertEqual(dec_op13.seq, 2)
                self.assertEqual(dec_op13.device_nickname, "op13")
                self.assertEqual(dec_op13.transports[0].kind, "tunnel")
                self.assertEqual(dec_op13.transports[0].ws_url, f"wss://{host_b}/ws")
                self.assertEqual(dec_tab9.seq, 2)
                self.assertEqual(dec_tab9.device_nickname, "tab9")

                # Primary key MUST NOT decrypt op13; op13 key MUST NOT decrypt primary or tab9
                for bad_tok, bad_key in (
                    (op13_msg_2, primary_key),
                    (op13_msg_2, tab9_key),
                    (tab9_msg_2, primary_key),
                    (tab9_msg_2, op13_key),
                    (prim_msg_2, op13_key),
                ):
                    with self.assertRaises(cc.ChaosSecurityError):
                        decode_ccb1_beacon(bad_tok, e2ee_master_key=bad_key, owner_hash=vault["owner_hash"])

                # Vault file updated atomically with op13's OWN beacon (never primary's!)
                op13_doc_after = json.loads(op13_vault_path.read_text(encoding="utf-8"))
                self.assertEqual(op13_doc_after["tunnel_ws_url"], f"wss://{host_b}/ws")
                self.assertEqual(op13_doc_after["ccb1_beacon"], op13_msg_2)
                self.assertEqual(op13_doc_after["ccb1_seq"], 2)
                self.assertNotEqual(op13_doc_after["ccb1_beacon"], prim_msg_2)
                if os.name == "posix":
                    self.assertEqual(stat.S_IMODE(os.lstat(op13_vault_path).st_mode), 0o600)

                # Partial named-device publish failure isolates other devices and marks ok=False for retry
                call_count = 0

                def _flaky_pub(tok: str, *, e2ee_master_key: bytes, owner_hash: str, ntfy_base_url: str) -> dict[str, Any]:
                    nonlocal call_count
                    call_count += 1
                    if e2ee_master_key == op13_key:
                        raise cc.ChaosSecurityError("CCB1_PUBLISH_FAILED", "simulated 503")
                    return {"ok": True, "http_status": 200}

                flaky_res = tunnel_mod.build_and_publish_tunnel_beacon(
                    secrets_dir=secrets_dir,
                    tunnel_http_url=f"https://{host_b}",
                    ntfy_base_url=ntfy.base_url,
                    publish_fn=_flaky_pub,
                )
                self.assertFalse(flaky_res["ok"])
                self.assertEqual(flaky_res["named_devices_failed"], 1)
                self.assertEqual(flaky_res["named_devices_published"], 1)
                self.assertEqual(call_count, 3)

                # Security guard: dry_run=True MUST NOT mutate vaults, desktop config, or beacon seq state
                op13_bytes_before_dry = op13_vault_path.read_bytes()
                state_before_dry = (secrets_dir / "ccb1_beacon_state.json").read_bytes()
                dry_res = tunnel_mod.build_and_publish_tunnel_beacon(
                    secrets_dir=secrets_dir,
                    tunnel_http_url=f"https://dry-only{QUICK_SUFFIX}",
                    ntfy_base_url=ntfy.base_url,
                    dry_run=True,
                )
                self.assertTrue(dry_res["ok"])
                self.assertTrue(dry_res["dry_run"])
                self.assertEqual(dry_res["named_vaults_updated"], 0)
                self.assertEqual(op13_vault_path.read_bytes(), op13_bytes_before_dry)
                self.assertEqual((secrets_dir / "ccb1_beacon_state.json").read_bytes(), state_before_dry)

                # Security guard: desktop_relay_config with quick-tunnel in relay_ws_url is NOT broadcast as KIND_RELAY
                desk_path = secrets_dir / "desktop_relay_config.json"
                desk_doc_qt = json.loads(desk_path.read_text(encoding="utf-8"))
                desk_doc_qt["relay_http_url"] = f"https://{host_a}"
                desk_doc_qt["relay_ws_url"] = f"wss://{host_a}/ws"
                desk_path.write_text(json.dumps(desk_doc_qt), encoding="utf-8")
                os.chmod(desk_path, 0o600)
                qt_filter_res = tunnel_mod.build_and_publish_tunnel_beacon(
                    secrets_dir=secrets_dir,
                    tunnel_http_url=f"https://{host_b}",
                    ntfy_base_url=ntfy.base_url,
                    dry_run=True,
                )
                dec_filtered = decode_ccb1_beacon(
                    qt_filter_res["beacon"],
                    e2ee_master_key=primary_key,
                    owner_hash=vault["owner_hash"],
                )
                self.assertEqual([t.kind for t in dec_filtered.transports], ["tunnel"])

                # Security guard: missing owner_hash or spki_sha256 in named vault skipped fail-closed
                tab9_orig = json.loads(tab9_vault_path.read_text(encoding="utf-8"))
                tab9_no_oh = dict(tab9_orig)
                tab9_no_oh.pop("owner_hash", None)
                tab9_vault_path.write_text(json.dumps(tab9_no_oh), encoding="utf-8")
                os.chmod(tab9_vault_path, 0o600)
                self.assertEqual(
                    [t[0] for t in tunnel_mod.load_named_mobile_beacon_targets(
                        secrets_dir, owner_hash=vault["owner_hash"], primary_key=primary_key
                    )],
                    ["op13"],
                )
                tab9_no_spki = dict(tab9_orig)
                tab9_no_spki["device_spki_sha256"] = ""
                tab9_vault_path.write_text(json.dumps(tab9_no_spki), encoding="utf-8")
                os.chmod(tab9_vault_path, 0o600)
                self.assertEqual(
                    [t[0] for t in tunnel_mod.load_named_mobile_beacon_targets(
                        secrets_dir, owner_hash=vault["owner_hash"], primary_key=primary_key
                    )],
                    ["op13"],
                )
                tab9_vault_path.write_text(json.dumps(tab9_orig), encoding="utf-8")
                os.chmod(tab9_vault_path, 0o600)

                # Security guard: missing owner_signing_pub.spki.b64 fails closed (0 named devices)
                pub_path = secrets_dir / "owner_signing_pub.spki.b64"
                pub_bytes = pub_path.read_bytes()
                pub_path.unlink()
                self.assertEqual(
                    tunnel_mod.load_named_mobile_beacon_targets(
                        secrets_dir, owner_hash=vault["owner_hash"], primary_key=primary_key
                    ),
                    [],
                )
                pub_path.write_bytes(pub_bytes)
                os.chmod(pub_path, 0o600)

                # Security guard: named device whose SPKI is in revoked_spkis is skipped fail-closed
                reg_path = secrets_dir / "registry.json"
                reg_backup = reg_path.read_bytes()
                reg_for_rev = json.loads(reg_backup.decode("utf-8"))
                reg_for_rev["revoked_spkis"] = [tab9_orig["device_spki_sha256"]]
                reg_for_rev.pop("sig_b64", None)
                unsigned_bytes = json.dumps(
                    reg_for_rev, sort_keys=True, separators=(",", ":"), ensure_ascii=False
                ).encode("utf-8")
                reg_for_rev["sig_b64"] = __import__("base64").b64encode(
                    cc.ecdsa_p256_sign(
                        str(vault["signing_priv_pem"]),
                        tunnel_mod.REGISTRY_SIG_DOMAIN + unsigned_bytes,
                    )
                ).decode("ascii")
                reg_path.write_text(json.dumps(reg_for_rev), encoding="utf-8")
                os.chmod(reg_path, 0o600)
                self.assertEqual(
                    [t[0] for t in tunnel_mod.load_named_mobile_beacon_targets(
                        secrets_dir, owner_hash=vault["owner_hash"], primary_key=primary_key
                    )],
                    ["op13"],
                )
                reg_path.write_bytes(reg_backup)
                os.chmod(reg_path, 0o600)

                # Security guard: concurrent --rotate during publish MUST NOT overwrite rotated vault with stale key beacon
                op13_before_rot = json.loads(op13_vault_path.read_text(encoding="utf-8"))
                rotated_new_key = "aa" * 32

                def _rotate_mid_publish(tok: str, *, e2ee_master_key: bytes, owner_hash: str, ntfy_base_url: str) -> dict[str, Any]:
                    if e2ee_master_key == op13_key:
                        cur = json.loads(op13_vault_path.read_text(encoding="utf-8"))
                        cur["e2ee_master_key_hex"] = rotated_new_key
                        cur["ccb1_beacon"] = "CCB1.rotated_new_device_beacon"
                        cur["ccb1_seq"] = 0
                        op13_vault_path.write_text(json.dumps(cur), encoding="utf-8")
                        os.chmod(op13_vault_path, 0o600)
                    return {"ok": True, "http_status": 200}

                rot_pub_res = tunnel_mod.build_and_publish_tunnel_beacon(
                    secrets_dir=secrets_dir,
                    tunnel_http_url=f"https://{host_b}",
                    ntfy_base_url=ntfy.base_url,
                    publish_fn=_rotate_mid_publish,
                )
                self.assertTrue(rot_pub_res["ok"])
                op13_after_rot = json.loads(op13_vault_path.read_text(encoding="utf-8"))
                self.assertEqual(op13_after_rot["e2ee_master_key_hex"], rotated_new_key)
                self.assertEqual(op13_after_rot["ccb1_beacon"], "CCB1.rotated_new_device_beacon")
                op13_vault_path.write_text(json.dumps(op13_before_rot), encoding="utf-8")
                os.chmod(op13_vault_path, 0o600)

                # Security guard: partial failure with skip_targets avoids re-publishing primary/healthy targets
                retry_calls: list[bytes] = []

                def _retry_pub(tok: str, *, e2ee_master_key: bytes, owner_hash: str, ntfy_base_url: str) -> dict[str, Any]:
                    retry_calls.append(e2ee_master_key)
                    return {"ok": True, "http_status": 200}

                retry_res = tunnel_mod.build_and_publish_tunnel_beacon(
                    secrets_dir=secrets_dir,
                    tunnel_http_url=f"https://{host_b}",
                    ntfy_base_url=ntfy.base_url,
                    publish_fn=_retry_pub,
                    skip_targets={"__primary__", "tab9"},
                )
                self.assertTrue(retry_res["ok"])
                self.assertEqual(retry_calls, [op13_key])

                # Security guard: symlinked named vault skipped fail-closed
                tab9_backup = tab9_vault_path.read_bytes()
                tab9_vault_path.unlink()
                tab9_vault_path.symlink_to(secrets_dir / "mobile_pairing_vault_v2.json")
                targets_sym = tunnel_mod.load_named_mobile_beacon_targets(
                    secrets_dir, owner_hash=vault["owner_hash"], primary_key=primary_key
                )
                self.assertEqual([t[0] for t in targets_sym], ["op13"])
                tab9_vault_path.unlink()
                tab9_vault_path.write_bytes(tab9_backup)
                os.chmod(tab9_vault_path, 0o600)

                # Security guard: tampered registry.json ECDSA signature skips ALL named devices fail-closed
                reg_path = secrets_dir / "registry.json"
                reg_doc = json.loads(reg_path.read_text(encoding="utf-8"))
                reg_doc["named_devices"]["op13"]["aliases"] = ["tampered"]
                reg_path.write_text(json.dumps(reg_doc), encoding="utf-8")
                os.chmod(reg_path, 0o600)
                targets_tampered = tunnel_mod.load_named_mobile_beacon_targets(
                    secrets_dir, owner_hash=vault["owner_hash"], primary_key=primary_key
                )
                self.assertEqual(targets_tampered, [])
            finally:
                if prev_xdg is None:
                    os.environ.pop("XDG_CONFIG_HOME", None)
                else:
                    os.environ["XDG_CONFIG_HOME"] = prev_xdg

    def test_04_jdk17_chaos_config_store_in_place_upgrade_migration_and_e2e_ccb1(self) -> None:
        if not shutil.which("javac") or not shutil.which("java"):
            self.skipTest("JDK 17 javac/java unavailable")

        qt_old_host = f"old-qt{QUICK_SUFFIX}"
        qt_new_host = f"new-qt{QUICK_SUFFIX}"
        qt_rot_host = f"rot-qt{QUICK_SUFFIX}"
        relay_secret = "11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff"

        with tempfile.TemporaryDirectory() as td, _MockNtfyServer() as ntfy:
            root = Path(td)
            secrets_dir = root / "secrets"
            out_dir = root / "dist"
            prev_xdg = os.environ.get("XDG_CONFIG_HOME")
            os.environ["XDG_CONFIG_HOME"] = str(root / "xdg_empty")
            try:
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    rc = cli_mod.main([
                        "init-and-seal",
                        "--owner-email", "owner@example.com",
                        "--relay-url", "https://relay.example.com",
                        "--device-nickname", "phone",
                        "--secrets-dir", str(secrets_dir),
                        "--output", str(out_dir / "phone.apk"),
                        "--verify-only",
                    ])
                self.assertEqual(rc, 0)
                cli_mod._seal_secondary_mobile_device(
                    secrets_dir=secrets_dir,
                    owner_email="owner@example.com",
                    raw_nickname="op13",
                    relay_url=f"https://{qt_new_host}",
                    output_path=out_dir / "op13.apk",
                    verify_only=True,
                )
                # Publish rotated Quick Tunnel URL for BOTH primary + op13 to mock ntfy
                pub_res = tunnel_mod.build_and_publish_tunnel_beacon(
                    secrets_dir=secrets_dir,
                    tunnel_http_url=f"https://{qt_rot_host}",
                    ntfy_base_url=ntfy.base_url,
                )
                self.assertTrue(pub_res["ok"])
                self.assertEqual(pub_res["named_devices_published"], 1)

                vault = cc.generate_owner_vault(secrets_dir)
                primary_vault = json.loads((secrets_dir / "mobile_pairing_vault_v2.json").read_text(encoding="utf-8"))
                op13_vault = json.loads((secrets_dir / "mobile_pairing_vault_op13.json").read_text(encoding="utf-8"))
            finally:
                if prev_xdg is None:
                    os.environ.pop("XDG_CONFIG_HOME", None)
                else:
                    os.environ["XDG_CONFIG_HOME"] = prev_xdg

            stubs_dir = root / "stubs"
            stub_paths = _write_minimal_android_stubs(stubs_dir)

            def _compile_apk_variant(
                name: str,
                *,
                nick: str,
                ws_url: str,
                tunnel_ws: str,
                lan_ws: str,
                e2ee_hex: str,
                dev_spki: str,
                ccb1: str,
                harness_src: str,
            ) -> Path:
                v_src = root / name / "src"
                v_cls = root / name / "cls"
                v_src.mkdir(parents=True, exist_ok=True)
                v_cls.mkdir(parents=True, exist_ok=True)

                sealed_cfg = cli_mod.render_sealed_config_java(
                    owner_hash=vault["owner_hash"],
                    owner_spki_b64=vault["owner_pub_spki_b64"],
                    relay_spki_pin="a" * 64,
                    relay_next_spki_pin="b" * 64,
                    queue_folder_hash="c" * 64,
                    device_nickname=nick,
                )
                sealed_def = cli_mod.render_sealed_pairing_defaults_java(
                    ws_url=ws_url,
                    secret_hex=relay_secret,
                    e2ee_key_hex=e2ee_hex,
                    device_nickname=nick,
                    device_spki_sha256=dev_spki,
                    tunnel_ws_url=tunnel_ws,
                    lan_ws_url=lan_ws,
                    ccb1_beacon=ccb1,
                    ccb1_auto_fetch_enabled=True,
                )
                (v_src / "SealedConfig.java").write_text(sealed_cfg, encoding="utf-8")
                (v_src / "SealedPairingDefaults.java").write_text(sealed_def, encoding="utf-8")
                for java_name in ("ChaosConfigStore.java", "MultiTransportFailover.java", "Ccb1BeaconFetcher.java"):
                    (v_src / java_name).write_text((ANDROID_PKG_DIR / java_name).read_text(encoding="utf-8"), encoding="utf-8")
                (v_src / "UpgradeHarness.java").write_text(harness_src, encoding="utf-8")

                cmd = [
                    "javac",
                    "--release",
                    "17",
                    "-encoding",
                    "UTF-8",
                    "-d",
                    str(v_cls),
                    *[str(p) for p in stub_paths],
                    str(v_src / "SealedConfig.java"),
                    str(v_src / "SealedPairingDefaults.java"),
                    str(v_src / "ChaosConfigStore.java"),
                    str(v_src / "MultiTransportFailover.java"),
                    str(v_src / "Ccb1BeaconFetcher.java"),
                    str(v_src / "UpgradeHarness.java"),
                ]
                proc = subprocess.run(cmd, capture_output=True, text=True)
                self.assertEqual(proc.returncode, 0, msg=f"javac {name} failed:\n{proc.stderr}")
                return v_cls

            harness_template = r"""package org.automatest.chaoscontrol;

import android.content.SharedPreferences;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;

public final class UpgradeHarness {
    static final class FilePrefs implements SharedPreferences {
        final Path file;
        final Properties props = new Properties();
        FilePrefs(Path file) throws IOException {
            this.file = file;
            if (Files.exists(file)) {
                try (Reader r = Files.newBufferedReader(file, StandardCharsets.UTF_8)) {
                    props.load(r);
                }
            }
        }
        synchronized void save() {
            try (Writer w = Files.newBufferedWriter(file, StandardCharsets.UTF_8)) {
                props.store(w, "prefs");
            } catch (IOException e) {
                throw new UncheckedIOException(e);
            }
        }
        @Override public synchronized String getString(String k, String d) {
            return props.containsKey(k) ? props.getProperty(k) : d;
        }
        @Override public synchronized boolean getBoolean(String k, boolean d) {
            return props.containsKey(k) ? Boolean.parseBoolean(props.getProperty(k)) : d;
        }
        @Override public synchronized long getLong(String k, long d) {
            if (!props.containsKey(k)) return d;
            try { return Long.parseLong(props.getProperty(k)); } catch (NumberFormatException e) { return d; }
        }
        @Override public Editor edit() {
            return new Editor() {
                final Map<String, String> staged = new LinkedHashMap<>();
                @Override public Editor putString(String k, String v) { staged.put(k, v == null ? "" : v); return this; }
                @Override public Editor putBoolean(String k, boolean v) { staged.put(k, Boolean.toString(v)); return this; }
                @Override public Editor putLong(String k, long v) { staged.put(k, Long.toString(v)); return this; }
                @Override public void apply() { commit(); }
                @Override public boolean commit() {
                    synchronized (FilePrefs.this) {
                        for (Map.Entry<String, String> e : staged.entrySet()) {
                            props.setProperty(e.getKey(), e.getValue());
                        }
                        save();
                    }
                    return true;
                }
            };
        }
    }

    static void eq(Object expected, Object actual, String msg) {
        if (!Objects.equals(expected, actual)) {
            throw new AssertionError(msg + ": expected=" + expected + " actual=" + actual);
        }
    }
    static void check(boolean cond, String msg) {
        if (!cond) throw new AssertionError(msg);
    }

    public static void main(String[] args) throws Exception {
        String step = args[0];
        Path prefsFile = Paths.get(args[1]);
        FilePrefs prefs = new FilePrefs(prefsFile);
        ChaosConfigStore store = new ChaosConfigStore(prefs);

        if ("step1_phone_fresh".equals(step)) {
            eq("phone", store.deviceNickname(), "initial phone nickname");
            eq("wss://relay.example.com/ws", store.wsUrl(), "initial phone relay wsUrl");
            // Simulate live state accrued on phone before in-place adb install -r -d
            store.updateCcb1Cursor(9L, System.currentTimeMillis());
            store.setStickyLkg("relay", "wss://relay.example.com/ws", System.currentTimeMillis());
            store.setSubslotDeviceId("sub-phone");
        } else if ("step2_upgrade_to_op13".equals(step)) {
            String expectedTunnel = args[2];
            String ntfyUrl = args[3];
            String expectedRotatedTunnel = args[4];
            eq("op13", store.deviceNickname(), "migrated nickname phone -> op13");
            eq("", store.wsUrl(), "stale phone relay ws_url cleared on op13 switch");
            eq(expectedTunnel, store.tunnelWsUrl(), "op13 sealed tunnel_ws_url applied");
            eq(0L, store.ccb1LastSeq(), "stale phone ccb1 cursor reset on identity switch");
            eq("", store.lkgKind(), "stale phone sticky LKG reset on identity switch");
            eq("", store.subslotDeviceId(), "stale phone subslot reset on identity switch");

            long nowMs = System.currentTimeMillis();
            List<MultiTransportFailover.Candidate> cands = MultiTransportFailover.buildCandidates(
                    store.wsUrl(), store.tunnelWsUrl(), store.lanWsUrl(), store.ccb1Beacon(),
                    store.e2eeKeyBytesOrNull(), SealedConfig.OWNER_SUB_PBKDF2_SHA256, nowMs);
            check(!cands.isEmpty(), "op13 has transport candidates");
            for (MultiTransportFailover.Candidate c : cands) {
                eq(MultiTransportFailover.KIND_TUNNEL, c.kind, "op13 candidate must be KIND_TUNNEL, never KIND_RELAY");
            }

            // Real E2E fetch from mock ntfy server where chaos_control_tunnel.py published rotated op13 beacon
            Ccb1BeaconFetcher fetcher = new Ccb1BeaconFetcher(ntfyUrl, 0L, 4000, 5000);
            fetcher.seedCursor(store.ccb1LastSeq(), store.ccb1LastTsMs());
            Ccb1BeaconFetcher.FetchResult fr = fetcher.fetchNow(
                    store.e2eeKeyBytesOrNull(), SealedConfig.OWNER_SUB_PBKDF2_SHA256, nowMs);
            eq(Ccb1BeaconFetcher.Status.UPDATED, fr.status, "op13 fetched rotated CCB1 beacon from ntfy");
            eq(expectedRotatedTunnel, fr.tunnelWsUrl, "op13 rotated tunnel URL decoded from isolated ntfy topic");
            store.updateFailoverTransports(fr.tunnelWsUrl, null, fr.beaconToken);
            store.updateCcb1Cursor(fr.seq, fr.tsMs);

            // Simulate user-explicit manual overrides on op13
            store.setDeviceNickname("op13_custom");
            store.updateConnection("wss://manual-relay.example.org/ws", store.secretHex(), false);
        } else if ("step3_same_apk_restart_preserves_overrides".equals(step)) {
            String expectedRotatedTunnel = args[2];
            eq("op13_custom", store.deviceNickname(), "manual nickname override preserved when defaults unchanged");
            eq("wss://manual-relay.example.org/ws", store.wsUrl(), "manual ws_url override preserved when defaults unchanged");
            eq(expectedRotatedTunnel, store.tunnelWsUrl(), "fetched tunnel_ws_url preserved when defaults unchanged");
        } else if ("step4_same_identity_defaults_changed".equals(step)) {
            String expectedNewSealedTunnel = args[2];
            eq("op13_custom", store.deviceNickname(), "manual nickname preserved on same-identity upgrade");
            eq("wss://manual-relay.example.org/ws", store.wsUrl(), "manual non-tunnel ws_url preserved on same-identity upgrade");
            String lastSealedTunnel = prefs.getString(ChaosConfigStore.KEY_LAST_SEALED_TUNNEL_WS_URL, "");
            eq(expectedNewSealedTunnel, lastSealedTunnel, "last_sealed_tunnel_ws_url updated");
        } else if ("step5_prefix_buggy_quick_tunnel_in_ws_cleared".equals(step)) {
            String expectedTunnel = args[2];
            eq("", store.wsUrl(), "pre-fix misclassified quick-tunnel ws_url cleared on upgrade");
            eq(expectedTunnel, store.tunnelWsUrl(), "sealed tunnel_ws_url populated on upgrade");
        } else if ("step6_vault_rotated_keys_preserved_on_same_identity_upgrade".equals(step)) {
            String rotatedE2ee = args[2];
            String rotatedSecret = args[3];
            eq(rotatedE2ee, store.e2eeKeyHex(), "vault-imported rotated e2ee_key_hex preserved on same-identity tunnel update");
            eq(rotatedSecret, store.secretHex(), "vault-imported rotated secret_hex preserved on same-identity tunnel update");
            eq(12L, store.ccb1LastSeq(), "ccb1_last_seq preserved when compiled e2ee key did not change");
        } else if ("step7_spki_only_change_preserves_ccb1_antireplay".equals(step)) {
            eq(12L, store.ccb1LastSeq(), "ccb1_last_seq preserved when only device_spki_sha256 changed with same e2ee key");
        } else if ("step8_beacon_only_identity_switch_clears_stale_urls".equals(step)) {
            eq("tab9", store.deviceNickname(), "beacon-only switch migrated nickname");
            eq("", store.wsUrl(), "beacon-only switch cleared stale ws_url");
            eq("", store.tunnelWsUrl(), "beacon-only switch cleared stale tunnel_ws_url");
            eq("", store.lanWsUrl(), "beacon-only switch cleared stale lan_ws_url");
            eq("", store.cachedPeersJson(), "identity switch cleared stale cached_peers_json");
            eq("", store.lastTransportBanner(), "identity switch cleared stale last_transport_banner");
        } else if ("step9_owner_switch_blank_defaults_clears_old_owner_state".equals(step)) {
            eq("", store.e2eeKeyHex(), "owner switch with blank defaults cleared old e2ee_key_hex");
            eq("", store.secretHex(), "owner switch with blank defaults cleared old secret_hex");
            eq("", store.deviceSpkiSha256(), "owner switch with blank defaults cleared old device_spki_sha256");
            eq("", store.wsUrl(), "owner switch with blank defaults cleared old ws_url");
            eq("", store.tunnelWsUrl(), "owner switch with blank defaults cleared old tunnel_ws_url");
            eq("", store.ccb1Beacon(), "owner switch with blank defaults cleared old ccb1_beacon");
            eq(0L, store.ccb1LastSeq(), "owner switch with blank defaults reset ccb1_last_seq");
            eq("", store.lkgKind(), "owner switch with blank defaults cleared sticky LKG");
        } else if ("step10_same_identity_removed_tunnel_cleared".equals(step)) {
            eq("", store.tunnelWsUrl(), "same-identity removal of sealed tunnel default cleared untouched tunnel_ws_url");
            eq("wss://relay.example.com/ws", store.wsUrl(), "remaining sealed ws_url adopted");
        } else {
            throw new IllegalArgumentException("Unknown step: " + step);
        }
    }
}
"""

            prefs_file = root / "prefs.properties"
            cls_phone = _compile_apk_variant(
                "apk_phone",
                nick="phone",
                ws_url="wss://relay.example.com/ws",
                tunnel_ws="",
                lan_ws="",
                e2ee_hex=primary_vault["e2ee_master_key_hex"],
                dev_spki=primary_vault["device_spki_sha256"],
                ccb1=primary_vault.get("ccb1_beacon", ""),
                harness_src=harness_template,
            )
            cls_op13_v1 = _compile_apk_variant(
                "apk_op13_v1",
                nick="op13",
                ws_url="",
                tunnel_ws=f"wss://{qt_new_host}/ws",
                lan_ws="",
                e2ee_hex=op13_vault["e2ee_master_key_hex"],
                dev_spki=op13_vault["device_spki_sha256"],
                ccb1="",
                harness_src=harness_template,
            )
            cls_op13_v2 = _compile_apk_variant(
                "apk_op13_v2",
                nick="op13",
                ws_url="",
                tunnel_ws=f"wss://{qt_rot_host}/ws",
                lan_ws="",
                e2ee_hex=op13_vault["e2ee_master_key_hex"],
                dev_spki=op13_vault["device_spki_sha256"],
                ccb1="",
                harness_src=harness_template,
            )

            def _run_java(cls_dir: Path, *jargs: str) -> None:
                p = subprocess.run(
                    ["java", "-cp", str(cls_dir), "org.automatest.chaoscontrol.UpgradeHarness", *jargs],
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(p.returncode, 0, msg=f"java {jargs[0]} failed:\n{p.stdout}\n{p.stderr}")

            _run_java(cls_phone, "step1_phone_fresh", str(prefs_file))
            _run_java(
                cls_op13_v1,
                "step2_upgrade_to_op13",
                str(prefs_file),
                f"wss://{qt_new_host}/ws",
                ntfy.base_url,
                f"wss://{qt_rot_host}/ws",
            )
            _run_java(
                cls_op13_v1,
                "step3_same_apk_restart_preserves_overrides",
                str(prefs_file),
                f"wss://{qt_rot_host}/ws",
            )
            _run_java(
                cls_op13_v2,
                "step4_same_identity_defaults_changed",
                str(prefs_file),
                f"wss://{qt_rot_host}/ws",
            )

            # Scenario 5: Simulate pre-fix op13 APK that stuck quick-tunnel URL into ws_url (same op13 keys)
            legacy_prefs = root / "legacy_op13.properties"
            legacy_prefs.write_text(
                "\n".join([
                    f"ws_url=wss\\://{qt_old_host}/ws",
                    f"e2ee_key_hex={op13_vault['e2ee_master_key_hex']}",
                    f"device_spki_sha256={op13_vault['device_spki_sha256']}",
                    "device_nickname=op13",
                    f"sealed_owner_spki_b64={vault['owner_pub_spki_b64'].replace('=', '\\=')}",
                    "sealed_defaults_sha256=deadbeef",
                ])
                + "\n",
                encoding="utf-8",
            )
            _run_java(
                cls_op13_v2,
                "step5_prefix_buggy_quick_tunnel_in_ws_cleared",
                str(legacy_prefs),
                f"wss://{qt_rot_host}/ws",
            )

            # Scenario 6 & 7: Vault-imported rotated keys preserved on same-identity tunnel update,
            # and SPKI-only change with same e2ee key preserves CCB1 anti-replay cursor!
            rot_prefs = root / "rot_op13.properties"
            rotated_e2ee = "fe" * 32
            rotated_secret = "99" * 32
            rot_prefs.write_text(
                "\n".join([
                    f"ws_url=",
                    f"tunnel_ws_url=wss\\://{qt_new_host}/ws",
                    f"e2ee_key_hex={rotated_e2ee}",
                    f"secret_hex={rotated_secret}",
                    f"device_spki_sha256={op13_vault['device_spki_sha256']}",
                    "device_nickname=op13",
                    f"sealed_owner_spki_b64={vault['owner_pub_spki_b64'].replace('=', '\\=')}",
                    "sealed_defaults_sha256=oldsha",
                    f"last_sealed_e2ee_sha256={__import__('hashlib').sha256(op13_vault['e2ee_master_key_hex'].encode()).hexdigest()}",
                    f"last_sealed_device_spki_sha256={op13_vault['device_spki_sha256']}",
                    f"last_sealed_secret_sha256={__import__('hashlib').sha256(relay_secret.encode()).hexdigest()}",
                    f"last_sealed_tunnel_ws_url=wss\\://{qt_new_host}/ws",
                    "last_sealed_device_nickname=op13",
                    "ccb1_last_seq=12",
                    "ccb1_last_ts_ms=1700000000000",
                    "cached_peers_json=[{\"id\":\"stale\"}]",
                    "last_transport_banner=Connected",
                ])
                + "\n",
                encoding="utf-8",
            )
            _run_java(
                cls_op13_v2,
                "step6_vault_rotated_keys_preserved_on_same_identity_upgrade",
                str(rot_prefs),
                rotated_e2ee,
                rotated_secret,
            )

            # Scenario 7: SPKI-only change (same e2ee key) MUST keep ccb1_last_seq=12
            cls_op13_spki_only = _compile_apk_variant(
                "apk_op13_spki_only",
                nick="op13",
                ws_url="",
                tunnel_ws=f"wss://{qt_rot_host}/ws",
                lan_ws="",
                e2ee_hex=op13_vault["e2ee_master_key_hex"],
                dev_spki="77" * 32,
                ccb1="",
                harness_src=harness_template,
            )
            _run_java(cls_op13_spki_only, "step7_spki_only_change_preserves_ccb1_antireplay", str(rot_prefs))

            # Scenario 8: Beacon-only identity switch clears stale URLs, cached peers, and banner
            cls_tab9_beacon_only = _compile_apk_variant(
                "apk_tab9_beacon_only",
                nick="tab9",
                ws_url="",
                tunnel_ws="",
                lan_ws="",
                e2ee_hex="88" * 32,
                dev_spki="66" * 32,
                ccb1="CCB1.stub_beacon_only",
                harness_src=harness_template,
            )
            _run_java(cls_tab9_beacon_only, "step8_beacon_only_identity_switch_clears_stale_urls", str(rot_prefs))

            # Scenario 9: Owner switch with BLANK SealedPairingDefaults MUST still clear all old-owner secrets/state
            owner2_src = root / "apk_owner2_blank" / "src"
            owner2_cls = root / "apk_owner2_blank" / "cls"
            owner2_src.mkdir(parents=True, exist_ok=True)
            owner2_cls.mkdir(parents=True, exist_ok=True)
            _, owner2_spki_der = cc.generate_p256_keypair()
            owner2_spki_b64 = __import__("base64").b64encode(owner2_spki_der).decode("ascii")
            (owner2_src / "SealedConfig.java").write_text(
                cli_mod.render_sealed_config_java(
                    owner_hash="f" * 64,
                    owner_spki_b64=owner2_spki_b64,
                    relay_spki_pin="a" * 64,
                    relay_next_spki_pin="b" * 64,
                    queue_folder_hash="c" * 64,
                    device_nickname="",
                ),
                encoding="utf-8",
            )
            (owner2_src / "SealedPairingDefaults.java").write_text(
                cli_mod.render_sealed_pairing_defaults_java(
                    ws_url="",
                    secret_hex="",
                    e2ee_key_hex="",
                    device_nickname="",
                    device_spki_sha256="",
                ),
                encoding="utf-8",
            )
            for java_name in ("ChaosConfigStore.java", "MultiTransportFailover.java", "Ccb1BeaconFetcher.java"):
                (owner2_src / java_name).write_text((ANDROID_PKG_DIR / java_name).read_text(encoding="utf-8"), encoding="utf-8")
            (owner2_src / "UpgradeHarness.java").write_text(harness_template, encoding="utf-8")
            proc_o2 = subprocess.run(
                [
                    "javac", "--release", "17", "-encoding", "UTF-8", "-d", str(owner2_cls),
                    *[str(p) for p in stub_paths],
                    str(owner2_src / "SealedConfig.java"),
                    str(owner2_src / "SealedPairingDefaults.java"),
                    str(owner2_src / "ChaosConfigStore.java"),
                    str(owner2_src / "MultiTransportFailover.java"),
                    str(owner2_src / "Ccb1BeaconFetcher.java"),
                    str(owner2_src / "UpgradeHarness.java"),
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc_o2.returncode, 0, msg=proc_o2.stderr)
            _run_java(owner2_cls, "step9_owner_switch_blank_defaults_clears_old_owner_state", str(prefs_file))

            # Scenario 10: Same-identity removal of DEFAULT_TUNNEL_WS_URL clears untouched tunnel_ws_url
            rem_prefs = root / "rem_tunnel.properties"
            rem_prefs.write_text(
                "\n".join([
                    "ws_url=",
                    f"tunnel_ws_url=wss\\://{qt_new_host}/ws",
                    f"e2ee_key_hex={op13_vault['e2ee_master_key_hex']}",
                    f"secret_hex={relay_secret}",
                    f"device_spki_sha256={op13_vault['device_spki_sha256']}",
                    "device_nickname=op13",
                    f"sealed_owner_spki_b64={vault['owner_pub_spki_b64'].replace('=', '\\=')}",
                    "sealed_defaults_sha256=oldsha",
                    f"last_sealed_e2ee_sha256={__import__('hashlib').sha256(op13_vault['e2ee_master_key_hex'].encode()).hexdigest()}",
                    f"last_sealed_device_spki_sha256={op13_vault['device_spki_sha256']}",
                    f"last_sealed_secret_sha256={__import__('hashlib').sha256(relay_secret.encode()).hexdigest()}",
                    "last_sealed_ws_url=",
                    f"last_sealed_tunnel_ws_url=wss\\://{qt_new_host}/ws",
                    "last_sealed_device_nickname=op13",
                ])
                + "\n",
                encoding="utf-8",
            )
            cls_op13_relay_only = _compile_apk_variant(
                "apk_op13_relay_only",
                nick="op13",
                ws_url="wss://relay.example.com/ws",
                tunnel_ws="",
                lan_ws="",
                e2ee_hex=op13_vault["e2ee_master_key_hex"],
                dev_spki=op13_vault["device_spki_sha256"],
                ccb1="",
                harness_src=harness_template,
            )
            _run_java(cls_op13_relay_only, "step10_same_identity_removed_tunnel_cleared", str(rem_prefs))


if __name__ == "__main__":
    unittest.main()
