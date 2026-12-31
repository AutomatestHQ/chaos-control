"""Tests for cloud_queue_compat, relay parity, vault sync, INFRA-03 tunnel orphan cleanup, and AT-SPI2 python override."""
from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
import os
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from core import cloud_queue_compat as cqc
from security import chaos_crypto as cc

REPO = Path(__file__).resolve().parents[1]


def _load_mod(name: str, rel_path: str):
    spec = importlib.util.spec_from_file_location(name, str(REPO / rel_path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _bundle(t: Path) -> tuple[dict, dict]:
    cc.generate_owner_vault(t, "owner@example.com")
    _, spki = cc.generate_p256_keypair()
    h = hashlib.sha256(spki).hexdigest()
    reg = {
        "slots": {
            s: {"nickname": n, "slot": s, "spki_sha256": h, "status": "active"}
            for s, n in (("desktop", "d1"), ("mobile", "m1"))
        }
    }
    files = {
        k: (t / k).read_text(encoding="utf-8")
        for k in cqc.REQUIRED_CLOUD_SEALER_VAULT_FILES
        if k != "registry.json"
    }
    files.update({"registry.json": '{"slots":{}}', "extra.json": '{"ok":1}'})
    return {"files": files}, reg


class CloudQueueCompatTests(unittest.TestCase):
    def test_env(self) -> None:
        salt = base64.b64encode(b"0123456789abcdef").decode("ascii")
        o = cqc.extract_rclone_drive_oauth('[gdrive]\nclient_id=c\nclient_secret=s\ntoken={"refresh_token":"t"}\n')
        txt = cqc.render_gdrive_queue_env(
            client_id=o["GDRIVE_CLIENT_ID"],
            client_secret=o["GDRIVE_CLIENT_SECRET"],
            refresh_token=o["GDRIVE_REFRESH_TOKEN"],
            queue_folder_id="q",
            results_folder_id="r",
            expected_owner_hash="a" * 64,
            owner_pbkdf2_salt_b64=salt,
        )
        t = Path(tempfile.mkdtemp(prefix="cce_"))
        try:
            p = t / "g.env"
            p.write_text(txt, encoding="utf-8")
            env = cqc.parse_env_file(p)
            self.assertTrue(cqc.validate_drive_queue_env(env)["ok"])
            self.assertIn(
                "DRIVE_OWNER_HASH_SALT_MISSING",
                cqc.validate_drive_queue_env({k: v for k, v in env.items() if k != "CHAOS_OWNER_PBKDF2_SALT_B64"})["errors"],
            )
            self.assertIn(
                "DRIVE_QUEUE_ENV_INCOMPLETE",
                cqc.validate_drive_queue_env({**env, "GDRIVE_QUEUE_FOLDER_ID": "REPLACE_WITH_X"})["errors"],
            )
        finally:
            shutil.rmtree(t, ignore_errors=True)

    def test_vault_sync(self) -> None:
        t = Path(tempfile.mkdtemp(prefix="ccv_"))
        try:
            b, r = _bundle(t)
            out = cqc.sync_cloud_queue_vault_registry_in_place(b, r, verify_roundtrip=True)
            self.assertEqual(out["files"]["extra.json"], '{"ok":1}')
            self.assertEqual(out["roundtrip_verified_devices"], ["desktop:d1", "mobile:m1"])
            with self.assertRaises(ValueError):
                cqc.sync_cloud_queue_vault_registry_in_place({"files": {"registry.json": "{}"}}, r)
        finally:
            shutil.rmtree(t, ignore_errors=True)

    def test_parity_and_gi(self) -> None:
        self.assertTrue(
            cqc.verify_sealed_transport_cloud_queue_parity(
                default_ws_url="",
                tunnel_ws_url="wss://r/ws",
                ccb1_beacon="CCB1.x",
                relay_health={"drive_worker_configured": True, "drive_owner_hash_salt_missing": False},
                relay_unit_text=cqc.RELAY_MANAGED_MARKER,
            )["ok"]
        )
        self.assertTrue(
            cqc.verify_sealed_transport_cloud_queue_parity(
                default_ws_url="wss://r/ws",
                tunnel_ws_url="wss://r/ws",
                ccb1_beacon="CCB1.x",
                relay_health={"drive_worker_configured": True, "drive_owner_hash_salt_missing": False},
                relay_unit_text=cqc.RELAY_MANAGED_MARKER,
            )["ok"]
        )
        self.assertEqual(
            len(
                cqc.verify_sealed_transport_cloud_queue_parity(
                    default_ws_url="wss://a/ws",
                    tunnel_ws_url="wss://b/ws",
                    ccb1_beacon="X",
                    relay_health={},
                    relay_unit_text="",
                )["errors"]
            ),
            4,
        )
        self.assertTrue(cqc.probe_linux_atspi_gi_support(platform_name="darwin")["skipped"])
        self.assertTrue(
            cqc.probe_linux_atspi_gi_support(
                "py",
                platform_name="linux",
                runner=lambda *a, **k: type("P", (), {"returncode": 0})(),
            )["gi_available"]
        )

    def test_script_and_cli(self) -> None:
        sh = (REPO / "relay-server" / "install-workstation-relay.sh").read_text(encoding="utf-8")
        self.assertIn(cqc.RELAY_MANAGED_MARKER, sh)
        self.assertIn("EnvironmentFile=-%h/.config/chaos-control/gdrive-queue.env", sh)
        t = Path(tempfile.mkdtemp(prefix="ccc_"))
        try:
            b, r = _bundle(t)
            vp, rp, op, ep, up = t / "v.json", t / "r.json", t / "o.json", t / "g.env", t / "u.service"
            vp.write_text(json.dumps(b), encoding="utf-8")
            rp.write_text(json.dumps(r), encoding="utf-8")
            ep.write_text(
                cqc.render_gdrive_queue_env(
                    client_id="c",
                    client_secret="s",
                    refresh_token="t",
                    queue_folder_id="q",
                    results_folder_id="r",
                ),
                encoding="utf-8",
            )
            up.write_text(cqc.RELAY_MANAGED_MARKER, encoding="utf-8")
            cli = [sys.executable, str(REPO / "scripts" / "chaos_control.py")]
            self.assertEqual(
                subprocess.run(
                    cli + ["sync-cloud-queue-vault", "--vault-json", str(vp), "--registry-json", str(rp), "--out", str(op)],
                    capture_output=True,
                    check=False,
                ).returncode,
                0,
            )
            self.assertEqual(
                subprocess.run(
                    cli + ["verify-cloud-queue-compat", "--unit-file", str(up), "--env-file", str(ep), "--vault-json", str(op)],
                    capture_output=True,
                    check=False,
                ).returncode,
                0,
            )
        finally:
            shutil.rmtree(t, ignore_errors=True)

    def test_relay_owner_hash_salt_missing_helper(self) -> None:
        relay_mod = _load_mod("cc_424_relay_salt", "relay-server/chaos_control_relay.py")
        valid_salt = base64.b64encode(b"0123456789abcdef").decode("ascii")
        short_salt = base64.b64encode(b"short").decode("ascii")
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("CHAOS_EXPECTED_OWNER_HASH", None)
            os.environ.pop("CHAOS_OWNER_PBKDF2_SALT_B64", None)
            self.assertFalse(relay_mod._is_drive_owner_hash_salt_missing())
        with mock.patch.dict(os.environ, {"CHAOS_EXPECTED_OWNER_HASH": "a" * 64, "CHAOS_OWNER_PBKDF2_SALT_B64": ""}):
            self.assertTrue(relay_mod._is_drive_owner_hash_salt_missing())
        with mock.patch.dict(os.environ, {"CHAOS_EXPECTED_OWNER_HASH": "a" * 64, "CHAOS_OWNER_PBKDF2_SALT_B64": short_salt}):
            self.assertTrue(relay_mod._is_drive_owner_hash_salt_missing())
        with mock.patch.dict(os.environ, {"CHAOS_EXPECTED_OWNER_HASH": "a" * 64, "CHAOS_OWNER_PBKDF2_SALT_B64": valid_salt}):
            self.assertFalse(relay_mod._is_drive_owner_hash_salt_missing())
        # Placeholders written by install-workstation-relay.sh must not mark drive worker configured.
        with mock.patch.dict(
            os.environ,
            {
                "GDRIVE_CLIENT_ID": "REPLACE_WITH_CLIENT_ID",
                "GDRIVE_CLIENT_SECRET": "REPLACE_WITH_CLIENT_SECRET",
                "GDRIVE_REFRESH_TOKEN": "REPLACE_WITH_REFRESH_TOKEN",
            },
        ):
            self.assertIsNone(relay_mod._drive_credentials())
        # Firewall rejects <16-byte PBKDF2 salt fail-closed.
        with mock.patch.dict(
            os.environ,
            {
                "CHAOS_EXPECTED_OWNER_HASH": "a" * 64,
                "CHAOS_OWNER_PBKDF2_SALT_B64": short_salt,
            },
        ):
            with self.assertRaises(relay_mod.DriveSingleOwnerError):
                relay_mod.verify_drive_file_single_owner(
                    {"ownedByMe": True, "owners": [{"emailAddress": "owner@example.com"}]},
                    expected_owner_hash="a" * 64,
                )

    def test_linux_atspi_adapter_honors_env_python_and_rejects_untrusted_override(self) -> None:
        smb = _load_mod("cc_424_smb", "desktop-agent/shaft_mcp_bridge.py")
        with tempfile.TemporaryDirectory(prefix="cc_atspi_") as td:
            os.chmod(td, 0o700)
            py_bin = Path(td) / "python3"
            py_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            os.chmod(py_bin, stat.S_IRWXU)
            bad_bin = Path(td) / "sh"
            bad_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            os.chmod(bad_bin, stat.S_IRWXU)
            sym_to_sh = Path(td) / "python3.12"
            os.symlink(bad_bin, sym_to_sh)
            world_writable_py = Path(td) / "python3.11"
            world_writable_py.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            os.chmod(world_writable_py, 0o777)

            adapter = smb.LinuxAtSpiAdapter(runner=lambda *a, **k: {"returncode": 0, "stdout": "{}"})
            with mock.patch.dict(os.environ, {"CHAOS_CONTROL_ATSPI_PYTHON": str(py_bin)}):
                argv = adapter._build_op_argv("window_list")
                self.assertIsNotNone(argv)
                self.assertEqual(argv[0], str(py_bin))
                self.assertEqual(argv[1], "-I")

            for bad_val in (
                str(bad_bin),
                str(sym_to_sh),
                str(world_writable_py),
                "relative/python3",
                str(py_bin) + "\n--bad",
                "",
            ):
                with mock.patch.dict(os.environ, {"CHAOS_CONTROL_ATSPI_PYTHON": bad_val}):
                    argv = adapter._build_op_argv("window_list")
                    self.assertIsNotNone(argv)
                    self.assertEqual(argv[0], "python3")

    def test_infra03_named_tunnel_scoping_and_pid_identity_guard(self) -> None:
        tun = _load_mod("cc_424_tunnel_named", "scripts/chaos_control_tunnel.py")
        with tempfile.TemporaryDirectory(prefix="cc_tun_named_") as td:
            tf_a = Path(td) / "token_a.txt"
            tf_b = Path(td) / "token_b.txt"
            tf_a.write_text("a", encoding="utf-8")
            tf_b.write_text("b", encoding="utf-8")
            cmd_a = ["cloudflared", "tunnel", "--no-autoupdate", "run", "--token-file", str(tf_a)]
            cmd_b = ["cloudflared", "tunnel", "--no-autoupdate", "run", "--token-file", str(tf_b)]
            self.assertTrue(tun._is_valid_cloudflared_cmdline(cmd_a, mode="named", local_port=10000, token_file=tf_a))
            self.assertFalse(tun._is_valid_cloudflared_cmdline(cmd_b, mode="named", local_port=10000, token_file=tf_a))

            # Verify identity guard aborts kill on PID reuse mismatch before SIGTERM.
            kills: list[tuple[int, int]] = []
            reaped = tun._reap_cloudflared_pid(
                99999,
                pid_alive_fn=lambda _p: True,
                terminate_pid_fn=lambda p, s: kills.append((p, s)),
                verify_identity_fn=lambda _p: False,
                timeout_s=0.1,
            )
            self.assertFalse(reaped)
            self.assertEqual(kills, [])

    def test_infra03_tunnel_reaps_unadopted_and_duplicate_orphans_and_terminates_on_no_preserve(self) -> None:
        tun = _load_mod("cc_424_tunnel", "scripts/chaos_control_tunnel.py")
        with tempfile.TemporaryDirectory(prefix="cc_tun_424_") as td:
            sec = Path(td)
            host_stale = "stale-orphan" + ".trycloudflare" + ".com"
            host_fresh = "fresh-tunnel" + ".trycloudflare" + ".com"
            tun._save_tunnel_state(sec, pid=312141, url=f"https://{host_stale}", port=10000, mode="quick")

            alive_pids = {312141, 312199}
            reaped_calls: list[tuple[int, int]] = []

            def _kill(pid: int, sig: int) -> None:
                reaped_calls.append((pid, sig))
                alive_pids.discard(pid)

            stop = threading.Event()
            spawned: list[object] = []

            class _FakeProc:
                def __init__(self) -> None:
                    self.pid = 421637
                    self.terminated = False
                    self.returncode = None
                    self.stderr = iter([f"INF https://{host_fresh}\n"])

                def poll(self):
                    return 0 if self.terminated else None

                def terminate(self) -> None:
                    self.terminated = True
                    self.returncode = 0

                def kill(self) -> None:
                    self.terminated = True
                    self.returncode = -9

                def wait(self, timeout: float | None = None) -> int:
                    return 0

            def _popen(*_a, **_k):
                p = _FakeProc()
                spawned.append(p)
                return p

            def _publish(*_a, **_k):
                stop.set()
                return {"ok": True, "seq": 1, "succeeded_targets": ["primary"], "named_devices_published": 0}

            with mock.patch.object(tun, "build_and_publish_tunnel_beacon", side_effect=_publish):
                rc = tun.run_tunnel_supervisor(
                    secrets_dir=sec,
                    local_port=10000,
                    mode="quick",
                    stop_event=stop,
                    publish_fn=_publish,
                    popen_factory=_popen,
                    pid_alive_fn=lambda p: p in alive_pids,
                    proc_cmdline_fn=lambda p: ["cloudflared", "tunnel", "--url", "http://127.0.0.1:10000"],
                    health_check_fn=lambda u, pt: u == f"https://{host_fresh}" and pt == 10000,
                    preserve_healthy_on_stop=False,
                    terminate_pid_fn=_kill,
                    list_orphan_pids_fn=lambda: [312141, 312199],
                )
            self.assertEqual(rc, 0)
            self.assertEqual(len(spawned), 1)
            self.assertTrue(getattr(spawned[0], "terminated"), "no-preserve stop must terminate spawned cloudflared")
            reaped_pids = {pid for pid, sig in reaped_calls if sig == signal.SIGTERM}
            self.assertEqual(reaped_pids, {312141, 312199})
            self.assertFalse((sec / tun._TUNNEL_STATE_FILE).exists(), "state file must be cleared on terminated exit")


if __name__ == "__main__":
    unittest.main()
