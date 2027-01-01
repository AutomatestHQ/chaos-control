#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Unit tests for Remote Headed ChaosTerminal Launcher & Local Host Android/iOS Terminal (#309)."""
from __future__ import annotations

import importlib.util
import tempfile
import unittest
from pathlib import Path

from core.apple_tier1_client_contract import (
    IOS_LOCAL_TERMINAL_URI,
    build_ios_local_host_terminal_contract,
)
from core.headed_terminal_launcher import (
    HeadedTerminalError,
    HeadedTerminalLauncher,
    build_emulator_argv,
    select_terminal_emulator,
    validate_scoped_argv,
)
from mcp_server import ChaosMcpDispatcher
from security.chaos_crypto import GenerationEpochGuard

REPO_ROOT = Path(__file__).resolve().parents[1]


def _load_ios_companion():
    p = REPO_ROOT / "desktop-agent" / "ios_companion.py"
    spec = importlib.util.spec_from_file_location("chaos_test_ios_companion", p)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class HeadedTerminalLauncherTests(unittest.TestCase):
    def test_scoped_argv_blocks_forbidden_systemd_and_shell_binaries(self) -> None:
        for bad in (
            ["systemctl", "restart", "chaos-control-relay.service"],
            ["sudo", "id"],
            ["pkill", "-9", "python3"],
            ["/usr/bin/systemctl", "stop", "foo"],
            [],
            ["echo", "bad\x00nul"],
        ):
            with self.assertRaises(HeadedTerminalError):
                validate_scoped_argv(bad)
        with self.assertRaises(HeadedTerminalError):
            validate_scoped_argv("echo hi")  # type: ignore[arg-type]

        ok = validate_scoped_argv(["python3", "-c", "print('hello')"])
        self.assertEqual(ok, ["python3", "-c", "print('hello')"])

    def test_cross_os_emulator_selection_and_argv_builders(self) -> None:
        self.assertEqual(
            select_terminal_emulator(os_name="linux", which_fn=lambda b: "/usr/bin/alacritty" if b == "alacritty" else None),
            "alacritty",
        )
        self.assertEqual(
            select_terminal_emulator(os_name="macos", which_fn=lambda _: None),
            "Terminal",
        )
        self.assertEqual(
            select_terminal_emulator(os_name="windows", which_fn=lambda b: "C:\\wt.exe" if b == "wt.exe" else None),
            "wt.exe",
        )
        linux_cmd = build_emulator_argv(emulator="gnome-terminal", inner_argv=["tmux", "new-session"], title="Dev", cwd="/tmp")
        self.assertEqual(linux_cmd[:3], ["gnome-terminal", "--title=Dev", "--working-directory=/tmp"])
        self.assertIn("--", linux_cmd)
        mac_cmd = build_emulator_argv(emulator="Terminal", inner_argv=["/bin/zsh"])
        self.assertEqual(mac_cmd[:3], ["open", "-a", "Terminal"])
        win_cmd = build_emulator_argv(emulator="wt.exe", inner_argv=["pwsh"], title="Dev", cwd="C:\\work")
        self.assertEqual(win_cmd[:5], ["wt.exe", "--title", "Dev", "-d", "C:\\work"])

    def test_full_lifecycle_ready_marker_initial_input_and_epoch_fencing(self) -> None:
        events: list[dict[str, object]] = []

        def fake_runner(argv, cwd, meta):
            events.append({"argv": argv, "cwd": cwd, **meta})
            act = meta["action"]
            if act == "launch":
                return {"pid": 4242, "output": "booting...\nREADY_PROMPT\n", "ready": True}
            if act == "send":
                return {"output": f"echo: {meta['text']}"}
            if act == "capture":
                return {}
            return {"closed": True}

        guard = GenerationEpochGuard()
        with tempfile.TemporaryDirectory(prefix="cc_term_ws_") as td:
            launcher = HeadedTerminalLauncher(
                epoch_guard=guard,
                allowed_workspace_roots=[Path(td)],
                which_fn=lambda b: "/usr/bin/" + b if b in ("alacritty", "tmux") else None,
                process_runner=fake_runner,
                os_name="linux",
            )
            launched = launcher.dispatch(
                "terminal.launch_headed",
                {
                    "session_id": "dev-shell-1",
                    "argv": ["python3", "-i"],
                    "cwd": td,
                    "title": "ChaosTerminal",
                    "ready_marker": "READY_PROMPT",
                    "initial_input": "print(1 + 1)",
                    "generation_epoch": 1,
                },
            )
            self.assertTrue(launched["ok"], launched)
            sess = launched["session"]
            self.assertEqual(sess["emulator"], "alacritty")
            self.assertEqual(sess["backend"], "tmux")
            self.assertTrue(sess["preserves_systemd"])
            self.assertFalse(sess["shell"])
            self.assertTrue(sess["ready_marker_seen"])
            self.assertTrue(sess["initial_input_sent"])

            # Send additional input while epoch matches
            sent = launcher.dispatch("terminal.send", {"session_id": "dev-shell-1", "text": "status", "generation_epoch": 1})
            self.assertTrue(sent["ok"], sent)
            self.assertTrue(sent["preserves_systemd"])

            # Capture output
            cap = launcher.dispatch("terminal.capture", {"session_id": "dev-shell-1", "max_lines": 50})
            self.assertTrue(cap["ok"])
            self.assertIn("READY_PROMPT", cap["output"])
            self.assertIn("echo: status", cap["output"])

            # Physical takeover bumps epoch -> stale send MUST fail with USER_TAKEOVER_EPOCH_REVOKED
            guard.bump_takeover()
            revoked = launcher.dispatch("terminal.send", {"session_id": "dev-shell-1", "text": "blocked", "generation_epoch": 1})
            self.assertFalse(revoked["ok"])
            self.assertEqual(revoked["error_code"], "USER_TAKEOVER_EPOCH_REVOKED")

            # Read-only state and non-destructive close preserve systemd
            st = launcher.dispatch("terminal.state", {"session_id": "dev-shell-1"})
            self.assertTrue(st["ok"])
            self.assertEqual(st["session"]["state"], "running")

            closed = launcher.dispatch("terminal.close", {"session_id": "dev-shell-1"})
            self.assertTrue(closed["ok"])
            self.assertTrue(closed["preserves_systemd"])
            self.assertTrue(closed["non_destructive_detach"])

            # Outside workspace cwd rejected fail-closed
            bad_cwd = launcher.dispatch("terminal.launch_headed", {"argv": ["python3"], "cwd": "/etc"})
            self.assertFalse(bad_cwd["ok"])
            self.assertEqual(bad_cwd["error_code"], "CWD_OUTSIDE_WORKSPACE")

    def test_mcp_dispatcher_exposes_readonly_terminal_state_and_blocks_unleased_launch(self) -> None:
        launcher = HeadedTerminalLauncher(process_runner=lambda a, c, m: {"pid": 100, "output": "ok\n", "ready": True})
        disp = ChaosMcpDispatcher(slot="desktop", terminal_launcher=launcher)

        # Unleased single-step mutating terminal.launch_headed MUST be rejected
        deny_resp = disp.handle_message({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "terminal.launch_headed", "arguments": {"argv": ["python3"]}},
        })
        assert deny_resp is not None
        self.assertTrue(deny_resp["result"]["isError"])
        self.assertIn("UNLEASED_MUTATION_FORBIDDEN", deny_resp["result"]["content"][0]["text"])

        # Phase 0 read-only terminal.state succeeds directly via launcher
        ok_resp = disp.handle_message({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "terminal.state", "arguments": {}},
        })
        assert ok_resp is not None
        self.assertFalse(ok_resp["result"]["isError"])
        self.assertIn("preserves_systemd", ok_resp["result"]["content"][0]["text"])

    def test_android_and_ios_local_host_terminal_contracts(self) -> None:
        # Android local terminal & ChaosTerminal launcher removed from ChaosControl (#315)
        local_act_path = (
            REPO_ROOT
            / "android-app/src/main/java/org/automatest/chaoscontrol/LocalHostTerminalActivity.java"
        )
        self.assertFalse(local_act_path.exists())
        manifest_src = (
            REPO_ROOT / "android-app/src/main/AndroidManifest.xml"
        ).read_text(encoding="utf-8")
        self.assertNotIn("LocalHostTerminalActivity", manifest_src)
        self.assertNotIn("org.automatest.chaosterminal", manifest_src)
        # Fleet App Updater (#438) queries the 3 sibling Chaos fleet apps for PackageInfo/cert verification only.
        self.assertIn('android:name="io.shafthq.chaosterm.android"', manifest_src)
        self.assertIn('android:name="com.automatest.chaoshub"', manifest_src)
        self.assertIn('android:name="org.automatest.chaosvr"', manifest_src)
        main_src = (
            REPO_ROOT
            / "android-app/src/main/java/org/automatest/chaoscontrol/MainActivity.java"
        ).read_text(encoding="utf-8")
        for removed in (
            "localTerminalBtn",
            "openLocalHostTerminal",
            "LocalHostTerminalActivity",
            "Remote Terminal",
            "launchRemoteTerminalForPeer",
            "openChaosTerminalBtn",
        ):
            self.assertNotIn(removed, main_src)

        # iOS symmetric local host terminal contract
        spki = "ab" * 32
        installed = build_ios_local_host_terminal_contract(
            chaosterm_installed=True,
            target_peer_device_id="dev-linux-112233445566",
            target_peer_nickname="workstation",
            target_peer_spki_sha256=spki,
            generation_epoch=3,
        )
        self.assertEqual(installed.preferred_uri, IOS_LOCAL_TERMINAL_URI)
        self.assertEqual(installed.fallback_mode, "chaosterm_app_local")
        self.assertTrue(installed.sandbox_compliant)
        self.assertFalse(installed.allows_arbitrary_host_fork)
        self.assertTrue(installed.preserves_systemd)
        self.assertEqual(installed.max_approvals, 1)
        self.assertIn("chaosterm://connect?device_id=dev-linux-112233445566", installed.remote_connect_uri or "")

        fallback = build_ios_local_host_terminal_contract(chaosterm_installed=False)
        self.assertEqual(fallback.fallback_mode, "in_app_sandbox_shell_or_fleet_ssh")

        ios_mod = _load_ios_companion()
        bridge = ios_mod.IosCompanionBridge(discovery_fn=lambda: [])
        handoff = bridge.build_local_host_terminal_handoff(chaosterm_installed=False)
        self.assertEqual(handoff["preferred_uri"], "chaosterm://local")
        self.assertEqual(handoff["fallback_mode"], "in_app_sandbox_shell_or_fleet_ssh")
        snap = bridge.readiness_snapshot()
        self.assertEqual(snap["local_host_terminal"]["preferred_uri"], "chaosterm://local")

    def test_adv_r1_delimiters_hash_tmux_metachars_systemd_and_deeplink_escaping(self) -> None:
        # 1. -- option delimiter on kitty, wt.exe, and tmux new-session
        kitty_cmd = build_emulator_argv(emulator="kitty", inner_argv=["-e", "python3"], title="Dev", cwd="/tmp")
        self.assertIn("--", kitty_cmd)
        self.assertEqual(kitty_cmd[kitty_cmd.index("--") + 1 :], ["-e", "python3"])

        wt_cmd = build_emulator_argv(emulator="wt.exe", inner_argv=["--evil", "pwsh"], title="Dev", cwd="C:\\work")
        self.assertIn("--", wt_cmd)
        self.assertEqual(wt_cmd[wt_cmd.index("--") + 1 :], ["--evil", "pwsh"])

        # 2. Windows powershell.exe and cmd.exe reject shell metacharacters
        for emu in ("powershell.exe", "cmd.exe"):
            for bad_arg in ("foo; calc", "a|b", "a&b", "$env:PATH", "`id`", "%COMSPEC%"):
                with self.assertRaises(HeadedTerminalError) as ctx:
                    build_emulator_argv(emulator=emu, inner_argv=["echo", bad_arg])
                self.assertEqual(ctx.exception.code, "SHELL_METACHAR_FORBIDDEN")

        # 3. Forbidden unit-control binaries rejected inside shell -c args and initial_input/send_input
        for bad_argv in (
            ["/bin/sh", "-c", "systemctl restart chaos-control-relay.service"],
            ["bash", "-lc", "service ssh stop"],
            ["launchctl", "unload", "com.example.plist"],
        ):
            with self.assertRaises(HeadedTerminalError) as ctx:
                validate_scoped_argv(bad_argv)
            self.assertEqual(ctx.exception.code, "FORBIDDEN_BINARY")

        # 4. Hash-suffixed tmux session names prevent collisions for a-b / a.b / a:b + -- in tmux new-session
        launcher = HeadedTerminalLauncher(
            which_fn=lambda b: "/usr/bin/" + b if b in ("alacritty", "tmux") else None,
            process_runner=lambda a, c, m: {"pid": 101, "output": "ok\n", "ready": True},
            os_name="linux",
        )
        t_names = set()
        for sid in ("a-b", "a.b", "a:b"):
            res = launcher.launch_headed(session_id=sid, argv=["python3"], title="Bad\nTitle")
            self.assertTrue(res["ok"])
            sess = res["session"]
            self.assertEqual(sess["title"], "ChaosTerminal")
            self.assertIn("--", sess["launch_argv"])
            t_names.add(sess["tmux_session"])
        self.assertEqual(len(t_names), 3)

        # Reject forbidden unit-control text in send_input & initial_input
        bad_send = launcher.dispatch("terminal.send", {"session_id": "a-b", "text": "systemctl stop foo", "generation_epoch": 1})
        self.assertFalse(bad_send["ok"])
        self.assertEqual(bad_send["error_code"], "FORBIDDEN_SYSTEMD_MUTATION")

        bad_init = launcher.dispatch("terminal.launch_headed", {"session_id": "init-bad", "argv": ["python3"], "initial_input": "reboot now"})
        self.assertFalse(bad_init["ok"])
        self.assertEqual(bad_init["error_code"], "FORBIDDEN_SYSTEMD_MUTATION")

        # 5. Strict bool/int parsing in dispatch
        self.assertFalse(launcher.dispatch("terminal.launch_headed", {"argv": ["python3"], "spawn": "false"})["ok"])
        self.assertFalse(launcher.dispatch("terminal.send", {"session_id": "a-b", "text": "hi", "append_newline": "false"})["ok"])
        self.assertFalse(launcher.dispatch("terminal.capture", {"session_id": "a-b", "max_lines": True})["ok"])
        self.assertFalse(launcher.dispatch("terminal.capture", {"session_id": "a-b", "max_lines": "10"})["ok"])

        # 6. Cleanup on initial_input failure
        def _fail_on_send(argv, cwd, meta):
            if meta["action"] == "send":
                raise HeadedTerminalError("SEND_BOOM", "boom")
            return {"pid": 555, "output": "ok\n", "ready": True}

        fail_launcher = HeadedTerminalLauncher(
            which_fn=lambda b: None,
            process_runner=_fail_on_send,
            os_name="linux",
        )
        res_fail = fail_launcher.dispatch(
            "terminal.launch_headed",
            {"session_id": "cleanup-1", "argv": ["python3"], "initial_input": "echo hi"},
        )
        self.assertFalse(res_fail["ok"])
        st_after = fail_launcher.get_state("cleanup-1")
        self.assertEqual(st_after["session"]["state"], "closed")

        # 7. iOS deep-link query injection rejection & percent-encoding (#P1-8)
        spki = "cd" * 32
        for bad_dev in ("dev1&admin=1", "dev1#frag", "dev 1", "dev/1"):
            with self.assertRaises(ValueError):
                build_ios_local_host_terminal_contract(
                    chaosterm_installed=True,
                    target_peer_device_id=bad_dev,
                    target_peer_nickname="workstation",
                    target_peer_spki_sha256=spki,
                )
        for bad_nick in ("work&x=1", "BadUpper", "nick space"):
            with self.assertRaises(ValueError):
                build_ios_local_host_terminal_contract(
                    chaosterm_installed=True,
                    target_peer_device_id="dev-linux-1234",
                    target_peer_nickname=bad_nick,
                    target_peer_spki_sha256=spki,
                )
        encoded = build_ios_local_host_terminal_contract(
            chaosterm_installed=True,
            target_peer_device_id="slot:desktop:box1",
            target_peer_nickname="workstation",
            target_peer_spki_sha256=spki,
            generation_epoch=4,
        )
        self.assertIn("device_id=slot%3Adesktop%3Abox1", encoded.remote_connect_uri or "")


if __name__ == "__main__":
    unittest.main()
