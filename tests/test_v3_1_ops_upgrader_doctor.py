#!/usr/bin/env python3
"""
test_v3_1_ops_upgrader_doctor.py - ChaosControl v3.1.0 Ops Tests:
  1. Sealed desktop upgrader (`upgrade-desktop.sh`) + `bundle-desktop` / `verify_desktop_bundle.py`
  2. Legacy v1.0.0 relay/tunnel detection & `--migrate-legacy` preservation guarantees
  3. Node self-check diagnostics (`./chaos-control doctor`) healthy pass & fault remediation
"""

from __future__ import annotations

import base64
import hashlib
import importlib.util
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts import chaos_control as sealer_cli  # noqa: E402
from security import chaos_crypto as cc  # noqa: E402


def _load_mod(name: str, rel_path: str):
    mod_path = REPO_ROOT / rel_path
    spec = importlib.util.spec_from_file_location(name, mod_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


install_service = _load_mod("cc_ops_install_service", "desktop-agent/install_service.py")
verify_bundle = _load_mod("cc_ops_verify_desktop_bundle", "scripts/ci/verify_desktop_bundle.py")


class DesktopUpgraderAndBundleTests(unittest.TestCase):
    def test_01_bundle_desktop_cli_and_verify_temp(self) -> None:
        res = verify_bundle.run_verify_temp(REPO_ROOT)
        self.assertTrue(res["ok"])
        self.assertTrue(res["tamper_rejected"])
        self.assertTrue(res["idempotent_install"])
        self.assertTrue(res["preserved_secrets_and_terminal"])

        with tempfile.TemporaryDirectory() as td:
            bundle_out = Path(td) / "dist-bundle"
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = sealer_cli.main(["bundle-desktop", "--output-dir", str(bundle_out)])
            self.assertEqual(rc, 0)
            payload = json.loads(buf.getvalue())
            self.assertTrue(payload["ok"])
            self.assertGreaterEqual(payload["verified_count"], 6)
            self.assertTrue((bundle_out / "SHA256SUMS.txt").is_file())

            buf_verify = io.StringIO()
            with redirect_stdout(buf_verify):
                rc2 = sealer_cli.main(
                    ["bundle-desktop", "--output-dir", str(bundle_out), "--verify-only"]
                )
            self.assertEqual(rc2, 0)
            self.assertTrue(json.loads(buf_verify.getvalue())["ok"])

    def test_02_upgrade_desktop_clean_idempotent_failures_and_preservation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            bundle_dir = tmp / "bundle"
            verify_bundle.build_desktop_bundle(REPO_ROOT, bundle_dir)

            upgrader = bundle_dir / "upgrade-desktop.sh"
            fake_home = tmp / "home"
            sec_a = fake_home / ".chaos-control" / "secrets"
            sec_b = fake_home / ".config" / "chaos-control" / ".secrets"
            term_svc = fake_home / ".config" / "systemd" / "user" / "chaos-terminal.service"
            tmux_dir = fake_home / ".tmux"
            sec_a.mkdir(parents=True, mode=0o700)
            sec_b.mkdir(parents=True, mode=0o700)
            term_svc.parent.mkdir(parents=True)
            tmux_dir.mkdir(parents=True)

            (sec_a / "owner_signing_key.pem").write_text("KEEP_A", encoding="utf-8")
            (sec_b / "legacy_config_secret").write_text("KEEP_B", encoding="utf-8")
            term_svc.write_text("[Unit]\nDescription=ChaosTerminal\n", encoding="utf-8")
            (tmux_dir / "session.lock").write_text("KEEP_TMUX", encoding="utf-8")

            dest_dir = tmp / "dest"
            bin_dir = tmp / "bin"
            env = dict(os.environ)
            env["HOME"] = str(fake_home)
            env["XDG_CONFIG_HOME"] = str(fake_home / ".config")
            env["CHAOS_SKIP_SYSTEMCTL"] = "1"

            # Assert upgrade-desktop.sh contains zero systemctl/tmux/--delete commands in code lines
            code_lines = "\n".join(
                ln for ln in upgrader.read_text(encoding="utf-8").splitlines()
                if not ln.lstrip().startswith("#")
            )
            self.assertNotIn("systemctl", code_lines)
            self.assertNotIn("tmux", code_lines)
            self.assertNotIn("--delete", code_lines)

            # Clean install + idempotent repeat install
            for _ in (1, 2):
                p = subprocess.run(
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
                self.assertEqual(p.returncode, 0, msg=p.stderr)

            link = bin_dir / "chaos-control"
            self.assertTrue(link.is_symlink())
            self.assertEqual(link.resolve(), (dest_dir / "chaos-control").resolve())
            self.assertTrue(os.access(dest_dir / "chaos-control", os.X_OK))
            self.assertTrue(os.access(dest_dir / "upgrade-desktop.sh", os.X_OK))

            # Execute installed symlinked wrapper from $BIN_DIR to prove portable symlink resolution
            p_wrap = subprocess.run(
                [str(link), "--help"],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(p_wrap.returncode, 0, msg=p_wrap.stderr)
            self.assertIn("doctor", p_wrap.stdout)

            p_doc = subprocess.run(
                [str(link), "doctor", "--skip-systemd", "--json"],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertIn(p_doc.returncode, (0, 1))
            doc_json = json.loads(p_doc.stdout)
            self.assertIn("checks", doc_json)

            # Secrets, chaos-terminal.service, and tmux preserved unconditionally
            self.assertEqual((sec_a / "owner_signing_key.pem").read_text(encoding="utf-8"), "KEEP_A")
            self.assertEqual((sec_b / "legacy_config_secret").read_text(encoding="utf-8"), "KEEP_B")
            self.assertEqual(term_svc.read_text(encoding="utf-8"), "[Unit]\nDescription=ChaosTerminal\n")
            self.assertEqual((tmux_dir / "session.lock").read_text(encoding="utf-8"), "KEEP_TMUX")

            # Missing SHA256SUMS.txt aborts non-zero
            missing_dir = tmp / "missing_manifest"
            shutil.copytree(bundle_dir, missing_dir)
            (missing_dir / "SHA256SUMS.txt").unlink()
            p_miss = subprocess.run(
                ["bash", str(upgrader), "--source-dir", str(missing_dir), "--verify-only"],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(p_miss.returncode, 0)

            # 1-byte SHA256 mismatch aborts non-zero
            bad_hash_dir = tmp / "bad_hash"
            shutil.copytree(bundle_dir, bad_hash_dir)
            target = bad_hash_dir / "scripts" / "chaos_control.py"
            target.write_bytes(target.read_bytes() + b"\n")
            p_bad = subprocess.run(
                ["bash", str(upgrader), "--source-dir", str(bad_hash_dir), "--verify-only"],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(p_bad.returncode, 0)

            # Path traversal in SHA256SUMS.txt aborts non-zero
            trav_dir = tmp / "traversal"
            shutil.copytree(bundle_dir, trav_dir)
            (trav_dir / "SHA256SUMS.txt").write_text(
                f"{'0' * 64}  ../outside.txt\n",
                encoding="utf-8",
            )
            p_trav = subprocess.run(
                ["bash", str(upgrader), "--source-dir", str(trav_dir), "--verify-only"],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(p_trav.returncode, 0)

            # Absolute path in SHA256SUMS.txt aborts non-zero
            abs_dir = tmp / "abs_path"
            shutil.copytree(bundle_dir, abs_dir)
            (abs_dir / "SHA256SUMS.txt").write_text(
                f"{'0' * 64}  /etc/passwd\n",
                encoding="utf-8",
            )
            p_abs = subprocess.run(
                ["bash", str(upgrader), "--source-dir", str(abs_dir), "--verify-only"],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(p_abs.returncode, 0)

            # Unmanifested extra payload file in scripts/ aborts non-zero (fail-closed)
            extra_dir = tmp / "unverified_extra"
            shutil.copytree(bundle_dir, extra_dir)
            (extra_dir / "scripts" / "unverified_dropin.py").write_text(
                "print('rogue')\n", encoding="utf-8"
            )
            p_extra = subprocess.run(
                ["bash", str(upgrader), "--source-dir", str(extra_dir), "--verify-only"],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(p_extra.returncode, 0)
            self.assertIn("Unverified payload file", p_extra.stderr)

            # verify_bundle_manifest() also rejects the unmanifested extra file in scripts/
            with self.assertRaisesRegex(ValueError, "Unverified payload file"):
                verify_bundle.verify_bundle_manifest(extra_dir)


class LegacyV1MigrationTests(unittest.TestCase):
    def test_03_enroll_desktop_preflight_detection_and_migrate_legacy_safety(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            fake_home = tmp / "home"
            unit_dir = fake_home / ".config" / "systemd" / "user"
            unit_dir.mkdir(parents=True)
            relay_unit = unit_dir / "chaos-control-relay.service"
            tunnel_unit = unit_dir / "chaos-control-tunnel.service"
            terminal_unit = unit_dir / "chaos-terminal.service"
            legacy_relay_dir = fake_home / ".local" / "share" / "chaos-control-relay"
            sec_a = fake_home / ".chaos-control" / "secrets"
            sec_b = fake_home / ".config" / "chaos-control" / ".secrets"

            relay_unit.write_text("[Unit]\nDescription=LegacyRelay\n", encoding="utf-8")
            tunnel_unit.write_text("[Unit]\nDescription=LegacyTunnel\n", encoding="utf-8")
            terminal_unit.write_text("[Unit]\nDescription=ChaosTerminal\n", encoding="utf-8")
            legacy_relay_dir.mkdir(parents=True)
            (legacy_relay_dir / "legacy.db").write_text("old", encoding="utf-8")
            sec_a.mkdir(parents=True, mode=0o700)
            sec_b.mkdir(parents=True, mode=0o700)
            (sec_b / "keep.token").write_text("KEEP_ME", encoding="utf-8")

            detected = install_service.detect_legacy_v1_artifacts(home_dir=fake_home)
            self.assertTrue(detected["detected"])
            self.assertEqual(
                sorted(detected["unit_names"]),
                ["chaos-control-relay.service", "chaos-control-tunnel.service"],
            )
            self.assertEqual(detected["relay_dir"], str(legacy_relay_dir))

            # Direct migration unit test with mock systemctl_runner
            recorded_cmds: list[list[str]] = []

            def _fake_systemctl(cmd: list[str]):
                recorded_cmds.append(cmd)
                return SimpleNamespace(returncode=0, stdout="", stderr="")

            mig = install_service.migrate_legacy_v1_artifacts(
                home_dir=fake_home,
                systemctl_runner=_fake_systemctl,
            )
            self.assertTrue(mig["ok"])
            self.assertTrue(mig["daemon_reloaded"])
            self.assertFalse(relay_unit.exists())
            self.assertFalse(tunnel_unit.exists())
            self.assertFalse(legacy_relay_dir.exists())
            self.assertTrue(terminal_unit.exists())
            self.assertEqual((sec_b / "keep.token").read_text(encoding="utf-8"), "KEEP_ME")
            flat_cmds = [" ".join(c) for c in recorded_cmds]
            self.assertFalse(any("chaos-terminal" in c for c in flat_cmds))
            self.assertTrue(any("chaos-control-relay.service" in c for c in flat_cmds))
            self.assertTrue(any("chaos-control-tunnel.service" in c for c in flat_cmds))
            self.assertIn("systemctl --user daemon-reload", flat_cmds)

            # Re-create legacy artifacts and test `enroll-desktop --install-service --migrate-legacy`
            relay_unit.write_text("[Unit]\nDescription=LegacyRelay\n", encoding="utf-8")
            legacy_relay_dir.mkdir(parents=True)
            manifest_out = unit_dir / "chaos-control-desktop.service"
            ws_root = tmp / "ws"
            ws_root.mkdir()

            with mock.patch.dict(
                os.environ,
                {
                    "HOME": str(fake_home),
                    "XDG_CONFIG_HOME": str(fake_home / ".config"),
                    "CHAOS_SKIP_SYSTEMCTL": "1",
                },
            ):
                # First without --migrate-legacy: pre-flight detects legacy artifacts
                buf_pre = io.StringIO()
                with redirect_stdout(buf_pre):
                    rc_pre = sealer_cli.main([
                        "enroll-desktop",
                        "--nickname",
                        "workstation",
                        "--platform",
                        "linux",
                        "--secrets-dir",
                        str(sec_a),
                        "--workspace-root",
                        str(ws_root),
                        "--install-service",
                    ])
                self.assertEqual(rc_pre, 0)
                pre_doc = json.loads(buf_pre.getvalue())
                self.assertTrue(pre_doc["legacy_v1_detected"]["detected"])
                self.assertTrue(manifest_out.is_file())
                self.assertIn("NoNewPrivileges=true", manifest_out.read_text(encoding="utf-8"))
                self.assertTrue((sec_a / "desktop_workstation_pub.spki.b64").is_file())
                self.assertTrue(relay_unit.exists())

                # Now with --reconnect --migrate-legacy: legacy units/dir removed, terminal/secrets preserved
                buf_mig = io.StringIO()
                with redirect_stdout(buf_mig):
                    rc_mig = sealer_cli.main([
                        "enroll-desktop",
                        "--nickname",
                        "workstation",
                        "--platform",
                        "linux",
                        "--reconnect",
                        "--migrate-legacy",
                        "--secrets-dir",
                        str(sec_a),
                        "--workspace-root",
                        str(ws_root),
                        "--install-service",
                    ])
                self.assertEqual(rc_mig, 0)
                mig_doc = json.loads(buf_mig.getvalue())
                self.assertTrue(mig_doc["legacy_v1_migration"]["ok"])
                self.assertFalse(relay_unit.exists())
                self.assertFalse(legacy_relay_dir.exists())
                self.assertTrue(terminal_unit.exists())
                self.assertEqual((sec_b / "keep.token").read_text(encoding="utf-8"), "KEEP_ME")

            # Non-directory regular file at ~/.local/share/chaos-control-relay is removed cleanly
            legacy_relay_dir.write_text("stale_regular_file", encoding="utf-8")
            mig_file = install_service.migrate_legacy_v1_artifacts(
                home_dir=fake_home,
                systemctl_runner=_fake_systemctl,
            )
            self.assertTrue(mig_file["ok"])
            self.assertFalse(legacy_relay_dir.exists())
            self.assertTrue(terminal_unit.exists())

            # Regression: enroll-desktop --migrate-legacy (WITHOUT --reconnect) on already-enrolled desktop
            with mock.patch.dict(
                os.environ,
                {
                    "HOME": str(fake_home),
                    "XDG_CONFIG_HOME": str(fake_home / ".config"),
                    "CHAOS_SKIP_SYSTEMCTL": "1",
                },
            ):
                relay_unit.write_text("[Unit]\nDescription=LegacyRelay\n", encoding="utf-8")
                legacy_relay_dir.mkdir(parents=True)
                buf_mig_only = io.StringIO()
                with redirect_stdout(buf_mig_only):
                    rc_mig_only = sealer_cli.main([
                        "enroll-desktop",
                        "--nickname",
                        "workstation",
                        "--platform",
                        "linux",
                        "--migrate-legacy",
                        "--secrets-dir",
                        str(sec_a),
                    ])
                self.assertEqual(rc_mig_only, 0)
                mig_only_doc = json.loads(buf_mig_only.getvalue())
                self.assertTrue(mig_only_doc["legacy_v1_migration"]["ok"])
                self.assertFalse(relay_unit.exists())
                self.assertFalse(legacy_relay_dir.exists())
                self.assertTrue(terminal_unit.exists())
                self.assertEqual((sec_b / "keep.token").read_text(encoding="utf-8"), "KEEP_ME")

                # Regression: enroll-desktop --install-service (WITHOUT --reconnect) on already-enrolled desktop
                manifest_out.unlink()
                buf_inst_only = io.StringIO()
                with redirect_stdout(buf_inst_only):
                    rc_inst_only = sealer_cli.main([
                        "enroll-desktop",
                        "--nickname",
                        "workstation",
                        "--platform",
                        "linux",
                        "--install-service",
                        "--secrets-dir",
                        str(sec_a),
                        "--workspace-root",
                        str(ws_root),
                    ])
                self.assertEqual(rc_inst_only, 0)
                inst_only_doc = json.loads(buf_inst_only.getvalue())
                self.assertTrue(inst_only_doc["service_manifest"]["ok"])
                self.assertTrue(manifest_out.is_file())


class DoctorDiagnosticsTests(unittest.TestCase):
    def _build_healthy_node(self, tmp: Path) -> dict[str, Path]:
        fake_home = tmp / "home"
        sec_dir = fake_home / ".chaos-control" / "secrets"
        bus_root = fake_home / ".chaos-control" / "bus"
        inst_dir = fake_home / ".local" / "share" / "chaos-control"
        bin_dir = fake_home / ".local" / "bin"
        svc_manifest = fake_home / ".config" / "systemd" / "user" / "chaos-control-desktop.service"
        ws_root = tmp / "ws"

        sec_dir.mkdir(parents=True, mode=0o700)
        (bus_root / "queue" / "workstation").mkdir(parents=True, mode=0o700)
        (bus_root / "results" / "workstation").mkdir(parents=True, mode=0o700)
        os.chmod(bus_root, 0o700)
        os.chmod(bus_root / "queue", 0o700)
        os.chmod(bus_root / "results", 0o700)
        os.chmod(bus_root / "queue" / "workstation", 0o700)
        os.chmod(bus_root / "results" / "workstation", 0o700)

        inst_dir.mkdir(parents=True)
        bin_dir.mkdir(parents=True)
        svc_manifest.parent.mkdir(parents=True)
        ws_root.mkdir(parents=True)

        # Install executable wrapper symlink
        shutil.copy2(REPO_ROOT / "chaos-control", inst_dir / "chaos-control")
        os.chmod(inst_dir / "chaos-control", 0o755)
        (bin_dir / "chaos-control").symlink_to(inst_dir / "chaos-control")

        with mock.patch.dict(
            os.environ,
            {
                "HOME": str(fake_home),
                "XDG_CONFIG_HOME": str(fake_home / ".config"),
                "CHAOS_SKIP_SYSTEMCTL": "1",
            },
        ):
            with redirect_stdout(io.StringIO()):
                rc = sealer_cli.main([
                    "enroll-desktop",
                    "--nickname",
                    "workstation",
                    "--platform",
                    "linux",
                    "--secrets-dir",
                    str(sec_dir),
                    "--workspace-root",
                    str(ws_root),
                    "--install-service",
                ])
            self.assertEqual(rc, 0)

        # Write valid relay_spki_pins.json (0600) + relay_hmac_secret.hex (0600)
        pins_path = sec_dir / "relay_spki_pins.json"
        pins_path.write_text(
            json.dumps({
                "relay_spki_pin_sha256": "a" * 64,
                "relay_next_spki_pin_sha256": "b" * 64,
            }) + "\n",
            encoding="utf-8",
        )
        os.chmod(pins_path, 0o600)

        hmac_path = sec_dir / "relay_hmac_secret.hex"
        hmac_path.write_text("f" * 64 + "\n", encoding="utf-8")
        os.chmod(hmac_path, 0o600)

        # Install executable stub shaft-cli in isolated runtime so doctor Check #6 passes cleanly
        shaft_bin = fake_home / ".chaos-control" / "runtime" / "shaft" / "bin"
        shaft_bin.mkdir(parents=True, mode=0o700)
        cli_stub = shaft_bin / "shaft-cli"
        cli_stub.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        os.chmod(cli_stub, 0o755)

        return {
            "home": fake_home,
            "secrets_dir": sec_dir,
            "bus_root": bus_root,
            "install_dir": inst_dir,
            "bin_dir": bin_dir,
            "service_manifest": svc_manifest,
        }

    def test_04_doctor_healthy_pass_and_zero_secret_leak(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            paths = self._build_healthy_node(Path(td))
            active_runner = lambda cmd: SimpleNamespace(returncode=0, stdout="active\n")
            gh_sentinel = "dummy_gh_val"

            with mock.patch.dict(os.environ, {"GH_TOKEN": gh_sentinel}):
                report = sealer_cli.run_doctor_checks(
                    secrets_dir=paths["secrets_dir"],
                    bus_root=paths["bus_root"],
                    install_dir=paths["install_dir"],
                    bin_dir=paths["bin_dir"],
                    service_manifest=paths["service_manifest"],
                    home_dir=paths["home"],
                    systemctl_runner=active_runner,
                    path_env=f"{paths['bin_dir']}{os.pathsep}/usr/bin",
                )
            self.assertTrue(report["ok"], msg=report)
            self.assertEqual(report["status"], "pass")
            self.assertEqual(len(report["checks"]), 7)
            self.assertTrue(all(c["status"] == "pass" for c in report["checks"]))
            self.assertNotIn(gh_sentinel, json.dumps(report))

            # Also test CLI `--skip-systemd --json` exits 0 and leaks zero secret bytes
            with mock.patch.dict(
                os.environ,
                {
                    "HOME": str(paths["home"]),
                    "XDG_CONFIG_HOME": str(paths["home"] / ".config"),
                    "CHAOS_SKIP_SYSTEMCTL": "1",
                    "PATH": f"{paths['bin_dir']}{os.pathsep}/usr/bin",
                    "GH_TOKEN": gh_sentinel,
                },
            ):
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = sealer_cli.main([
                        "doctor",
                        "--secrets-dir",
                        str(paths["secrets_dir"]),
                        "--bus-root",
                        str(paths["bus_root"]),
                        "--install-dir",
                        str(paths["install_dir"]),
                        "--bin-dir",
                        str(paths["bin_dir"]),
                        "--skip-systemd",
                        "--json",
                    ])
            self.assertEqual(rc, 0)
            raw_out = buf.getvalue()
            owner_priv = (paths["secrets_dir"] / "owner_signing_key.pem").read_text(encoding="utf-8").strip()
            e2ee_hex = (paths["secrets_dir"] / "owner_e2ee_master.key").read_text(encoding="utf-8").strip()
            hmac_hex = (paths["secrets_dir"] / "relay_hmac_secret.hex").read_text(encoding="utf-8").strip()
            desk_priv = (paths["secrets_dir"] / "desktop_workstation_key.pem").read_text(encoding="utf-8").strip()
            self.assertNotIn("PRIVATE KEY", raw_out)
            self.assertNotIn(owner_priv, raw_out)
            self.assertNotIn(e2ee_hex, raw_out)
            self.assertNotIn(hmac_hex, raw_out)
            self.assertNotIn(desk_priv, raw_out)
            self.assertNotIn(gh_sentinel, raw_out)

    def test_05_doctor_detects_faults_and_emits_fix_hints(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            paths = self._build_healthy_node(Path(td))
            active_runner = lambda cmd: SimpleNamespace(returncode=0, stdout="active\n")
            inactive_runner = lambda cmd: SimpleNamespace(returncode=3, stdout="inactive\n")
            common_kw = dict(
                secrets_dir=paths["secrets_dir"],
                bus_root=paths["bus_root"],
                install_dir=paths["install_dir"],
                bin_dir=paths["bin_dir"],
                service_manifest=paths["service_manifest"],
                home_dir=paths["home"],
                path_env=f"{paths['bin_dir']}{os.pathsep}/usr/bin",
            )

            # 1. Loose secret file permissions -> FAIL (safe find-based fix hint + *.pem glob coverage)
            os.chmod(paths["secrets_dir"] / "owner_signing_key.pem", 0o644)
            rep_perm = sealer_cli.run_doctor_checks(**common_kw, systemctl_runner=active_runner)
            self.assertFalse(rep_perm["ok"])
            perm_chk = next(c for c in rep_perm["checks"] if c["name"] == "secrets_permissions")
            self.assertEqual(perm_chk["status"], "fail")
            self.assertIn("-maxdepth 1 -type f -exec chmod 0600", perm_chk["fix"])
            self.assertNotIn("/*", perm_chk["fix"])
            os.chmod(paths["secrets_dir"] / "owner_signing_key.pem", 0o600)

            leaf_pem = paths["secrets_dir"] / "relay_leaf_primary.pem"
            leaf_pem.write_text("DUMMY_LEAF_CERT\n", encoding="utf-8")
            os.chmod(leaf_pem, 0o644)
            rep_leaf = sealer_cli.run_doctor_checks(**common_kw, systemctl_runner=active_runner)
            self.assertFalse(rep_leaf["ok"])
            leaf_chk = next(c for c in rep_leaf["checks"] if c["name"] == "secrets_permissions")
            self.assertEqual(leaf_chk["status"], "fail")
            self.assertIn("relay_leaf_primary.pem", leaf_chk["detail"])
            os.chmod(leaf_pem, 0o600)

            # 2. Tampered registry.json -> FAIL
            reg_path = paths["secrets_dir"] / "registry.json"
            orig_reg = reg_path.read_text(encoding="utf-8")
            tampered_reg = json.loads(orig_reg)
            tampered_reg["slots"]["desktop"]["spki_sha256"] = "0" * 64
            reg_path.write_text(json.dumps(tampered_reg), encoding="utf-8")
            os.chmod(reg_path, 0o600)
            rep_reg = sealer_cli.run_doctor_checks(**common_kw, systemctl_runner=active_runner)
            self.assertFalse(rep_reg["ok"])
            vault_chk = next(c for c in rep_reg["checks"] if c["name"] == "spki_and_vault")
            self.assertEqual(vault_chk["status"], "fail")
            reg_path.write_text(orig_reg, encoding="utf-8")
            os.chmod(reg_path, 0o600)

            # 3. Missing queue/<nick> directory -> FAIL
            shutil.rmtree(paths["bus_root"] / "queue" / "workstation")
            rep_bus = sealer_cli.run_doctor_checks(**common_kw, systemctl_runner=active_runner)
            self.assertFalse(rep_bus["ok"])
            bus_chk = next(c for c in rep_bus["checks"] if c["name"] == "queue_bus")
            self.assertEqual(bus_chk["status"], "fail")
            (paths["bus_root"] / "queue" / "workstation").mkdir(parents=True, mode=0o700)
            os.chmod(paths["bus_root"] / "queue" / "workstation", 0o700)

            # 4. Inactive systemd unit -> FAIL
            rep_sys = sealer_cli.run_doctor_checks(**common_kw, systemctl_runner=inactive_runner)
            self.assertFalse(rep_sys["ok"])
            sys_chk = next(c for c in rep_sys["checks"] if c["name"] == "systemd_service")
            self.assertEqual(sys_chk["status"], "fail")

            # 5. Legacy v1.0.0 unit present while desktop unit active -> WARN (ok=True)
            legacy_unit = paths["home"] / ".config" / "systemd" / "user" / "chaos-control-relay.service"
            legacy_unit.write_text("[Unit]\nDescription=Legacy\n", encoding="utf-8")
            rep_warn = sealer_cli.run_doctor_checks(**common_kw, systemctl_runner=active_runner)
            self.assertTrue(rep_warn["ok"])
            self.assertEqual(rep_warn["status"], "warn")
            sys_warn_chk = next(c for c in rep_warn["checks"] if c["name"] == "systemd_service")
            self.assertEqual(sys_warn_chk["status"], "warn")
            self.assertIn("--nickname workstation", sys_warn_chk["fix"])
            self.assertIn("--reconnect --migrate-legacy", sys_warn_chk["fix"])
            legacy_unit.unlink()

            # 6. Missing PATH wrapper -> FAIL (and CLI exit code 1)
            (paths["bin_dir"] / "chaos-control").unlink()
            with mock.patch.dict(os.environ, {"PATH": "/usr/bin"}):
                rep_path = sealer_cli.run_doctor_checks(
                    secrets_dir=paths["secrets_dir"],
                    bus_root=paths["bus_root"],
                    install_dir=paths["install_dir"],
                    bin_dir=paths["bin_dir"],
                    service_manifest=paths["service_manifest"],
                    home_dir=paths["home"],
                    systemctl_runner=active_runner,
                    path_env="/usr/bin",
                )
            self.assertFalse(rep_path["ok"])
            path_chk = next(c for c in rep_path["checks"] if c["name"] == "path_wrapper")
            self.assertEqual(path_chk["status"], "fail")

    def test_05b_doctor_gh_token_warning_and_zero_secret_leak(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            paths = self._build_healthy_node(Path(td))
            active_runner = lambda cmd: SimpleNamespace(returncode=0, stdout="active\n")
            common_kw = dict(
                secrets_dir=paths["secrets_dir"],
                bus_root=paths["bus_root"],
                install_dir=paths["install_dir"],
                bin_dir=paths["bin_dir"],
                service_manifest=paths["service_manifest"],
                home_dir=paths["home"],
                systemctl_runner=active_runner,
                path_env=f"{paths['bin_dir']}{os.pathsep}/usr/bin",
            )

            # 1. Both GH_TOKEN and GITHUB_TOKEN unset -> warn with accurate Linux systemd remediation hint
            clean_env = {k: v for k, v in os.environ.items() if k not in ("GH_TOKEN", "GITHUB_TOKEN")}
            with (
                mock.patch.dict(os.environ, clean_env, clear=True),
                mock.patch.object(sealer_cli.sys, "platform", "linux"),
            ):
                rep_missing = sealer_cli.run_doctor_checks(**common_kw)
            self.assertTrue(rep_missing["ok"])
            self.assertEqual(rep_missing["status"], "warn")
            self.assertEqual(rep_missing["exit_code"], 0)
            gh_chk = next(c for c in rep_missing["checks"] if c["name"] == "gh_token")
            self.assertEqual(gh_chk["status"], "warn")
            self.assertIn("GH_TOKEN", gh_chk["detail"])
            self.assertIn("gh auth login", gh_chk["fix"])
            self.assertIn("does not set GH_TOKEN", gh_chk["fix"])
            self.assertIn("import-environment GH_TOKEN", gh_chk["fix"])
            self.assertIn("environment.d", gh_chk["fix"])
            self.assertIn("daemon-reexec", gh_chk["fix"])
            self.assertIn("grep -cvE", gh_chk["fix"])

            # 1a. CLI `doctor --json` surfaces gh_token warn cleanly and exits 0
            with mock.patch.dict(
                os.environ,
                {
                    **clean_env,
                    "HOME": str(paths["home"]),
                    "XDG_CONFIG_HOME": str(paths["home"] / ".config"),
                    "CHAOS_SKIP_SYSTEMCTL": "1",
                    "PATH": f"{paths['bin_dir']}{os.pathsep}/usr/bin",
                },
                clear=True,
            ):
                cli_buf = io.StringIO()
                with redirect_stdout(cli_buf):
                    cli_rc = sealer_cli.main([
                        "doctor",
                        "--secrets-dir",
                        str(paths["secrets_dir"]),
                        "--bus-root",
                        str(paths["bus_root"]),
                        "--install-dir",
                        str(paths["install_dir"]),
                        "--bin-dir",
                        str(paths["bin_dir"]),
                        "--skip-systemd",
                        "--json",
                    ])
            self.assertEqual(cli_rc, 0)
            cli_doc = json.loads(cli_buf.getvalue())
            self.assertEqual(cli_doc["status"], "warn")
            self.assertEqual(next(c for c in cli_doc["checks"] if c["name"] == "gh_token")["status"], "warn")

            # 1b. Non-Linux host hint omits Linux-only systemctl instructions
            with (
                mock.patch.dict(os.environ, clean_env, clear=True),
                mock.patch.object(sealer_cli.sys, "platform", "darwin"),
            ):
                chk_nonlinux = sealer_cli._doctor_check_gh_token(
                    skip_systemd=False,
                    systemctl_runner=None,
                )
            self.assertEqual(chk_nonlinux["status"], "warn")
            self.assertNotIn("systemctl", chk_nonlinux["fix"])

            # 2. Whitespace GH_TOKEN + GITHUB_TOKEN fallback -> warn, zero value leakage
            fb_sentinel = "dummy_fb_val"
            with mock.patch.dict(
                os.environ,
                {**clean_env, "GH_TOKEN": "   ", "GITHUB_TOKEN": fb_sentinel},
                clear=True,
            ):
                rep_fb = sealer_cli.run_doctor_checks(**common_kw)
            self.assertEqual(rep_fb["status"], "warn")
            self.assertEqual(rep_fb["exit_code"], 0)
            gh_fb = next(c for c in rep_fb["checks"] if c["name"] == "gh_token")
            self.assertEqual(gh_fb["status"], "warn")
            self.assertIn("GITHUB_TOKEN", gh_fb["detail"])
            self.assertNotIn(fb_sentinel, json.dumps(rep_fb))

            # 3. Shell GH_TOKEN set, live systemd user env missing/empty/quoted-empty -> warn, zero env dump leak
            gh_sentinel = "dummy_shell_val"
            other_env_secret = "dummy_other_val"
            for sd_stdout in (
                f"OTHER={other_env_secret}\n",
                f"GH_TOKEN=\nOTHER={other_env_secret}\n",
                f"GH_TOKEN=   \nOTHER={other_env_secret}\n",
                'GH_TOKEN=""\n',
                "GH_TOKEN=''\n",
                'GH_TOKEN="   "\n',
                "GH_TOKEN=$''\n",
            ):
                with (
                    mock.patch.dict(os.environ, {**clean_env, "GH_TOKEN": gh_sentinel}, clear=True),
                    mock.patch.object(sealer_cli.sys, "platform", "linux"),
                    mock.patch.object(sealer_cli.shutil, "which", return_value="/usr/bin/systemctl"),
                    mock.patch.object(
                        sealer_cli.subprocess,
                        "run",
                        return_value=SimpleNamespace(returncode=0, stdout=sd_stdout),
                    ) as mock_run,
                ):
                    chk_sd_miss = sealer_cli._doctor_check_gh_token(
                        skip_systemd=False,
                        systemctl_runner=None,
                    )
                self.assertEqual(chk_sd_miss["status"], "warn", msg=sd_stdout)
                self.assertIn("systemd user environment", chk_sd_miss["detail"])
                self.assertNotIn("read -rs", chk_sd_miss["fix"])
                self.assertNotIn("gh auth login", chk_sd_miss["fix"])
                self.assertEqual(mock_run.call_args.args[0], ["systemctl", "--user", "show-environment"])
                self.assertEqual(mock_run.call_args.kwargs.get("timeout"), 5.0)
                self.assertEqual(mock_run.call_args.kwargs.get("encoding"), "utf-8")
                self.assertEqual(mock_run.call_args.kwargs.get("errors"), "replace")
                self.assertNotIn(gh_sentinel, json.dumps(chk_sd_miss))
                self.assertNotIn(other_env_secret, json.dumps(chk_sd_miss))

            # 4. Shell GH_TOKEN set, live systemd user env also has non-empty GH_TOKEN -> pass, zero leak
            with (
                mock.patch.dict(os.environ, {**clean_env, "GH_TOKEN": gh_sentinel}, clear=True),
                mock.patch.object(sealer_cli.sys, "platform", "linux"),
                mock.patch.object(sealer_cli.shutil, "which", return_value="/usr/bin/systemctl"),
                mock.patch.object(
                    sealer_cli.subprocess,
                    "run",
                    return_value=SimpleNamespace(
                        returncode=0,
                        stdout=f"GH_TOKEN={gh_sentinel}\nOTHER={other_env_secret}\n",
                    ),
                ),
            ):
                chk_sd_ok = sealer_cli._doctor_check_gh_token(
                    skip_systemd=False,
                    systemctl_runner=None,
                )
            self.assertEqual(chk_sd_ok["status"], "pass")
            self.assertNotIn(gh_sentinel, json.dumps(chk_sd_ok))
            self.assertNotIn(other_env_secret, json.dumps(chk_sd_ok))

            # 5. rc != 0 and subprocess exceptions -> pass with unavailable note, zero leak
            for sub_kw in (
                {"return_value": SimpleNamespace(returncode=1, stdout=other_env_secret, stderr=other_env_secret)},
                {"side_effect": subprocess.TimeoutExpired(["systemctl"], 5.0)},
                {"side_effect": OSError(other_env_secret)},
                {"side_effect": UnicodeDecodeError("utf-8", b"\xff", 0, 1, "bad")},
            ):
                with (
                    mock.patch.dict(os.environ, {**clean_env, "GH_TOKEN": gh_sentinel}, clear=True),
                    mock.patch.object(sealer_cli.sys, "platform", "linux"),
                    mock.patch.object(sealer_cli.shutil, "which", return_value="/usr/bin/systemctl"),
                    mock.patch.object(sealer_cli.subprocess, "run", **sub_kw),
                ):
                    chk_unavail = sealer_cli._doctor_check_gh_token(
                        skip_systemd=False,
                        systemctl_runner=None,
                    )
                self.assertEqual(chk_unavail["status"], "pass")
                self.assertIn("unavailable", chk_unavail["detail"])
                self.assertNotIn(gh_sentinel, json.dumps(chk_unavail))
                self.assertNotIn(other_env_secret, json.dumps(chk_unavail))

            # 6. skip_systemd=True or missing systemctl never invokes subprocess.run
            with (
                mock.patch.dict(os.environ, {**clean_env, "GH_TOKEN": gh_sentinel}, clear=True),
                mock.patch.object(sealer_cli.sys, "platform", "linux"),
                mock.patch.object(sealer_cli.shutil, "which", return_value="/usr/bin/systemctl"),
                mock.patch.object(sealer_cli.subprocess, "run") as mock_skip_run,
            ):
                self.assertEqual(
                    sealer_cli._doctor_check_gh_token(skip_systemd=True, systemctl_runner=None)["status"],
                    "pass",
                )
                mock_skip_run.assert_not_called()

            with (
                mock.patch.dict(os.environ, {**clean_env, "GH_TOKEN": gh_sentinel}, clear=True),
                mock.patch.object(sealer_cli.sys, "platform", "linux"),
                mock.patch.object(sealer_cli.shutil, "which", return_value=None),
                mock.patch.object(sealer_cli.subprocess, "run") as mock_nosys_run,
            ):
                self.assertEqual(
                    sealer_cli._doctor_check_gh_token(skip_systemd=False, systemctl_runner=None)["status"],
                    "pass",
                )
                mock_nosys_run.assert_not_called()


class BusPermissionsRenameAndVersionAlignmentTests(unittest.TestCase):
    def test_06_bus_0700_permissions_stale_rename_cleanup_and_v3_1_alignment(self) -> None:
        daemon_mod = _load_mod("cc_ops_desktop_daemon", "desktop-agent/chaos_desktop_daemon.py")
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            secrets_dir = tmp / "secrets"
            bus_root = tmp / "bus"
            ws_root = tmp / "ws"
            ws_root.mkdir(parents=True)

            vault = cc.generate_owner_vault(secrets_dir, owner_identifier="ops-v311@example.com")
            with redirect_stdout(io.StringIO()):
                rc = sealer_cli.main([
                    "enroll-desktop",
                    "--nickname",
                    "workstation_old",
                    "--platform",
                    "linux",
                    "--secrets-dir",
                    str(secrets_dir),
                    "--workspace-root",
                    str(ws_root),
                ])
            self.assertEqual(rc, 0)

            old_umask = os.umask(0o022)
            try:
                daemon = daemon_mod.StandaloneDesktopDaemon(
                    nickname="workstation_old",
                    secrets_dir=secrets_dir,
                    bus_root=bus_root,
                    workspace_roots=[ws_root],
                )
                for expected_dir in (
                    bus_root,
                    bus_root / "queue",
                    bus_root / "results",
                    bus_root / "queue" / "workstation_old",
                    bus_root / "results" / "workstation_old",
                ):
                    self.assertTrue(expected_dir.is_dir())
                    self.assertEqual(expected_dir.stat().st_mode & 0o777, 0o700, msg=str(expected_dir))

                # Seed pending task and non-DONE result artifact before rename
                pending_task = bus_root / "queue" / "workstation_old" / "task-rename-1.json"
                pending_task.write_text('{"task_id":"rename-1"}\n', encoding="utf-8")
                pending_res = bus_root / "results" / "workstation_old" / "result-prev-1.json"
                pending_res.write_text('{"ok":true}\n', encoding="utf-8")

                new_nick = daemon.update_local_nickname("workstation_new")
                self.assertEqual(new_nick, "workstation_new")
                self.assertTrue((bus_root / "queue" / "workstation_new" / "task-rename-1.json").is_file())
                self.assertTrue((bus_root / "results" / "workstation_new" / "result-prev-1.json").is_file())
                self.assertFalse((bus_root / "queue" / "workstation_old").exists())
                self.assertFalse((bus_root / "results" / "workstation_old").exists())
            finally:
                os.umask(old_umask)

            # Version alignment across install_service, daemon CLI, upgrade-desktop.sh, and APP_VERSION
            manifest_txt = install_service.render_service_manifest(
                "linux",
                nickname="workstation_new",
                secrets_dir=secrets_dir,
                workspace_root=ws_root,
            )
            expected_display_ver = str(
                install_service.resolve_runtime_version(
                    repo_root=REPO_ROOT,
                    release_meta_path=REPO_ROOT / "RELEASE_META.json",
                ).get("version")
                or sealer_cli.APP_VERSION
            )
            self.assertIn(f"Description=ChaosControl v{expected_display_ver} ", manifest_txt)

            daemon_help = subprocess.run(
                [sys.executable, str(REPO_ROOT / "desktop-agent" / "chaos_desktop_daemon.py"), "--help"],
                capture_output=True,
                text=True,
            )
            self.assertEqual(daemon_help.returncode, 0)
            self.assertIn(f"ChaosControl v{sealer_cli.APP_VERSION}", daemon_help.stdout)

            bundle_dir = tmp / "bundle"
            verify_bundle.build_desktop_bundle(REPO_ROOT, bundle_dir)
            upg_ver = subprocess.run(
                ["bash", str(bundle_dir / "upgrade-desktop.sh"), "--source-dir", str(bundle_dir), "--verify-only"],
                capture_output=True,
                text=True,
            )
            self.assertEqual(upg_ver.returncode, 0, msg=upg_ver.stderr)
            self.assertIn(f"ChaosControl v{sealer_cli.APP_VERSION}", upg_ver.stdout)

            # Legacy chaos-control.service migration -> chaos-control-desktop.service preserving chaos-terminal.service
            fake_home = tmp / "home_mig"
            unit_dir = fake_home / ".config" / "systemd" / "user"
            unit_dir.mkdir(parents=True)
            old_svc = unit_dir / "chaos-control.service"
            term_svc = unit_dir / "chaos-terminal.service"
            old_svc.write_text("[Unit]\nDescription=LegacyControl\n", encoding="utf-8")
            term_svc.write_text("[Unit]\nDescription=ChaosTerminal\n", encoding="utf-8")

            det = install_service.detect_legacy_v1_artifacts(home_dir=fake_home)
            self.assertTrue(det["detected"])
            self.assertIn("chaos-control.service", det["unit_names"])

            recorded: list[list[str]] = []
            mig = install_service.migrate_legacy_v1_artifacts(
                home_dir=fake_home,
                systemctl_runner=lambda cmd: (recorded.append(cmd), SimpleNamespace(returncode=0))[1],
            )
            self.assertTrue(mig["ok"])
            self.assertFalse(old_svc.exists())
            self.assertTrue(term_svc.exists())
            self.assertTrue(any("chaos-control.service" in " ".join(c) for c in recorded))
            self.assertFalse(any("chaos-terminal" in " ".join(c) for c in recorded))

    def test_07_upgrader_build_apk_and_doctor_security_hardening(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)

            # 1. upgrade-desktop.sh EXCLUDED_DIRS matches verify_desktop_bundle byte-for-byte
            upgrader_txt = (REPO_ROOT / "upgrade-desktop.sh").read_text(encoding="utf-8")
            import re as _re
            blocks = _re.findall(r"EXCLUDED_DIRS = \{[^}]+\}", upgrader_txt)
            self.assertEqual(len(blocks), 2)
            for blk in blocks:
                ns: dict[str, object] = {}
                exec(blk, ns)
                self.assertEqual(ns["EXCLUDED_DIRS"], verify_bundle.EXCLUDED_DIRS)

            # 2. upgrade-desktop.sh rejects APP_VERSION AugAssign and whitespace-padded APP_VERSION
            for bad_ver_src in (
                'APP_VERSION = "4.0.0"\nAPP_VERSION += "-dirty"\n',
                'APP_VERSION = " 4.0.0 "\n',
            ):
                bad_bundle = tmp / f"bad_ver_{hash(bad_ver_src) & 0xffff}"
                verify_bundle.build_desktop_bundle(REPO_ROOT, bad_bundle)
                ver_file = bad_bundle / "core" / "version.py"
                ver_file.write_text(bad_ver_src, encoding="utf-8")
                # Update SHA256SUMS.txt so version parser is what rejects it
                lines = []
                sums_p = bad_bundle / "SHA256SUMS.txt"
                for ln in sums_p.read_text(encoding="utf-8").splitlines():
                    if ln.endswith("core/version.py"):
                        digest = hashlib.sha256(ver_file.read_bytes()).hexdigest()
                        lines.append(f"{digest}  core/version.py")
                    else:
                        lines.append(ln)
                sums_p.write_text("\n".join(lines) + "\n", encoding="utf-8")
                proc = subprocess.run(
                    ["bash", str(bad_bundle / "upgrade-desktop.sh"), "--source-dir", str(bad_bundle), "--verify-only"],
                    capture_output=True,
                    text=True,
                )
                self.assertNotEqual(proc.returncode, 0, msg=f"Accepted bad version src: {bad_ver_src!r}")

            # 3. build-apk.sh fails closed on non-executable explicit ZIPALIGN_BIN / APKSIGNER_BIN and >16 MiB Shizuku JAR
            fake_sdk = tmp / "sdk"
            bt = fake_sdk / "build-tools" / "35.0.0"
            plat = fake_sdk / "platforms" / "android-35"
            bt.mkdir(parents=True)
            plat.mkdir(parents=True)
            for tool in ("aidl", "aapt2", "d8", "zipalign", "apksigner"):
                tp = bt / tool
                tp.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
                os.chmod(tp, 0o755)
            (plat / "android.jar").write_bytes(b"")

            fake_path_bin = tmp / "pathbin"
            fake_path_bin.mkdir()
            for tool in ("zipalign", "apksigner"):
                fp = fake_path_bin / tool
                fp.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
                os.chmod(fp, 0o755)

            shizuku_dir = tmp / "shizuku"
            shizuku_dir.mkdir()
            for j in ("shizuku-aidl.jar", "shizuku-api.jar", "shizuku-provider.jar", "shizuku-shared.jar"):
                (shizuku_dir / j).write_bytes(b"small")

            bad_zipalign = tmp / "nonexec_zipalign"
            bad_zipalign.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            os.chmod(bad_zipalign, 0o644)
            env_za = dict(os.environ)
            env_za.update({
                "ANDROID_SDK_ROOT": str(fake_sdk),
                "SHIZUKU_LIBS_DIR": str(shizuku_dir),
                "ZIPALIGN_BIN": str(bad_zipalign),
                "PATH": f"{fake_path_bin}{os.pathsep}{os.environ.get('PATH', '')}",
            })
            p_za = subprocess.run(
                ["bash", str(REPO_ROOT / "android-app" / "build-apk.sh"), "--verify-only"],
                env=env_za,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(p_za.returncode, 0)
            self.assertIn("Overridden ZIPALIGN_BIN not found or not executable", p_za.stderr)

            # APKSIGNER_BIN check block fails closed without falling back to PATH
            apk_sh = (REPO_ROOT / "android-app" / "build-apk.sh").read_text(encoding="utf-8")
            self.assertIn("Overridden APKSIGNER_BIN not found or not executable", apk_sh)
            m_as = _re.search(r'if \[\[ -n "\$\{APKSIGNER_BIN:-\}" \]\]; then.*?^fi', apk_sh, _re.S | _re.M)
            self.assertIsNotNone(m_as)
            assert m_as is not None
            bad_apksigner = tmp / "nonexec_apksigner"
            bad_apksigner.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            os.chmod(bad_apksigner, 0o644)
            env_as = dict(os.environ)
            env_as.update({
                "APKSIGNER_BIN": str(bad_apksigner),
                "PATH": f"{fake_path_bin}{os.pathsep}{os.environ.get('PATH', '')}",
            })
            p_as = subprocess.run(
                ["bash", "-euo", "pipefail", "-c", f'BT_DIR="{bt}"\n{m_as.group(0)}'],
                env=env_as,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(p_as.returncode, 0)
            self.assertIn("Overridden APKSIGNER_BIN not found or not executable", p_as.stderr)

            # Oversized (>16 MiB) Shizuku JAR rejected before staging copy
            with (shizuku_dir / "shizuku-aidl.jar").open("wb") as fh:
                fh.truncate(16 * 1024 * 1024 + 1)
            env_sz = dict(os.environ)
            env_sz.update({
                "ANDROID_SDK_ROOT": str(fake_sdk),
                "SHIZUKU_LIBS_DIR": str(shizuku_dir),
            })
            p_sz = subprocess.run(
                ["bash", str(REPO_ROOT / "android-app" / "build-apk.sh"), "--verify-only"],
                env=env_sz,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(p_sz.returncode, 0)
            self.assertIn("exceeds 16777216 bytes", p_sz.stderr)

            # 4. _scrub_doctor_text redacts underscore-joined hex secrets (key_<64hex>, token_<64hex>)
            hex64 = "a1b2c3d4" * 8
            self.assertEqual(sealer_cli._scrub_doctor_text(f"key_{hex64}"), "key_[REDACTED_HEX]")
            self.assertEqual(sealer_cli._scrub_doctor_text(f"token_{hex64}"), "token_[REDACTED_HEX]")
            self.assertEqual(sealer_cli._scrub_doctor_text("kid=a1b2c3d4e5f67890"), "kid=a1b2c3d4e5f67890")

            # 5. _doctor_check_secrets_permissions flags arbitrary symlinks inside sec_dir
            sec_sym = tmp / "sec_sym"
            sec_sym.mkdir(mode=0o700)
            os.chmod(sec_sym, 0o700)
            outside = tmp / "outside_target.txt"
            outside.write_text("x", encoding="utf-8")
            (sec_sym / "rogue_link.json").symlink_to(outside)
            sym_chk = sealer_cli._doctor_check_secrets_permissions(sec_sym)
            self.assertEqual(sym_chk["status"], "fail")
            self.assertIn("rogue_link.json", sym_chk["detail"])

            # 6. _doctor_check_spki_and_vault handles FileNotFoundError raised by lstat()
            orig_lstat = Path.lstat
            def _vanish_reg(self: Path, *args, **kwargs):
                if self.name == "registry.json":
                    raise FileNotFoundError(str(self))
                return orig_lstat(self, *args, **kwargs)
            with mock.patch.object(Path, "lstat", _vanish_reg):
                chk_v, _ = sealer_cli._doctor_check_spki_and_vault(sec_sym)
            self.assertEqual(chk_v["status"], "fail")
            self.assertIn("Missing owner vault/registry file", chk_v["detail"])

            # 7. _read_text_and_chmod_0600 reads + tightens 0644 -> 0600 and rejects symlinks
            f_tok = tmp / "tok.txt"
            f_tok.write_text("secret-value\n", encoding="utf-8")
            os.chmod(f_tok, 0o644)
            self.assertEqual(sealer_cli._read_text_and_chmod_0600(f_tok, label="tok"), "secret-value\n")
            self.assertEqual(os.stat(f_tok).st_mode & 0o777, 0o600)
            f_sym = tmp / "tok_sym.txt"
            f_sym.symlink_to(f_tok)
            with self.assertRaises(ValueError):
                sealer_cli._read_text_and_chmod_0600(f_sym, label="tok")

            # 8. _parse_task_json_inline rejects NaN, Infinity, duplicate keys, and NFKC secret/bypass keys
            for bad_json in (
                '{"steps": [{"x": NaN}]}',
                '{"steps": [{"x": Infinity}]}',
                '{"steps": [], "steps": []}',
                '{"\uff41\uff50\uff49\uff3f\uff4b\uff45\uff59": "s"}',
                '{"\uff43\uff4f\uff4e\uff46\uff49\uff52\uff4d\uff3f\uff52\uff49\uff53\uff4b\uff59": true}',
            ):
                with self.assertRaises(ValueError, msg=f"Accepted bad inline task JSON: {bad_json}"):
                    sealer_cli._parse_task_json_inline(bad_json)

            # 9. _discover_android_toolchain prefers pinned 35.0.0/android-35 over newer versions
            sdk_pref = tmp / "sdk_pref"
            for bt_ver in ("35.0.0", "36.0.0"):
                d = sdk_pref / "build-tools" / bt_ver
                d.mkdir(parents=True)
                for tool in ("aapt2", "d8", "aidl"):
                    (d / tool).write_text("", encoding="utf-8")
            for plat_ver in ("android-35", "android-36"):
                d = sdk_pref / "platforms" / plat_ver
                d.mkdir(parents=True)
                (d / "android.jar").write_bytes(b"")
            with mock.patch.dict(
                os.environ,
                {"ANDROID_SDK_ROOT": str(sdk_pref), "SHIZUKU_LIBS_DIR": str(shizuku_dir)},
                clear=True,
            ):
                tc = sealer_cli._discover_android_toolchain()
            self.assertIsNotNone(tc)
            assert tc is not None
            self.assertEqual(Path(tc["ANDROID_BUILD_TOOLS_DIR"]).name, "35.0.0")
            self.assertEqual(Path(tc["ANDROID_PLATFORM_JAR"]).parent.name, "android-35")

    def test_08_upgrader_rejects_symlink_intermediates_and_non_regular_targets(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            bundle_dir = tmp / "bundle"
            verify_bundle.build_desktop_bundle(REPO_ROOT, bundle_dir)
            upgrader = bundle_dir / "upgrade-desktop.sh"
            fake_home = tmp / "home"
            fake_home.mkdir()
            env = dict(os.environ)
            env["HOME"] = str(fake_home)
            env["XDG_CONFIG_HOME"] = str(fake_home / ".config")
            env["CHAOS_SKIP_SYSTEMCTL"] = "1"

            # 1. Symlink intermediate directory is refused without writing outside $DEST
            dest_sym_dir = tmp / "dest_sym_dir"
            outside_dir = tmp / "outside_dir"
            dest_sym_dir.mkdir()
            outside_dir.mkdir()
            (dest_sym_dir / "scripts").symlink_to(outside_dir)
            p_sym_dir = subprocess.run(
                [
                    "bash",
                    str(upgrader),
                    "--source-dir",
                    str(bundle_dir),
                    "--dest",
                    str(dest_sym_dir),
                    "--bin-dir",
                    str(tmp / "bin_sym_dir"),
                ],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(p_sym_dir.returncode, 0)
            self.assertIn("Refusing symlink or non-directory intermediate", p_sym_dir.stderr)
            self.assertEqual(list(outside_dir.iterdir()), [])

            # 2. Non-regular destination (directory / FIFO) is refused and left untouched
            dest_dir_leaf = tmp / "dest_dir_leaf"
            (dest_dir_leaf / "scripts" / "chaos_control.py").mkdir(parents=True)
            p_dir_leaf = subprocess.run(
                [
                    "bash",
                    str(upgrader),
                    "--source-dir",
                    str(bundle_dir),
                    "--dest",
                    str(dest_dir_leaf),
                    "--bin-dir",
                    str(tmp / "bin_dir_leaf"),
                ],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(p_dir_leaf.returncode, 0)
            self.assertIn("Refusing to overwrite non-regular destination", p_dir_leaf.stderr)
            self.assertTrue((dest_dir_leaf / "scripts" / "chaos_control.py").is_dir())

            if hasattr(os, "mkfifo"):
                dest_fifo = tmp / "dest_fifo"
                (dest_fifo / "scripts").mkdir(parents=True)
                fifo_path = dest_fifo / "scripts" / "chaos_control.py"
                os.mkfifo(fifo_path)
                p_fifo = subprocess.run(
                    [
                        "bash",
                        str(upgrader),
                        "--source-dir",
                        str(bundle_dir),
                        "--dest",
                        str(dest_fifo),
                        "--bin-dir",
                        str(tmp / "bin_fifo"),
                    ],
                    env=env,
                    capture_output=True,
                    text=True,
                )
                self.assertNotEqual(p_fifo.returncode, 0)
                self.assertIn("Refusing to overwrite non-regular destination", p_fifo.stderr)
                self.assertTrue(fifo_path.is_fifo())

            # 3. Leaf symlink is atomically replaced by a regular file without modifying its target
            dest_leaf_sym = tmp / "dest_leaf_sym"
            dest_leaf_sym.mkdir()
            outside_file = tmp / "outside_readme.txt"
            outside_file.write_text("KEEP_OUTSIDE", encoding="utf-8")
            (dest_leaf_sym / "README.md").symlink_to(outside_file)
            p_leaf_sym = subprocess.run(
                [
                    "bash",
                    str(upgrader),
                    "--source-dir",
                    str(bundle_dir),
                    "--dest",
                    str(dest_leaf_sym),
                    "--bin-dir",
                    str(tmp / "bin_leaf_sym"),
                ],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(p_leaf_sym.returncode, 0, msg=p_leaf_sym.stderr)
            self.assertFalse((dest_leaf_sym / "README.md").is_symlink())
            self.assertTrue((dest_leaf_sym / "README.md").is_file())
            self.assertEqual(outside_file.read_text(encoding="utf-8"), "KEEP_OUTSIDE")


if __name__ == "__main__":
    unittest.main()
