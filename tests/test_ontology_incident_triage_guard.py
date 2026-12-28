from __future__ import annotations

import os
import stat
import tempfile
import unittest

from core import ontology_incident_triage_guard as guard


class TestOntologyIncidentTriageGuard(unittest.TestCase):
    def test_lease_constants_and_single_approval(self) -> None:
        self.assertEqual(guard.APP_VERSION, "4.0.3")
        self.assertEqual(guard.APP_VERSION_CODE, 38)
        self.assertEqual(guard.MAX_APPROVALS, 1)
        self.assertEqual(guard.MID_RUN_APPROVALS_ALLOWED, 0)
        self.assertEqual(guard.POST_RUN_APPROVALS_ALLOWED, 0)
        with self.assertRaises(ValueError):
            guard.IncidentGraphTriageLease("l1", 1000, approvals_used=2)
        with self.assertRaises(ValueError):
            guard.IncidentGraphTriageLease("lb", 1000, approvals_used=True)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            guard.IncidentGraphTriageLease("lv", 1000, max_vram_mib=guard.WORKSTATION_MAX_VRAM_MIB + 1)
        with self.assertRaisesRegex(guard.RemediationFirewallError, "PROPOSED_REMEDIATION_EXECUTION_FORBIDDEN"):
            guard.IncidentGraphTriageLease("l2", 1000, allow_remediation_exec=True)

    def test_remediation_firewall_blocks_mutating_and_r1_bypass_commands(self) -> None:
        lease = guard.IncidentGraphTriageLease("l3", 1000)
        lease.assert_command_read_only("ls -la /tmp")
        lease.assert_command_read_only("git status")
        lease.assert_command_read_only("git branch --list")
        lease.assert_command_read_only("ip addr show")
        lease.assert_command_read_only("nvidia-smi --query-gpu=memory.used --format=csv")
        for bad_cmd in (
            "systemctl restart nginx",
            "ls -la /tmp; rm -rf /",
            "cat /etc/passwd > /tmp/out",
            "python3 -c 'print(1)'",
            "/tmp/evil/ls",
            "./cat /etc/hosts",
            "rg --pre id pattern /etc/hosts",
            "find /tmp -delete",
            "git -c core.pager=sh status",
            "git branch -D main",
            "git branch new-branch",
            "git diff --no-index /etc/passwd /dev/null",
            "ip netns exec evil id",
            "ip link set eth0 down",
            "ss -K dst 127.0.0.1",
            "date -s 2020-01-01",
            "journalctl --vacuum-size=1M",
            "dmesg -C",
            "nvidia-smi -r",
            "nvidia-smi -pm0",
            "nvidia-smi -f /tmp/out",
            "sh -c id",
            "echo $SECRET",
            "curl https://example.com",
        ):
            with self.assertRaisesRegex(guard.RemediationFirewallError, "PROPOSED_REMEDIATION_EXECUTION_FORBIDDEN", msg=bad_cmd):
                lease.assert_command_read_only(bad_cmd)

    def test_audit_offline_rca_env(self) -> None:
        ok, v = guard.audit_offline_rca_env({}, requested_vram_mib=2048)
        self.assertTrue(ok)
        self.assertEqual(v, [])
        ok2, v2 = guard.audit_offline_rca_env(
            {"modelscope_api_key": "secret", "GEMINI_API_KEY": "other", "OPENAI_API_KEY": 0},  # type: ignore[dict-item]
            requested_vram_mib=5000,
        )
        self.assertFalse(ok2)
        self.assertIn("BLOCKED_CLOUD_KEY:MODELSCOPE_API_KEY", v2)
        self.assertIn("BLOCKED_CLOUD_KEY:GEMINI_API_KEY", v2)
        self.assertIn("BLOCKED_CLOUD_KEY:OPENAI_API_KEY", v2)
        self.assertIn("VRAM_CAP_EXCEEDED:5000>4740", v2)

        ok3, v3 = guard.audit_offline_rca_env({}, requested_vram_mib=True)  # type: ignore[arg-type]
        self.assertFalse(ok3)
        self.assertTrue(any(item.startswith("VRAM_CAP_INVALID:") for item in v3))

    def test_scrub_chat_dual_fingerprint_and_truncated_key(self) -> None:
        fake_pat = "gh" + "s_" + ("x" * 24)
        fake_sts = "AS" + "IA" + ("A" * 16)
        fake_priv = "-----" + "BEGIN RSA " + "PRIVATE KEY-----\nMIIE_TRUNCATED"
        raw = f"Alert from alice@example.com Bearer abc.def.ghi {fake_pat} {fake_sts} cc @oncall-lead {fake_priv}"
        out = guard.scrub_incident_chat_and_dual_fingerprint(raw)
        self.assertNotIn("alice@example.com", out["scrubbed_text"])
        self.assertNotIn("abc.def.ghi", out["scrubbed_text"])
        self.assertNotIn(fake_pat, out["scrubbed_text"])
        self.assertNotIn(fake_sts, out["scrubbed_text"])
        self.assertNotIn("oncall-lead", out["scrubbed_text"])
        self.assertNotIn("MIIE_TRUNCATED", out["scrubbed_text"])
        self.assertNotEqual(out["original_sha256"], out["scrubbed_sha256"])

    def test_filter_observations_as_of_t0_monotonic_and_canary(self) -> None:
        obs = [
            {"id": "d1", "slot": "desktop", "occurred_ms": 90, "ingested_ms": 95, "available_ms": 100},
            {"id": "inverted", "slot": "desktop", "occurred_ms": 100, "ingested_ms": 50, "available_ms": 90},
            {"id": "m_late", "slot": "mobile", "occurred_ms": 100, "ingested_ms": 100, "available_ms": 101},
            {"id": "other", "slot": "tablet", "occurred_ms": 50, "ingested_ms": 50, "available_ms": 50},
        ]
        kept = guard.filter_observations_as_of_t0(obs, t0_ms=100, plant_canary=True)
        self.assertEqual([x["id"] for x in kept], ["d1"])

        with self.assertRaises(guard.CanaryLeakError):
            guard.filter_observations_as_of_t0(
                [{"id": "__canary__", "slot": "desktop", "occurred_ms": 50, "ingested_ms": 50, "available_ms": 50, "is_canary": False}],
                t0_ms=100,
            )

        with self.assertRaises(ValueError):
            guard.filter_observations_as_of_t0([{"slot": "desktop"}], t0_ms=100)

        with self.assertRaises(ValueError):
            guard.filter_observations_as_of_t0([], t0_ms=100, allowed_slots=())

    def test_write_turtle_snapshot_0600_and_symlink_refusal(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "snap.ttl")
            guard.write_turtle_snapshot_0600(path, "@prefix ops: <urn:ops> .\n")
            mode = stat.S_IMODE(os.lstat(path).st_mode)
            self.assertEqual(mode, 0o600)

            link_path = os.path.join(tmp, "link.ttl")
            os.symlink(path, link_path)
            with self.assertRaises(OSError):
                guard.write_turtle_snapshot_0600(link_path, "evil")

            sym_dir = os.path.join(tmp, "dirlink")
            os.symlink(tmp, sym_dir)
            with self.assertRaises(OSError):
                guard.write_turtle_snapshot_0600(os.path.join(sym_dir, "nested.ttl"), "evil")

            sub = os.path.join(tmp, "sub")
            os.mkdir(sub)
            with self.assertRaises(OSError):
                guard.write_turtle_snapshot_0600(os.path.join(sym_dir, "sub", "escaped.ttl"), "evil")

    def test_r2_getopt_abbrev_rg_file_grep_nvidia_and_mismatched_end_pem(self) -> None:
        lease = guard.IncidentGraphTriageLease("l-r2", 1000)
        for bad_cmd in (
            "ss --ki dst 192.0.2.1:1",
            "ss --fi=/tmp/f",
            "ss -N net1",
            "date --se=invalid",
            "date --fi=/tmp/f",
            "dmesg --cl",
            "dmesg --read-cl",
            "dmesg --console-l=1",
            "journalctl --rot",
            "journalctl --vacuum-s=1M",
            "journalctl --upd",
            "journalctl --set",
            "rg --hostname-bin=id pat .",
            "file -C -m /tmp/magic",
            "grep -rf /etc/passwd pat .",
            "grep --fi=/etc/passwd pat .",
            "nvidia-smi -i --gpu-reset",
            "nvidia-smi --query-gpu --gpu-reset",
        ):
            with self.assertRaisesRegex(guard.RemediationFirewallError, "PROPOSED_REMEDIATION_EXECUTION_FORBIDDEN", msg=bad_cmd):
                lease.assert_command_read_only(bad_cmd)

        fake_pem = "-----" + "BEGIN RSA " + "PRIVATE KEY-----\nMIIE_TOP_SECRET\n-----" + "END OTHER-----\n-----" + "END RSA " + "PRIVATE KEY-----"
        out = guard.scrub_incident_chat_and_dual_fingerprint(fake_pem)
        self.assertNotIn("MIIE_TOP_SECRET", out["scrubbed_text"])


if __name__ == "__main__":
    unittest.main()
