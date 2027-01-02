#!/usr/bin/env python3
"""Wave LLV Phase-2 hardening tests: command-scoped lease preflight, scrubber & sealer."""

from __future__ import annotations

import hashlib
import importlib.util
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from core.campaign_runner import enforce_upfront_lease_admission  # noqa: E402
from core.learning_engine import scrub_sensitive_telemetry  # noqa: E402
from core.three_d_lease import DENY_NON_PERMISSIVE_3D_OR_AUDIO, _DENY_MARKERS  # noqa: E402
from security import chaos_crypto as cc  # noqa: E402

SEALER_PATH = REPO_ROOT / "agent-client" / "offline_drive_sealer.py"


def _load_sealer():
    spec = importlib.util.spec_from_file_location("chaos_offline_drive_sealer_e2", SEALER_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _make_vault() -> dict:
    priv_pem, spki_der = cc.generate_p256_keypair()
    owner_hash = hashlib.sha256(spki_der).hexdigest()
    return {
        "kid": owner_hash[:16],
        "owner_hash": owner_hash,
        "e2ee_master_key": b"\x22" * 32,
        "signing_priv_pem": priv_pem,
        "signing_pub_spki_der": spki_der,
    }


class LlvCtlE2CommandScopeAndScrubberTests(unittest.TestCase):
    def test_pure_github_issue_batch_prose_with_deny_marker_passes(self) -> None:
        marker = _DENY_MARKERS[0]
        plan = {
            "task_id": "llv-gh-prose-ok",
            "steps": [
                {
                    "cmd": "github.issue_batch",
                    "owner": "AutomatestHQ",
                    "repo": "chaos-control",
                    "operations": [
                        {
                            "op": "create_issue",
                            "title": f"Document blocked upstream {marker}",
                            "body": f"Blocked model reference inside Markdown prose: {marker}",
                        }
                    ],
                }
            ],
        }
        self.assertIsNone(enforce_upfront_lease_admission(plan))

    def test_pure_github_repo_metadata_prose_passes(self) -> None:
        marker = _DENY_MARKERS[0]
        plan = {
            "task_id": "llv-gh-meta-ok",
            "steps": [
                {
                    "cmd": "github.repo_metadata",
                    "owner": "AutomatestHQ",
                    "repo": "chaos-control",
                    "title": f"Audit note mentioning {marker}",
                    "body": f"Firewall policy blocks {marker}",
                }
            ],
        }
        self.assertIsNone(enforce_upfront_lease_admission(plan))

    def test_mixed_batch_with_cli_exec_or_model_step_fails_closed(self) -> None:
        marker = _DENY_MARKERS[0]
        mixed_cli = {
            "task_id": "llv-mixed-cli-deny",
            "steps": [
                {
                    "cmd": "github.issue_batch",
                    "owner": "AutomatestHQ",
                    "repo": "chaos-control",
                    "operations": [{"op": "create_issue", "title": "safe", "body": f"doc {marker}"}],
                },
                {
                    "cmd": "cli.exec_scoped",
                    "argv": ["python3", "-c", f"print('{marker}')"],
                },
            ],
        }
        with self.assertRaises(cc.ChaosSecurityError) as ctx_cli:
            enforce_upfront_lease_admission(mixed_cli)
        self.assertEqual(ctx_cli.exception.code, DENY_NON_PERMISSIVE_3D_OR_AUDIO)

        mixed_model = {
            "task_id": "llv-mixed-model-deny",
            "steps": [
                {
                    "cmd": "github.issue_batch",
                    "owner": "AutomatestHQ",
                    "repo": "chaos-control",
                    "operations": [{"op": "create_issue", "title": "safe", "body": f"doc {marker}"}],
                },
                {
                    "cmd": "gpu.run",
                    "capability": "3d_mesh_gen",
                    "model": marker,
                },
            ],
        }
        with self.assertRaises(cc.ChaosSecurityError) as ctx_model:
            enforce_upfront_lease_admission(mixed_model)
        self.assertEqual(ctx_model.exception.code, DENY_NON_PERMISSIVE_3D_OR_AUDIO)

    def test_github_batch_with_embedded_model_key_fails_closed(self) -> None:
        marker = _DENY_MARKERS[0]
        smuggled = {
            "task_id": "llv-smuggled-model",
            "steps": [
                {
                    "cmd": "github.issue_batch",
                    "owner": "AutomatestHQ",
                    "repo": "chaos-control",
                    "model": marker,
                    "operations": [{"op": "create_issue", "title": "t", "body": "b"}],
                }
            ],
        }
        with self.assertRaises(cc.ChaosSecurityError) as ctx:
            enforce_upfront_lease_admission(smuggled)
        self.assertEqual(ctx.exception.code, DENY_NON_PERMISSIVE_3D_OR_AUDIO)

        # Tuple operations, uppercase MODEL key, and nested cmd/argv smuggling must all fail closed.
        for smuggle_case in (
            {
                "steps": [
                    {
                        "cmd": "github.issue_batch",
                        "owner": "AutomatestHQ",
                        "repo": "chaos-control",
                        "operations": ({"op": "create_issue", "MODEL": marker, "title": "t", "body": "b"},),
                    }
                ]
            },
            {
                "steps": [
                    {
                        "cmd": "github.issue_batch",
                        "owner": "AutomatestHQ",
                        "repo": "chaos-control",
                        "operations": [{"op": "create_issue", "cmd": "cli.exec_scoped", "argv": [marker]}],
                    }
                ]
            },
            {
                "steps": [
                    {
                        "cmd": "github.issue_batch",
                        "owner": "AutomatestHQ",
                        "repo": "chaos-control",
                        "operations": [{"op": "create_issue", "title": "t", "body": "b", "weights_ref": marker}],
                    }
                ]
            },
        ):
            with self.assertRaises(cc.ChaosSecurityError):
                enforce_upfront_lease_admission(smuggle_case)

    def test_scrubber_preserves_hex_sha_broker_backup_and_html_code_bytes(self) -> None:
        sha = "9049596916c589514887419710ee94a74526cfec"
        backup = "backup-AutomatestHQ__chaos-engine-issue-1527-1798769959123.json"
        backup_patch = "backup-AutomatestHQ__chaos-engine-issue-1527-1798769959123.patch"
        html_summary = "<summary>Diff: <code>01-LLV-CE-E1.patch</code> (9938 B)</summary>"
        html_bytes = "<code>05-LLV-CT-E1.patch</code> (5290 bytes)"
        out = scrub_sensitive_telemetry(
            {
                "sha": sha,
                "backup": backup,
                "backup_patch": backup_patch,
                "html_summary": html_summary,
                "html_bytes": html_bytes,
            }
        )
        self.assertEqual(out["sha"], sha)
        self.assertEqual(out["backup"], backup)
        self.assertEqual(out["backup_patch"], backup_patch)
        self.assertEqual(out["html_summary"], html_summary)
        self.assertEqual(out["html_bytes"], html_bytes)

    def test_scrubber_still_redacts_real_visa_pan_adjacent_letters_and_otp_phrases(self) -> None:
        out = scrub_sensitive_telemetry(
            {
                "pan": "card=4532015112830366",
                "pan_adj": "pan4532015112830366USD",
                "pan_dash": "4532-0151-1283-0366",
                "pan_issue": "billing-issue-4532-0151-1283-0366-confirmed",
                "pan_issue_epoch_confirmed": "billing-issue-453-2015112830366-confirmed",
                "pan_issue_epoch_txt": "billing-issue-453-2015112830366.txt",
                "pan_issue_epoch_bare": "billing-issue-453-2015112830366",
                "otp1": "code: 123456",
                "otp2": "OTP is 123456",
                "otp3": "verification code 482910",
                "otp4": "OTP -> 482910",
                "otp5": "code => 123456",
                "otp6": "Your OTP: <b>123456</b>",
                "otp7": "SMS/OTP: 123456",
            }
        )
        self.assertEqual(out["pan"], "card=[REDACTED_PAN]")
        self.assertEqual(out["pan_adj"], "pan[REDACTED_PAN]USD")
        self.assertEqual(out["pan_dash"], "[REDACTED_PAN]")
        self.assertEqual(out["pan_issue"], "billing-issue-[REDACTED_PAN]-confirmed")
        self.assertEqual(out["pan_issue_epoch_confirmed"], "billing-issue-[REDACTED_PAN]-confirmed")
        self.assertEqual(out["pan_issue_epoch_txt"], "billing-issue-[REDACTED_PAN].txt")
        self.assertEqual(out["pan_issue_epoch_bare"], "billing-issue-[REDACTED_PAN]")
        self.assertEqual(out["otp1"], "code: [REDACTED_OTP]")
        self.assertEqual(out["otp2"], "OTP is [REDACTED_OTP]")
        self.assertEqual(out["otp3"], "verification code [REDACTED_OTP]")
        self.assertEqual(out["otp4"], "OTP -> [REDACTED_OTP]")
        self.assertEqual(out["otp5"], "code => [REDACTED_OTP]")
        self.assertEqual(out["otp6"], "Your OTP: <b>[REDACTED_OTP]</b>")
        self.assertEqual(out["otp7"], "SMS/OTP: [REDACTED_OTP]")

    def test_multi_repo_github_wave_batch_and_bounds(self) -> None:
        sealer = _load_sealer()
        repos = [
            {
                "owner": "AutomatestHQ",
                "repo": f"repo-{i}",
                "operations": [{"op": "create_issue", "title": f"t-{i}", "body": f"b-{i}"}],
            }
            for i in range(3)
        ]
        batch = sealer.build_multi_repo_github_wave_batch(
            repos,
            target_nickname="workstation",
            stop_bg_on_complete=True,
            batch_timeout_ms=60_000,
        )
        self.assertEqual(len(batch["steps"]), 3)
        self.assertEqual(batch["target_nickname"], "workstation")

        with self.assertRaises(ValueError):
            sealer.build_multi_repo_github_wave_batch([])
        with self.assertRaises(ValueError):
            sealer.build_multi_repo_github_wave_batch(
                [
                    {
                        "owner": "AutomatestHQ",
                        "repo": f"r-{i}",
                        "operations": [{"op": "create_issue", "title": "t", "body": "b"}],
                    }
                    for i in range(sealer.MAX_GITHUB_WAVE_REPOS + 1)
                ]
            )

        # Reject multi-repo wave exceeding MAX_GITHUB_WAVE_BYTES (2 MiB) and NaN values.
        big_body = "x" * 60_000
        oversized_repos = [
            {
                "owner": "AutomatestHQ",
                "repo": f"big-{i}",
                "operations": [{"op": "create_issue", "title": "t", "body": big_body} for _ in range(2)],
            }
            for i in range(20)
        ]
        with self.assertRaises(ValueError):
            sealer.build_multi_repo_github_wave_batch(oversized_repos)

        with self.assertRaises(ValueError):
            sealer.build_multi_repo_github_wave_batch(
                [
                    {
                        "owner": "AutomatestHQ",
                        "repo": "nan-repo",
                        "operations": [{"op": "create_issue", "title": "t", "body": "b", "meta": float("nan")}],
                    }
                ]
            )

    def test_seal_drive_queue_task_rejects_session_id_and_allows_gh_prose(self) -> None:
        sealer = _load_sealer()
        vault = _make_vault()
        marker = _DENY_MARKERS[0]

        with self.assertRaises(ValueError):
            sealer.seal_drive_queue_task(
                {"steps": [{"cmd": "ping"}], "session_id": "sess-leak-001"},
                vault,
                target_nickname="desk-1",
                target_slot="desktop",
                target_device_spki_sha256="b" * 64,
                task_id="llv-sess-reject",
                seq_ms=1_798_769_959_000,
            )

        wave = sealer.build_multi_repo_github_wave_batch(
            [
                {
                    "owner": "AutomatestHQ",
                    "repo": "chaos-control",
                    "operations": [
                        {
                            "op": "create_issue",
                            "title": "Epic prose test",
                            "body": f"Blocked upstream note: {marker}",
                        }
                    ],
                }
            ],
            target_nickname="desk-1",
        )
        sealed = sealer.seal_drive_queue_task(
            wave,
            vault,
            target_nickname="desk-1",
            target_slot="desktop",
            target_device_spki_sha256="b" * 64,
            task_id="llv-wave-ok",
            seq_ms=1_798_769_959_001,
        )
        self.assertEqual(sealed["file_name"], "task-llv-wave-ok.json")
        self.assertEqual(sealed["envelope"]["v"], 3)

    def test_seal_drive_queue_task_rejects_non_permissive_model_offline(self) -> None:
        sealer = _load_sealer()
        vault = _make_vault()
        marker = _DENY_MARKERS[0]
        with self.assertRaises(cc.ChaosSecurityError) as ctx:
            sealer.seal_drive_queue_task(
                {
                    "steps": [
                        {
                            "cmd": "cli.exec_scoped",
                            "argv": ["python3", "-c", "print(1)"],
                            "capability": "3d_mesh_gen",
                            "model": marker,
                        }
                    ]
                },
                vault,
                target_nickname="desk-1",
                target_slot="desktop",
                target_device_spki_sha256="b" * 64,
                task_id="llv-deny-model",
                seq_ms=1_798_769_959_002,
            )
        self.assertEqual(ctx.exception.code, DENY_NON_PERMISSIVE_3D_OR_AUDIO)


if __name__ == "__main__":
    unittest.main()
