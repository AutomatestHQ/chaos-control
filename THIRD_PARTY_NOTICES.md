# Third-Party Notices

ChaosControl clean-room implementations studied public references and copied zero source lines.

| Reference | License | Use |
| --- | --- | --- |
| lymvista/DeskDive | MIT OR Apache-2.0 | HUD exclusion, scene revision, takeover, voice duplex patterns |
| NVIDIA/NOCA | Apache-2.0 | Visual preflight, RFC 8785 idempotency, timeout reconcile, JWS manifests |
| NVIDIA/skills and NVIDIA/SkillSpector | Apache-2.0 | Bundle resource drift, archive ceilings, LP/TP gates, GPU readiness |
| cloudspannerecosystem/spannercg | MIT | Workstation graph serving, blast radius, graph_revision fencing |
| pierridotite/web-agent-testers, explore-compile-replay, mobile-agent-testers | MIT / Apache-2.0 | Vault slots, known-defect checkpoints, bounded playbook healing |
| RFC 9449 DPoP, google/skills | IETF / Apache-2.0 | Sender-constrained proofs, CSPRNG jti replay cache |
| openai/codex, google-gemini/gemini-cli, OpenCode ACP | Apache-2.0 | Kernel sandbox carveouts, stdio worker multiplexer |
| microsoft/playwright-mcp, browserbase/stagehand, mobile-dev-inc/Maestro | Apache-2.0 / MIT | Playbook actCache, spatial selectors, loopback Host guard |
| TensorZero, Promptfoo | Apache-2.0 | MCP redirect reject, AIMD 429 backoff, PAC/cred hardening |
| ComputerUseAgent/AutoCua (`0e6e1b3260648177be4c4ac11a12bcbd281dc892`) | MIT | Unshown-ID rejection, zero-DOM-mutation screenshot SoM, blind `[vault]` injector, no-scrcpy Android screenshot profiles |
| Zen-Labs-Corp/hatamoto (`fec6fdf0bc373d9ea3eef5359c4df920cadf7d6c`) | Apache-2.0 (`NOTICE` + `TRADEMARKS.md`) | Signed auto-update supervisor with maintenance window and health-probe auto-rollback |
| kajisho5/ffmpeg-skill (`6e452fe4f3f1d15787a02c061e4a7736bf1fa2b6`, `doi:10.5281/zenodo.23720216`) | MIT | Safe media I/O collision guard, contact-sheet `look`, HW encoder fallback probe, `S:M` `output_identity` receipts |
| wyzowl/sfx-kit (`71815349a59fd9aa157fd61fedb2ae8482c96f39`) | CC0-1.0 | Perceptual earcon sync envelope & duplex-voice ducking contract |
| cursor/plugins (`200f83121db39557df1aaed3bd11738d6b4f2eff`) | MIT | Verification harness safety guards (trigger firewall, PID teardown, shared-instance isolation, dry-run purity) |

Approved local model identifiers remain allowlisted in `desktop-agent/local_gpu_workers.py`. Rejected SPDX identifiers stay blocked: `OmAI-1.0`, `qwen-research`, `lfm1.0`, `AGPL-3.0`.
