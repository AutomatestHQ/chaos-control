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
| vercel-labs/skills (`v1.12.2@248fea646fa7fdc2ebee05b7c083550047bc884b`) | MIT | Clean-room skills-lock.json v2 computedHash attestation, unpinned skill-script & `--bypass-audit` confinement (0 lines copied; skills.sh telemetry firewalled) |
| heygen-com/hyperframes (`969264f883a8c3e451c8ae44ad9cdeb74667f3e1`), bradautomates/claude-video (`03ceb42f7fa2`) | Apache-2.0 / MIT | Sibling harness credential-store masking, child CLI telemetry scrubbing, session-token loopback preview guard |
| cjpais/Handy (`v0.10.3@bd77b22ee33231114da09aff91b37810b9d0e955`), Silero VAD v6.2, NVIDIA Parakeet TDT 0.6B v3 | MIT / CC-BY-4.0 | Clean-room 0-VRAM CPU push-to-talk dictation pipeline (non-commercial Moonshine checkpoints firewalled) |
| onlook-dev/onlook (`v2.0.2@7b17f48c59adb7ac4ec30a6982e4971f22846c2b`), stablyai/orca (`v1.4.321@b089d42b4c9d304c275ac8aad0e9aeeb91b24f15`), nexu-io/open-design (`v0.27.4@ed27ee546ea8a3a99e8842dbf118c4ecce8073e1`), usestrix/strix (`v1.8.1@0ac7e0ee646a00a29edbd771ef265141e39dc207`) | Apache-2.0 / MIT | 3-boundary guest DOM isolation, 0600 SSH stdio worker handshake, SSRF private/CGNAT blocker, loopback-only ephemeral DAST sandbox (0 lines copied; third-party relays/telemetry firewalled) |
| ReadKnit/rknit (`v0.0.7@c347714dbec67f0b1f87131f285ec1afa63afaa8`), ReadKnit/chrome-extension (`v0.0.3@f9e550a1d9d674d86a8d02b64aa65d9fcfffce14`), ReadKnit/js-plugins (`e02ba300f5ee62dae3f456cfe27b3704e99f0a64`), Ahmed-Ali/readable-rs (`v0.2.5@ada65f28467197a02742b47875fca64302e336d8`) | MIT / Apache-2.0 | Clean-room single-approval `BookCrawlLease` (`MAX_APPROVALS = 1`), TDM `Content-Signal` / `tdmrep.json` check, courtesy circuit breaker, and Native-Messaging MCP frame guard (`0` lines copied; dynamic JS plugin eval and `<all_urls>` cookie jars firewalled) |
| RinDig/icm-architect (`8bc2f5610d3843b3ffa31a142effe6b6337fef3c`), RinDig/Interpretable-Context-Methodology (`02ba5d85c7871b75c7c702a2d8da6524723d53d4`, `arXiv:2603.16021v2`) | MIT | Clean-room single-approval `TwoGateExecutionPlan` (`MAX_APPROVALS = 1`), `check.md` short-circuiting, `Do NOT load` / `Write Scope` locks, backup/case-fold/SHA-256 `_archive/` parity gates (`0` lines copied) |
| mankidev/antialgorithm (`71e13cd50228f9191d941e969ed5cb4b3f952224`, `v1.1.0@8e00a8ef02820454e02553e4af3f2ab597122455`) | MIT | Clean-room `flock`/`msvcrt` `0600` `O_NOFOLLOW` anti-repeat seed guard, corrupt-line quarantine, and `ADR-005` Two-Gate `CampaignApprovalLease` (`0` lines copied) |
| deepseek-ai/3FS (`vnext@20e7166e210ee281e4a9994f148545c1e6a21006`, `main@e23f2af4a0c39a4270888737a35a7327a5e59a5d`) | MIT | Clean-room single-approval `KvSlotPersistenceLease`, tenant scope isolation, `0600` `O_NOFOLLOW` slot writer, NVMe free-space/TBW circuit breaker, and single-node `hf3fs` mount block (`0` lines copied) |
| debpalash/VoiceStudio (`v0.6.3@ff65067`) | AGPL-3.0-only (firewalled) | Clean-room ideas-only hazard remediation: `VoiceBatchDubLease`, LAN PIN / wildcard-CORS / proxy-admin firewall, install-dir wipe & symlink watch-dir guard, `0600` resume manifest, and stale progress watermark eviction (`0` lines copied; `AGPL-3.0` strictly firewalled) |

Approved local model identifiers remain allowlisted in `desktop-agent/local_gpu_workers.py`. Rejected SPDX identifiers stay blocked: `OmAI-1.0`, `qwen-research`, `lfm1.0`, `AGPL-3.0`.
