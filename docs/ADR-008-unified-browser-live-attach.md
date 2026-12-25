<!-- SPDX-License-Identifier: MIT -->
# ADR-008: Unified Browser Execution — Live Chrome Attach, Out-of-Process Playwright & Warm SHAFT Parity

- **Status:** Accepted Architecture Specification (Wave B1–B3)
- **Date:** 2026-12-25
- **Extends:** ADR-002, ADR-003 (`MAX_APPROVALS = 1`), ADR-005 (Two-Gate UX), ADR-006 (ChaosTerminal Handoff), ADR-007 (Hardware-Origin Confirm), and `#127` / `#144` / `#149`

## Context

Desktop browser automation requires two complementary operating postures:

1. **Signed-in live browser attach (`mode: "live_attach"`):** Exercises the owner's running Chrome/Chromium/Edge/Brave session in place (preserving SSO cookies, hardware passkey trust, and 2FA state) without stealing OS focus, hijacking active tabs, or exporting raw cookie databases.
2. **Separate browser isolation (`mode: "persistent_profile"` and `mode: "isolated"`):** Runs secondary brand profiles (`~/.chaos-control/browser-profiles/<name>`, `0700`) or clean ephemeral contexts with full process-group `BrowserWatchdog` reaping.

Chrome 136+ / 144+ disables `--remote-debugging-port` on default User Data directories and instead exposes loopback debugging via `chrome://inspect/#remote-debugging` writing a `0600` two-line `<port>\n<ws_path>` `DevToolsActivePort` capability file without HTTP `/json/version`. Simultaneously, PEP-668 Linux hosts run `chaos-control-desktop.service` under `/usr/bin/python3` for `gi.repository.Atspi` compatibility, keeping `playwright` out of global system packages.

## Decision

1. **Three Isolation Modes (`live_attach`, `persistent_profile`, `isolated`) × Three Engines (`playwright`, `shaft-mcp`, `shaft-cli`, `auto`):**
   - `PlaywrightWorkerAdapter` runs out-of-process over stdio JSON-RPC inside `~/.chaos-control/runtime/browser-venv` (`0700`, zero root daemon third-party imports).
   - `ShaftMcpBrowserAdapter` connects to persistent stdio/loopback `ShaftMcpClient` (`AutomatestHQ/shaft#8508`) for WebDriver BiDi, `.shaft/act-cache` self-healing, OculiX 4.0 visual assertions, and CWV traces.
   - `ShaftCliBrowserAdapter` provides zero-daemon CLI fallback when `shaft-cli` is installed.
2. **Chrome 136+/144+ `DevToolsActivePort` Discovery (`desktop-agent/browser_bridge.py`):**
   - Validates `DevToolsActivePort` via `O_NOFOLLOW | O_NONBLOCK`, `S_ISREG`, UID match, `<= 256` bytes, live `check_profile_lock` (`locked == True`), and loopback TCP probe.
   - Scrubs `ws://127.0.0.1:<port>/devtools/browser/<uuid>` capability paths via `redact_devtools_ws_url` across all logs, telemetry, and Drive receipts.
   - Classifies bounded handshake errors into `DEVTOOLS_ACTIVE_PORT_MISSING`, `DEVTOOLS_PORT_STALE`, and `CDP_ATTACH_CONSENT_REQUIRED`.
3. **Target-Scoped Live-Attach Firewall (`desktop-agent/browser_domain_guard.py`):**
   - Tracks `_owned_target_ids` (default `tab_policy: "new_tab"` with `Target.createTarget(background=True)`), preserving pre-existing user tabs while enforcing `BROWSER_DOMAIN_DENIED` on agent-owned targets, popups (`openerId`), iframes, and workers.
   - Hard-blocks `browser.storage_save`, `browser.storage_load`, and CDP cookie dumps in `live_attach` with `LIVE_PROFILE_COOKIE_EXPORT_FORBIDDEN`, and strips OAuth query tokens via `scrub_oauth_url_params`.
4. **Expanded 13-Command `browser.*` Surface & Provisioning (`Waves B2–B3`):**
   - Registers `browser.{open,tabs,navigate,dom,act,upload_file,wait_for,screenshot,storage_save,storage_load,trace_start,trace_stop,close}` under `MAX_APPROVALS = 1`, unified `batch_timeout_ms` worker termination, `./chaos-control browser-setup`, and `chaos-control doctor` Check #6.
