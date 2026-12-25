# ChaosControl Subskill: Unified Browser Execution & Chrome 136+/144+ Live Attach (ADR-008)

Use this subskill when planning or executing desktop `browser.*` campaigns under ChaosControl `MAX_APPROVALS = 1`.

## 1. Three Isolation Modes (`mode`)

| Mode | Use When | Default `tab_policy` | `BrowserWatchdog` | `browser.storage_save` |
| :--- | :--- | :--- | :--- | :--- |
| `live_attach` | Operating authenticated SSO/2FA/passkey sessions in the owner's running Chrome/Chromium/Edge/Brave | `new_tab` (`Target.createTarget` background, `focus_stolen: false`) | **DISABLED** (never kills user browser PID) | **FORBIDDEN** (`LIVE_PROFILE_COOKIE_EXPORT_FORBIDDEN`) |
| `persistent_profile` | Dedicated secondary brand profile at `~/.chaos-control/browser-profiles/<profile_name>` (`0700`) | `active_tab` | **ENABLED** (`killpg` <= 2s) | Allowed (`0600`) |
| `isolated` (default) | Clean-room verification or untrusted URL inspection | `active_tab` | **ENABLED** (`killpg` <= 2s + 90s idle reap) | Allowed (`0600`) |

## 2. Three Execution Engines (`engine`)

- `auto` (default): resolves `playwright` (out-of-process `desktop-agent/playwright_worker.py` in `~/.chaos-control/runtime/browser-venv`) -> `shaft-mcp` (warm stdio/loopback `ShaftMcpClient`) -> `shaft-cli` -> fail-closed `UNSUPPORTED_BACKEND`.
- `require_self_healing: true` or `require_visual_oculix: true`: forces `shaft-mcp` (fail-closed `SHAFT_MCP_UNAVAILABLE`).
- `attachWsUrl` / `userDataDir` parameter parity coordinates directly with `AutomatestHQ/shaft#8508`.

## 3. Chrome 136+/144+ One-Time Setup

```bash
./chaos-control browser-setup --install-playwright
./chaos-control browser-setup --verify-live-attach
./chaos-control doctor --json
```

In Chrome 136+/144+, open `chrome://inspect/#remote-debugging`, enable remote debugging, and approve the local `"Allow remote debugging?"` prompt once. ChaosControl reads `<user_data_dir>/DevToolsActivePort` via `O_NOFOLLOW` on `127.0.0.1` only (`NON_LOOPBACK_REFUSED` on remote hosts) and always scrubs bearer UUIDs via `redact_devtools_ws_url`.

## 4. 13-Command `browser.*` Surface (`MAX_APPROVALS = 1`)

- **Phase 0 Read-Only (`INVESTIGATE`):** `browser.open`, `browser.tabs`, `browser.dom`, `browser.screenshot`, `browser.wait_for`, `browser.close`.
- **Execution Gate Mutating (`CampaignApprovalLease` required):** `browser.navigate`, `browser.act`, `browser.upload_file` (`UPLOAD_PATH_FORBIDDEN` on symlinks/secrets/outside-workspace), `browser.storage_save`, `browser.storage_load`, `browser.trace_start`, `browser.trace_stop`.
- Multi-batch continuity: set `"keep_browser_open": true` or `"stop_bg_on_complete": false` on intermediate batches to preserve the attached tab while still releasing HUD/surface overlays cleanly.
