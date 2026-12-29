# All Vendor OS Auto-Upgrader (RailTel NOC — v2)

Desktop Python/Tkinter application for automating batch multi-vendor router OS upgrades over **Telnet**.

- **Download Release v2:** Grab `AllVendorOSAutoUpgrader.exe` (or `AllVendorOSAutoUpgrader_v2_Portable.zip`) from the [GitHub Releases](https://github.com/RCILnoc/ALL_Vendors_OS_Auto-upgrade-/releases/tag/v2) page, or from `OS_Upgrader_V.2/` in this repository.
- **Zero Python Required for End Users:** The standalone Windows `.exe` bundles Python 3.14, Tkinter GUI, RailTel branding assets, pure-Python Telnet, and `openpyxl` Excel export.

## Workflow per Router
1. Connect over Telnet (`port 23`, editable).
2. Send `Login ID` and `Login Password` at `Login:` / `Password:` prompts.
3. Enter privileged mode using `EN` (editable) and `Enable Password`.
4. Run OS download commands one by one (pre-filled with Slot 8 and Slot 7 FTP commands):
   - `download system ftp 192.168.1.100 upgrade upg4Ftp# slot 8 10.4.83.system.bin`
   - `download system ftp 192.168.1.100 upgrade upg4Ftp# slot 7 10.4.83.system.bin`
   - Waits safely through streaming progress dots (`...`) until `Set successfully` and the standalone `<hostname>#` prompt return (immune to the `#` character inside `upg4Ftp#`).
5. Optionally verify each slot using `sh startup slot <N>` and capture `current` & `nextstartup` versions.
6. Optionally save configuration on the router (default `write`, handles `[y/n]` confirmation prompts).
7. **Never** sends `reboot`, `reload`, or `reset` commands automatically.
8. Saves per-router redacted `.log` transcripts and exports a styled `.xlsx` report (CSV fallback if `openpyxl` is unavailable).

## Security
- `Login Password` and `Enable Password` are **never** saved to `settings.json`.
- Both passwords are automatically redacted (`******`) from the live console and saved `.log` files.

## Quick Start
```powershell
cd C:\Users\NOC-IT\.gemini\antigravity\scratch\router_os_upgrader
python router_os_upgrader.py
```
Or double-click `run_upgrader.bat`.

## Multi-Vendor Profiles & Universal CLI Support (v2.0.0)
- **Vendor Manager:** Select a vendor from the dropdown or click **+ Add Vendor** / **Edit** / **Save Vendor** / **Delete** to store any vendor name alongside its OS upgrade commands, Enable mode/command, Save command, Verify command, port, and optional success match pattern in `settings.json`.
- **Starter Profiles Included:** Built-in `Default (LER)` plus editable templates for Cisco IOS / IOS-XE, Huawei VRP, Juniper Junos, Nokia SR OS, and MikroTik RouterOS.
- **Blank Password → Auto Enter:** Leaving Login Password or Enable Password empty automatically presses **Enter** (`\r\n`) at the router's `Password:` prompt without blocking popups.
- **Enable Password Checkbox:** Untick **Enable Password** to skip `EN`/enable mode completely for routers that don't require it.
- **Universal CLI Engine:** Supports prompts across vendors (`host#`, `host>`, `host$`, `<HUAWEI>`, `[HUAWEI]`, `admin@MX480>`, `*A:SR7-01#`, `[admin@MikroTik] >`), handles pagination (`--More--`, `---- More ----`, `---(more 45%)---`), auto-answers interactive `[y/n]` / `[confirm]` / `Destination filename [...]?` prompts, and **automatically declines** any interactive reboot/reload prompt (`n` / `no`).

## Execution Modes
- **Dummy Run:** Safely tests your exact workflow, vendor commands, blank-password Enter, and Enable toggle against a built-in local mock Telnet router on `127.0.0.1` without touching any real network device.
- **Live Upgrade:** Connects to your real routers over Telnet and runs the selected vendor's OS upgrade, verification, and optional config save.

Double-click any row in the **Router Status** table to open its full password-redacted raw CLI transcript viewer.

## Efficiency & Tuning Tips
- **Skip slot if already upgraded (ON by default):** Pre-checks `sh startup slot <N>` before downloading. If the target version (e.g. `10.4.83`) is already in `current` or `nextstartup`, the huge 183 MB FTP transfer is skipped automatically.
- **Parallel Workers (default `5`, max `50`):** Upgrades multiple routers simultaneously over Telnet. Increase gradually depending on your FTP server (`192.168.1.100`) disk and uplink capacity.
- **Stagger Delay (default `2s`):** Spaces out router start times so all routers don't hit the FTP server in the exact same millisecond.
- **Retries (default `1`):** Automatically retries a transient FTP download failure before marking a router failed.
- **TCP Keepalive & O(1) Streaming:** Prevents firewalls/NAT from dropping idle Telnet connections during long transfers or flash writes, and keeps the live UI smooth with batched console updates.

## Run Tests
```powershell
cd C:\Users\NOC-IT\.gemini\antigravity\scratch\router_os_upgrader
python -m pytest -v
```
