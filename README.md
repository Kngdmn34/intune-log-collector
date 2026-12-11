# Intune Log Collector (intune-log-bot)

A cross-platform Python CLI that collects Microsoft Intune endpoint logs and generates a root-cause-oriented diagnosis report. Designed to be launched from **PowerShell** (Windows) or a **Linux/macOS shell**.

It is built for troubleshooting Intune policy/app deployment issues by bundling the right logs and surfacing likely failure signals (enrollment errors, IME/app failures, sync/auth issues, service problems, and common HRESULT codes).

## What it collects

### Windows
- **Event Viewer (exported .evtx + text):**
  - `Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider/Admin` (key)
  - `.../Operational`, `.../Debug`
  - `Microsoft-Windows-AAD/Operational`
  - `Microsoft-Windows-User Device Registration/Admin`
  - Autopilot / Provisioning / AppX / TaskScheduler / BITS channels (when present)
- **Intune Management Extension (IME) logs:** `C:\ProgramData\Microsoft\IntuneManagementExtension\Logs\*`
- **MDM diagnostics:** runs `mdmdiagnosticstool.exe` (area report) when available and copies existing MDMDiagnostics outputs
- **Registry (exported text):** Enrollments, PolicyManager, IntuneManagementExtension, OMADM, EnterpriseDesktopAppManagement, Autopilot
- **Service status:** IntuneManagementExtension and related services
- **Scheduled tasks:** EnterpriseMgmt/Intune-related tasks and exported task XML
- **Enrollment state:** `dsregcmd /status`, enrollment registry summary
- **Network checks:** connectivity to Microsoft login/device endpoints, WinHTTP proxy

### macOS
- Intune/Company Portal log folders under `/Library/Logs/Microsoft/Intune`, `~/Library/Logs/Microsoft/Intune`, `~/Library/Logs/Company Portal`
- MDM profiles/enrollment status (`profiles` commands)
- `mdmclient` query outputs (best-effort)
- Unified log (last 2 days) filtered to Intune/Company Portal/mdmclient
- App/package version info and basic network/proxy checks

### Linux
- Intune and Microsoft Identity Broker logs (`/var/log/microsoft/intune`, `/var/log/microsoft/identity-broker`, user state logs)
- `journalctl` logs for `intune-daemon`, `intune-agent`, identity broker units
- `systemd` service status
- Installed package/version info
- OS and basic network/proxy checks

## What it produces

Each run creates a bundle folder containing:
- `collection_manifest.json` – what was collected and any warnings/errors
- `diagnosis.json` – machine-readable findings and extracted error codes
- `diagnosis.md` – human/agent-readable root-cause report (start here)
- platform-specific raw logs under `windows/`, `macos/`, or `linux/`

## Requirements

- Python **3.9+**
- No third-party Python dependencies (stdlib only)
- For best results:
  - **Windows:** run PowerShell as Administrator (Event Viewer export, registry, MDMDiag need elevation)
  - **macOS/Linux:** run with `sudo` for full system logs/journal access

## Quick start

### Windows (PowerShell)
```powershell
# From the project folder
.\run.ps1 run --zip

# Or directly with Python
python -m intune_log_collector run --zip

# Collect only
.\run.ps1 collect -o C:\Temp\intune-bundle

# Diagnose an existing bundle
.\run.ps1 diagnose -i C:\Temp\intune-bundle
```

### Linux / macOS (bash)
```bash
chmod +x ./run.sh
./run.sh run --zip

# Or directly with Python
python3 -m intune_log_collector run --zip

# Collect only (recommended with sudo for full logs)
sudo ./run.sh collect -o /tmp/intune-bundle

# Diagnose an existing bundle
./run.sh diagnose -i /tmp/intune-bundle
```

## CLI commands

```text
intune-log-bot run      [-o OUTPUT_DIR] [--zip]   # Collect + diagnose + report (recommended)
intune-log-bot collect  [-o OUTPUT_DIR] [--zip]   # Collect logs only
intune-log-bot diagnose -i BUNDLE_DIR   [--zip]   # Analyze an existing bundle
```

If `-o` is omitted, the tool creates `./intune-logs_<host>_<timestamp>` in the current directory.

## Install as a command (optional)

### From GitHub (recommended for users)
```powershell
pipx install git+https://github.com/Kngdmn34/intune-log-collector
intune-log-bot run --zip
```

### From a local clone
```powershell
git clone https://github.com/Kngdmn34/intune-log-collector
cd intune-log-collector
pip install -e .
intune-log-bot run --zip
```

## How diagnosis works

The analyzer scans collected text logs for:
- known Intune/MDM/IME failure signatures (rule-based)
- common HRESULT / error codes (e.g. `0x80180002`, `0x87D13BA2`, `0x80070005`)
- AADSTS authentication error codes

It then produces:
- ranked findings with severity, evidence snippets, and recommended actions
- an error-code summary table
- a markdown report (`diagnosis.md`) that an admin or agent can use as the starting point for root-cause analysis

> Note: The diagnosis is heuristic. Always confirm the top finding against the raw evidence and timestamps in the bundle.

## Extending

- Add collection sources: `intune_log_collector/collector/windows.py`, `macos.py`, `linux.py`
- Add detection rules / known error codes: `intune_log_collector/analyzer/rules.py`
- Adjust report format: `intune_log_collector/report.py`

## Safety / privacy

The bundle may contain device identifiers, usernames, tenant/domain info, policy names, and log content. Treat bundles as sensitive and share only through approved channels.
