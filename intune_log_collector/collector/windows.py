from __future__ import annotations

from pathlib import Path

from .base import CollectorBase, CollectResult
from ..utils import (
    copy_tree_files,
    ensure_dir,
    is_admin_windows,
    run_cmd,
    safe_name,
    tail_text,
    write_json,
    write_text,
)

# Key Event Viewer channels for Intune / MDM / enrollment troubleshooting.
EVENT_CHANNELS = [
    "Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider/Admin",
    "Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider/Operational",
    "Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider/Debug",
    "Microsoft-Windows-User Device Registration/Admin",
    "Microsoft-Windows-AAD/Operational",
    "Microsoft-Windows-ModernDeployment-Diagnostics-Provider/Autopilot",
    "Microsoft-Windows-ModernDeployment-Diagnostics-Provider/ManagementService",
    "Microsoft-Windows-Provisioning-Diagnostics-Provider/Admin",
    "Microsoft-Windows-Shell-Core/Operational",
    "Microsoft-Windows-AppXDeploymentServer/Operational",
    "Microsoft-Windows-AppXDeployment-Server/Operational",
    "Microsoft-Windows-TaskScheduler/Operational",
    "Microsoft-Windows-Bits-Client/Operational",
]

IME_LOG_DIR = Path(r"C:\ProgramData\Microsoft\IntuneManagementExtension\Logs")
MDM_DIAG_DIR = Path(r"C:\Windows\System32\MDMDiagnostics")
PROGRAMDATA_MDM_DIAG = Path(r"C:\ProgramData\Microsoft\MDMDiagnostics")

REG_KEYS = [
    r"HKLM\SOFTWARE\Microsoft\IntuneManagementExtension",
    r"HKLM\SOFTWARE\Microsoft\Enrollments",
    r"HKLM\SOFTWARE\Microsoft\PolicyManager",
    r"HKLM\SOFTWARE\Microsoft\Provisioning\OMADM\Accounts",
    r"HKLM\SOFTWARE\Microsoft\Provisioning\OMADM\Logger",
    r"HKLM\SOFTWARE\Microsoft\EnterpriseDesktopAppManagement",
    r"HKLM\SOFTWARE\Microsoft\Windows\Autopilot\Enrollment",
    r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\Microsoft\Windows\EnterpriseMgmt",
]


class WindowsCollector(CollectorBase):
    name = "windows"

    def collect(self) -> CollectResult:
        self._begin()
        if not is_admin_windows():
            self.result.warnings.append(
                "Not running as Administrator. Some logs (Event Viewer exports, registry hives, MDMDiag) may be incomplete."
            )

        self._collect_ime_logs()
        self._collect_event_logs()
        self._collect_mdmdiagnostics()
        self._collect_registry()
        self._collect_service_status()
        self._collect_scheduled_tasks()
        self._collect_dsregcmd()
        self._collect_system_info()
        self._collect_network_info()

        return self._finish()

    def _collect_ime_logs(self) -> None:
        dest = self.output_dir / "windows" / "ime-logs"
        results = copy_tree_files(IME_LOG_DIR, dest, patterns=["*.log", "*.log.*", "*.txt", "*.csv", "*.xml"])
        if not results:
            self.result.add_source(
                kind="ime_logs",
                path=str(IME_LOG_DIR),
                copied=False,
                reason="no files found or directory missing",
            )
            self.result.warnings.append(f"IME log directory not found or empty: {IME_LOG_DIR}")
            return
        for r in results:
            self.result.add_source(kind="ime_logs", **r)

        # Also capture a quick index of the IME folder
        listing = run_cmd(["cmd", "/c", f'dir /s /a "{IME_LOG_DIR}"'], timeout=30)
        write_text(dest / "_directory_listing.txt", (listing.get("stdout") or "") + ("\n" + listing.get("stderr", "") if listing.get("stderr") else ""))

    def _collect_event_logs(self) -> None:
        base = self.output_dir / "windows" / "event-logs"
        ensure_dir(base)
        for channel in EVENT_CHANNELS:
            safe = safe_name(channel.replace("/", "_"))
            evtx_path = base / f"{safe}.evtx"
            txt_path = base / f"{safe}.txt"
            meta = {"kind": "event_log", "channel": channel, "evtx": str(evtx_path), "text": str(txt_path)}

            # Export EVTX (full fidelity)
            export = run_cmd(["wevtutil", "epl", channel, str(evtx_path), "/ow:true"], timeout=120)
            meta["export_returncode"] = export.get("returncode")
            meta["export_error"] = export.get("error")
            if export.get("returncode") == 0 and evtx_path.exists():
                meta["exported"] = True
                meta["evtx_size"] = evtx_path.stat().st_size
            else:
                meta["exported"] = False
                stderr = (export.get("stderr") or "").strip()
                stdout = (export.get("stdout") or "").strip()
                meta["export_message"] = stderr or stdout or export.get("error") or "export failed"
                # Don't treat missing channels as hard errors; common on some SKUs.
                if "cannot find" in (meta["export_message"] or "").lower() or "channel" in (meta["export_message"] or "").lower():
                    meta["note"] = "channel may not exist on this system"

            # Text dump for analysis (last N events, reverse chronological)
            query = run_cmd(
                ["wevtutil", "qe", channel, "/f:text", "/c:400", "/rd:true"],
                timeout=120,
            )
            text_out = query.get("stdout") or ""
            if not text_out and query.get("stderr"):
                text_out = f"[wevtutil qe stderr]\n{query.get('stderr')}\n"
            if query.get("error"):
                text_out = (text_out + f"\n[error] {query.get('error')}\n").strip()
            write_text(txt_path, text_out)
            meta["text_lines"] = len(text_out.splitlines())
            meta["query_returncode"] = query.get("returncode")

            self.result.add_source(**meta)

    def _collect_mdmdiagnostics(self) -> None:
        dest = self.output_dir / "windows" / "mdmdiagnostics"
        ensure_dir(dest)

        # Collect existing MDMDiagnostics output folders/files
        for src in [MDM_DIAG_DIR, PROGRAMDATA_MDM_DIAG]:
            if src.exists():
                results = copy_tree_files(src, dest / safe_name(src.name), patterns=["*.cab", "*.zip", "*.xml", "*.log", "*.txt", "*.html"])
                if results:
                    for r in results:
                        self.result.add_source(kind="mdmdiagnostics_existing", **r)
                else:
                    self.result.add_source(kind="mdmdiagnostics_existing", path=str(src), copied=False, reason="no matching files")

        # Generate a fresh MDMDiag report if tool exists
        tool = Path(r"C:\Windows\System32\mdmdiagnosticstool.exe")
        out_zip = dest / "MDMDiagReport.zip"
        out_area = dest / "MDMDiagReport.cab"
        if tool.exists():
            # Try -area mode first (newer Windows), fall back to default
            cmd = [str(tool), "-area", "DeviceEnrollment;DeviceProvisioning;Autopilot;TPM", "-zip", str(dest / "MDMDiagReport_Area.zip")]
            res = run_cmd(cmd, timeout=300)
            meta = {"kind": "mdmdiagnosticstool", "cmd": cmd, "returncode": res.get("returncode"), "error": res.get("error")}
            meta["stdout_tail"] = tail_text(res.get("stdout") or "", 80)
            meta["stderr_tail"] = tail_text(res.get("stderr") or "", 80)
            area_zip = dest / "MDMDiagReport_Area.zip"
            meta["exported"] = area_zip.exists()
            meta["output"] = str(area_zip) if area_zip.exists() else None

            if not meta["exported"]:
                # Fallback: run without -area
                cmd2 = [str(tool), "-out", str(dest)]
                res2 = run_cmd(cmd2, timeout=300)
                meta["fallback_cmd"] = cmd2
                meta["fallback_returncode"] = res2.get("returncode")
                meta["fallback_stdout_tail"] = tail_text(res2.get("stdout") or "", 80)
                meta["fallback_stderr_tail"] = tail_text(res2.get("stderr") or "", 80)
                # Check for any cab/zip produced
                produced = list(dest.glob("*.cab")) + list(dest.glob("*.zip"))
                meta["exported"] = len(produced) > 0
                meta["produced_files"] = [p.name for p in produced]

            self.result.add_source(**meta)
        else:
            self.result.add_source(kind="mdmdiagnosticstool", copied=False, reason="mdmdiagnosticstool.exe not found")

    def _collect_registry(self) -> None:
        dest = self.output_dir / "windows" / "registry"
        ensure_dir(dest)
        for key in REG_KEYS:
            safe = safe_name(key.replace("\\", "_").replace(":", ""))
            out_file = dest / f"{safe}.reg.txt"
            res = run_cmd(["reg", "query", key, "/s"], timeout=120)
            content = res.get("stdout") or ""
            if res.get("stderr"):
                content += ("\n[stderr]\n" + res["stderr"])
            if res.get("error"):
                content += ("\n[error]\n" + res["error"])
            write_text(out_file, content)
            self.result.add_source(
                kind="registry",
                key=key,
                output=str(out_file),
                returncode=res.get("returncode"),
                exported=bool(content.strip()),
                hit=(res.get("returncode") == 0),
            )

    def _collect_service_status(self) -> None:
        dest = self.output_dir / "windows" / "services"
        ensure_dir(dest)
        services = ["IntuneManagementExtension", "Winmgmt", "PlugPlay", "DmWapPushService"]
        for svc in services:
            res = run_cmd(["sc", "queryex", svc], timeout=30)
            out = (res.get("stdout") or "") + (("\n" + (res.get("stderr") or "")) if res.get("stderr") else "")
            out_path = dest / f"{safe_name(svc)}.txt"
            write_text(out_path, out)
            self.result.add_source(
                kind="service_status",
                service=svc,
                output=str(out_path),
                returncode=res.get("returncode"),
                exported=bool(out.strip()),
            )

        # Also dump all MDM-related services via WMI/PowerShell if available
        ps = run_cmd([
            "powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command",
            "Get-Service | Where-Object {$_.Name -match 'intune|mdm|dmwappush|enroll'} | "
            "Select-Object Name,DisplayName,Status,StartType | Format-Table -AutoSize | Out-String -Width 400"
        ], timeout=60)
        ps_out = (ps.get("stdout") or "") + (("\n" + (ps.get("stderr") or "")) if ps.get("stderr") else "")
        write_text(dest / "mdm_related_services.txt", ps_out)
        self.result.add_source(
            kind="service_status",
            name="mdm_related_services",
            output=str(dest / "mdm_related_services.txt"),
            returncode=ps.get("returncode"),
            exported=bool(ps_out.strip()),
        )

    def _collect_scheduled_tasks(self) -> None:
        dest = self.output_dir / "windows" / "scheduled-tasks"
        ensure_dir(dest)
        ps_cmd = (
            "Get-ScheduledTask | Where-Object {$_.TaskPath -like '*EnterpriseMgmt*' -or $_.TaskName -match 'Intune|MDM|Enrollment|PushLaunch'} | "
            "ForEach-Object { $info = $_ | Get-ScheduledTaskInfo -ErrorAction SilentlyContinue; "
            "[PSCustomObject]@{TaskName=$_.TaskName;TaskPath=$_.TaskPath;State=$_.State;LastRunTime=$info.LastRunTime;LastTaskResult=$info.LastTaskResult;NextRunTime=$info.NextRunTime} } | "
            "Format-List * | Out-String -Width 400"
        )
        res = run_cmd(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps_cmd], timeout=120)
        write_text(dest / "enterprise_mgmt_tasks.txt", (res.get("stdout") or "") + ("\n" + (res.get("stderr") or "")))
        self.result.add_source(kind="scheduled_tasks", returncode=res.get("returncode"), exported=bool((res.get("stdout") or "").strip()))

        # Also export task XML for EnterpriseMgmt folder
        export = run_cmd([
            "powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command",
            "$tasks = Get-ScheduledTask -TaskPath '\\Microsoft\\Windows\\EnterpriseMgmt\\*' -ErrorAction SilentlyContinue; "
            "if ($tasks) { $tasks | ForEach-Object { $n = ($_.TaskPath + $_.TaskName) -replace '[\\\\/:*?\"<>|]', '_'; "
            "Export-ScheduledTask -TaskName $_.TaskName -TaskPath $_.TaskPath | Out-File -FilePath (Join-Path '" + str(dest).replace("'", "''") + "' ($n + '.xml')) -Encoding utf8 } }"
        ], timeout=120)
        xml_files = list(dest.glob("*.xml"))
        self.result.add_source(
            kind="scheduled_tasks_export",
            returncode=export.get("returncode"),
            exported=(len(xml_files) > 0) or (export.get("returncode") == 0),
            exported_count=len(xml_files),
            reason=None if xml_files else "command ran; no EnterpriseMgmt task XML files exported",
            stderr_tail=tail_text(export.get("stderr") or "", 20),
        )

    def _collect_dsregcmd(self) -> None:
        dest = self.output_dir / "windows" / "enrollment"
        ensure_dir(dest)
        res = run_cmd(["dsregcmd", "/status"], timeout=60)
        write_text(dest / "dsregcmd_status.txt", (res.get("stdout") or "") + ("\n" + (res.get("stderr") or "")))
        self.result.add_source(kind="dsregcmd", returncode=res.get("returncode"), exported=bool((res.get("stdout") or "").strip()))

    def _collect_system_info(self) -> None:
        dest = self.output_dir / "windows" / "system"
        ensure_dir(dest)
        cmds = {
            "systeminfo.txt": ["cmd", "/c", "systeminfo"],
            "winver.txt": ["powershell", "-NoProfile", "-Command", "(Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion' | Select-Object ProductName,EditionID,DisplayVersion,CurrentBuild,UBR | Format-List * | Out-String)"],
            "mdm_enrollment_info.txt": ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command",
                "Get-ChildItem 'HKLM:\\SOFTWARE\\Microsoft\\Enrollments' -ErrorAction SilentlyContinue | ForEach-Object { "
                "Get-ItemProperty $_.PsPath -ErrorAction SilentlyContinue | Select-Object PSChildName,UPN,DiscoveryServiceFullUrl,EnrollmentState,EnrollmentType,CurCryptoProvider | Format-List * | Out-String -Width 400 }"],
        }
        for name, cmd in cmds.items():
            res = run_cmd(cmd, timeout=120)
            out = (res.get("stdout") or "") + (("\n[stderr]\n" + res["stderr"]) if res.get("stderr") else "")
            write_text(dest / name, out)
            self.result.add_source(
                kind="system_info",
                name=name,
                output=str(dest / name),
                returncode=res.get("returncode"),
                exported=bool(out.strip()),
            )

    def _collect_network_info(self) -> None:
        dest = self.output_dir / "windows" / "network"
        ensure_dir(dest)
        # Only collect connectivity-relevant info, not full sensitive config dumps.
        res = run_cmd(["powershell", "-NoProfile", "-Command",
            "Test-NetConnection login.microsoftonline.com -Port 443 -WarningAction SilentlyContinue | Format-List * | Out-String; "
            "Write-Output '---'; "
            "Test-NetConnection device.login.microsoftonline.com -Port 443 -WarningAction SilentlyContinue | Format-List * | Out-String; "
            "Write-Output '---'; "
            "Test-NetConnection enterpriseregistration.windows.net -Port 443 -WarningAction SilentlyContinue | Format-List * | Out-String"],
            timeout=120)
        net_out = (res.get("stdout") or "") + (("\n[stderr]\n" + res["stderr"]) if res.get("stderr") else "")
        write_text(dest / "connectivity_checks.txt", net_out)
        self.result.add_source(
            kind="network_check",
            name="connectivity_checks",
            output=str(dest / "connectivity_checks.txt"),
            returncode=res.get("returncode"),
            exported=bool(net_out.strip()),
        )

        proxy = run_cmd(["netsh", "winhttp", "show", "proxy"], timeout=30)
        proxy_out = (proxy.get("stdout") or "") + (("\n[stderr]\n" + proxy["stderr"]) if proxy.get("stderr") else "")
        write_text(dest / "winhttp_proxy.txt", proxy_out)
        self.result.add_source(
            kind="network_proxy",
            name="winhttp_proxy",
            output=str(dest / "winhttp_proxy.txt"),
            returncode=proxy.get("returncode"),
            exported=bool(proxy_out.strip()),
        )
