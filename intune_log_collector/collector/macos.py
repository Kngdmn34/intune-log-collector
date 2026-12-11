from __future__ import annotations

from pathlib import Path

from .base import CollectorBase, CollectResult
from ..utils import copy_tree_files, ensure_dir, is_root, run_cmd, tail_text, write_text


INTUNE_LOG_DIRS = [
    Path("/Library/Logs/Microsoft/Intune"),
    Path.home() / "Library/Logs/Microsoft/Intune",
    Path.home() / "Library/Logs/Company Portal",
    Path("/Library/Application Support/Microsoft/Intune"),
    Path("/Library/Intune"),
]

INTUNE_APP_PATHS = [
    Path("/Applications/Company Portal.app"),
    Path("/Applications/IntuneMdmAgent.app"),
]


class MacOSCollector(CollectorBase):
    name = "macos"

    def collect(self) -> CollectResult:
        self._begin()
        if not is_root():
            self.result.warnings.append(
                "Not running as root. Some macOS logs/commands (system logs, mdmclient, managed profiles) may be incomplete."
            )

        self._collect_log_dirs()
        self._collect_profiles()
        self._collect_mdmclient()
        self._collect_unified_log()
        self._collect_system_info()
        self._collect_intune_app_info()
        self._collect_network_info()

        return self._finish()

    def _collect_log_dirs(self) -> None:
        base = self.output_dir / "macos" / "logs"
        for src in INTUNE_LOG_DIRS:
            dest = base / src.name.replace(" ", "_").lower() if src != Path("/Library/Logs/Microsoft/Intune") else base / "library_logs_microsoft_intune"
            # make unique dest per source
            dest = base / str(src).strip("/").replace("/", "_").replace(" ", "_")
            results = copy_tree_files(src, dest, patterns=["*.log", "*.log.*", "*.txt", "*.json", "*.xml", "*.plist", "*.csv"])
            if results:
                for r in results:
                    self.result.add_source(kind="log_dir", **r)
            else:
                self.result.add_source(kind="log_dir", src=str(src), copied=False, reason="no matching files or directory missing")

    def _collect_profiles(self) -> None:
        dest = self.output_dir / "macos" / "profiles"
        ensure_dir(dest)

        for name, cmd in {
            "profiles_list.txt": ["profiles", "list", "-output", "stdout-xml"],
            "profiles_status_enrollment.txt": ["profiles", "status", "-type", "enrollment"],
            "profiles_show.txt": ["profiles", "show", "-all"],
        }.items():
            res = run_cmd(cmd, timeout=120)
            write_text(dest / name, (res.get("stdout") or "") + (("\n[stderr]\n" + res["stderr"]) if res.get("stderr") else ""))
            self.result.add_source(kind="profiles", name=name, returncode=res.get("returncode"), exported=bool((res.get("stdout") or "").strip()))

    def _collect_mdmclient(self) -> None:
        dest = self.output_dir / "macos" / "mdm"
        ensure_dir(dest)
        # mdmclient commands vary by macOS version; best-effort.
        commands = {
            "mdmclient_query_deviceinfo.txt": ["/usr/libexec/mdmclient", "QueryDeviceInformation"],
            "mdmclient_query_securityinfo.txt": ["/usr/libexec/mdmclient", "QuerySecurityInfo"],
            "mdmclient_query_certificates.txt": ["/usr/libexec/mdmclient", "QueryCertificates"],
        }
        for name, cmd in commands.items():
            res = run_cmd(cmd, timeout=120)
            out = (res.get("stdout") or "") + (("\n[stderr]\n" + res["stderr"]) if res.get("stderr") else "")
            write_text(dest / name, out)
            self.result.add_source(kind="mdmclient", name=name, returncode=res.get("returncode"), exported=bool(out.strip()))

    def _collect_unified_log(self) -> None:
        dest = self.output_dir / "macos" / "unified-log"
        ensure_dir(dest)
        # Limit window to keep collection fast and reasonably sized.
        predicate = (
            'subsystem CONTAINS "com.microsoft.intune" OR '
            'subsystem CONTAINS "com.microsoft.CompanyPortal" OR '
            'process CONTAINS "Intune" OR process CONTAINS "Company Portal" OR '
            'process CONTAINS "mdmclient"'
        )
        cmd = ["log", "show", "--last", "2d", "--style", "syslog", "--predicate", predicate]
        res = run_cmd(cmd, timeout=180)
        out = res.get("stdout") or ""
        # Cap size on disk
        if len(out) > 5_000_000:
            out = out[:5_000_000] + "\n\n[TRUNCATED]\n"
        write_text(dest / "intune_unified_log_last2d.txt", out + (("\n[stderr]\n" + res["stderr"]) if res.get("stderr") else ""))
        self.result.add_source(kind="unified_log", returncode=res.get("returncode"), exported=bool(out.strip()), error=res.get("error"))

    def _collect_system_info(self) -> None:
        dest = self.output_dir / "macos" / "system"
        ensure_dir(dest)
        for name, cmd in {
            "sw_vers.txt": ["sw_vers"],
            "uname_a.txt": ["uname", "-a"],
            "hostname.txt": ["hostname"],
            "whoami.txt": ["whoami"],
            "sp_software.txt": ["sw_vers"],
        }.items():
            res = run_cmd(cmd, timeout=30)
            out = (res.get("stdout") or "") + (("\n[stderr]\n" + res["stderr"]) if res.get("stderr") else "")
            write_text(dest / name, out)
            self.result.add_source(kind="system_info", name=name, returncode=res.get("returncode"), exported=bool(out.strip()))

    def _collect_intune_app_info(self) -> None:
        dest = self.output_dir / "macos" / "app-info"
        ensure_dir(dest)
        lines = []
        for p in INTUNE_APP_PATHS:
            lines.append(f"{p}: {'present' if p.exists() else 'missing'}")
            if p.exists():
                # Try to read version from Info.plist
                plist = p / "Contents/Info.plist"
                if plist.exists():
                    res = run_cmd(["defaults", "read", str(plist), "CFBundleShortVersionString"], timeout=15)
                    ver = (res.get("stdout") or "").strip()
                    res2 = run_cmd(["defaults", "read", str(plist), "CFBundleVersion"], timeout=15)
                    build = (res2.get("stdout") or "").strip()
                    lines.append(f"  version: {ver} ({build})")
        res = run_cmd(["pkgutil", "--pkgs"], timeout=30)
        pkgs = "\n".join([l for l in (res.get("stdout") or "").splitlines() if "microsoft" in l.lower() or "intune" in l.lower() or "companyportal" in l.lower()])
        lines.append("")
        lines.append("Microsoft/Intune related packages:")
        lines.append(pkgs or "(none found)")
        write_text(dest / "intune_apps.txt", "\n".join(lines))
        self.result.add_source(kind="app_info", exported=True)

    def _collect_network_info(self) -> None:
        dest = self.output_dir / "macos" / "network"
        ensure_dir(dest)
        for name, cmd in {
            "connectivity_microsoftonline.txt": ["curl", "-I", "-sS", "-m", "10", "https://login.microsoftonline.com"],
            "connectivity_device_login.txt": ["curl", "-I", "-sS", "-m", "10", "https://device.login.microsoftonline.com"],
            "proxy_settings.txt": ["scutil", "--proxy"],
        }.items():
            res = run_cmd(cmd, timeout=30)
            out = (res.get("stdout") or "") + (("\n[stderr]\n" + res["stderr"]) if res.get("stderr") else "")
            write_text(dest / name, out)
            self.result.add_source(kind="network", name=name, returncode=res.get("returncode"), exported=bool(out.strip()))
