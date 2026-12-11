from __future__ import annotations

from pathlib import Path

from .base import CollectorBase, CollectResult
from ..utils import copy_tree_files, ensure_dir, is_root, run_cmd, tail_text, write_text


SYSTEM_LOG_DIRS = [
    Path("/var/log/microsoft/intune"),
    Path("/var/log/microsoft/identity-broker"),
    Path("/var/log/microsoft/identity-device-broker"),
    Path("/opt/microsoft/intune/logs"),
    Path("/etc/opt/microsoft/intune"),
]

USER_LOG_DIRS = [
    Path.home() / ".local/state/log/microsoft-intune",
    Path.home() / ".local/state/log/microsoft-identity-broker",
    Path.home() / ".config/intune/logs",
    Path.home() / ".config/intune",
    Path.home() / ".Microsoft/Intune/logs",
]

SYSTEMD_UNITS = [
    "intune-daemon",
    "microsoft-identity-device-broker",
    "microsoft-identity-broker",
]

USER_SYSTEMD_UNITS = [
    "intune-agent",
    "intune-agent.timer",
    "microsoft-identity-broker",
]


class LinuxCollector(CollectorBase):
    name = "linux"

    def collect(self) -> CollectResult:
        self._begin()
        if not is_root():
            self.result.warnings.append(
                "Not running as root. Some system logs (/var/log, system journal, /etc/opt) may be incomplete."
            )

        self._collect_log_dirs()
        self._collect_journal()
        self._collect_systemd_status()
        self._collect_app_info()
        self._collect_system_info()
        self._collect_network_info()

        return self._finish()

    def _collect_log_dirs(self) -> None:
        base = self.output_dir / "linux" / "logs"
        for src in SYSTEM_LOG_DIRS + USER_LOG_DIRS:
            dest = base / str(src).strip("/").replace("/", "_").replace(" ", "_")
            patterns = ["*.log", "*.log.*", "*.txt", "*.json", "*.xml", "*.conf", "*.ini", "*.csv", "*"]
            # For config dirs, copy small text-like files; for log dirs, copy logs.
            if "log" in str(src).lower():
                patterns = ["*.log", "*.log.*", "*.txt", "*.json", "*.csv"]
            else:
                patterns = ["*.conf", "*.json", "*.xml", "*.ini", "*.txt", "*.toml"]
            results = copy_tree_files(src, dest, patterns=patterns, max_bytes=20_000_000)
            if results:
                for r in results:
                    self.result.add_source(kind="log_dir", **r)
            else:
                self.result.add_source(kind="log_dir", src=str(src), copied=False, reason="no matching files or directory missing")

    def _collect_journal(self) -> None:
        dest = self.output_dir / "linux" / "journal"
        ensure_dir(dest)
        # System units
        for unit in SYSTEMD_UNITS:
            res = run_cmd(["journalctl", "-u", unit, "--no-pager", "-n", "2000", "--output", "short-iso"], timeout=120)
            out = res.get("stdout") or ""
            if not out.strip() and res.get("stderr"):
                out = f"[stderr]\n{res.get('stderr')}"
            if res.get("error"):
                out = (out + f"\n[error] {res['error']}").strip()
            write_text(dest / f"system_{unit}.log", out)
            self.result.add_source(kind="journal", unit=unit, scope="system", returncode=res.get("returncode"), exported=bool(out.strip()))

        # User units
        for unit in USER_SYSTEMD_UNITS:
            res = run_cmd(["journalctl", "--user", "-u", unit, "--no-pager", "-n", "2000", "--output", "short-iso"], timeout=120)
            out = res.get("stdout") or ""
            if not out.strip() and res.get("stderr"):
                out = f"[stderr]\n{res.get('stderr')}"
            if res.get("error"):
                out = (out + f"\n[error] {res['error']}").strip()
            write_text(dest / f"user_{unit}.log", out)
            self.result.add_source(kind="journal", unit=unit, scope="user", returncode=res.get("returncode"), exported=bool(out.strip()))

        # Combined recent intune-related entries (catch-all)
        res = run_cmd(
            ["journalctl", "--no-pager", "-n", "2000", "--output", "short-iso", "-g", "intune|microsoft-identity|msft"],
            timeout=120,
        )
        out = res.get("stdout") or ""
        if len(out) > 5_000_000:
            out = out[:5_000_000] + "\n\n[TRUNCATED]\n"
        write_text(dest / "journal_intune_grep.log", out + (("\n[stderr]\n" + res["stderr"]) if res.get("stderr") else ""))
        self.result.add_source(kind="journal_grep", returncode=res.get("returncode"), exported=bool(out.strip()))

    def _collect_systemd_status(self) -> None:
        dest = self.output_dir / "linux" / "systemd"
        ensure_dir(dest)
        for unit in SYSTEMD_UNITS:
            res = run_cmd(["systemctl", "status", unit, "--no-pager", "-l"], timeout=30)
            out = (res.get("stdout") or "") + (("\n[stderr]\n" + res["stderr"]) if res.get("stderr") else "")
            write_text(dest / f"{unit}.status.txt", out)
            self.result.add_source(kind="systemd_status", unit=unit, scope="system", returncode=res.get("returncode"), exported=bool(out.strip()))
        for unit in USER_SYSTEMD_UNITS:
            res = run_cmd(["systemctl", "--user", "status", unit, "--no-pager", "-l"], timeout=30)
            out = (res.get("stdout") or "") + (("\n[stderr]\n" + res["stderr"]) if res.get("stderr") else "")
            write_text(dest / f"user_{unit}.status.txt", out)
            self.result.add_source(kind="systemd_status", unit=unit, scope="user", returncode=res.get("returncode"), exported=bool(out.strip()))

    def _collect_app_info(self) -> None:
        dest = self.output_dir / "linux" / "app-info"
        ensure_dir(dest)
        lines = []
        # Package managers
        for cmd_name, cmd in {
            "dpkg": ["dpkg", "-l"],
            "rpm": ["rpm", "-qa"],
        }.items():
            res = run_cmd(cmd, timeout=60)
            if res.get("returncode") == 0:
                matches = [l for l in (res.get("stdout") or "").splitlines() if any(k in l.lower() for k in ["intune", "microsoft-identity", "msft", "mdatp"])]
                lines.append(f"== {cmd_name} matches ==")
                lines.extend(matches or ["(none)"])
                lines.append("")
        # Direct version commands
        for name, cmd in {
            "intune_version": ["/opt/microsoft/intune/bin/intune-portal", "--version"],
            "intune_agent_version": ["/opt/microsoft/intune/bin/intune-agent", "--version"],
            "broker_version": ["/opt/microsoft/identity-broker/bin/microsoft-identity-broker", "--version"],
        }.items():
            res = run_cmd(cmd, timeout=15)
            if (res.get("stdout") or "").strip() or res.get("returncode") == 0:
                lines.append(f"== {name} ==")
                lines.append((res.get("stdout") or "").strip() or (res.get("stderr") or "").strip())
        write_text(dest / "intune_packages.txt", "\n".join(lines) or "(no package info found)")
        self.result.add_source(kind="app_info", exported=True)

    def _collect_system_info(self) -> None:
        dest = self.output_dir / "linux" / "system"
        ensure_dir(dest)
        for name, cmd in {
            "os_release.txt": ["bash", "-lc", "cat /etc/os-release 2>/dev/null || true"],
            "uname_a.txt": ["uname", "-a"],
            "hostnamectl.txt": ["hostnamectl"],
            "whoami.txt": ["whoami"],
            "id.txt": ["id"],
        }.items():
            res = run_cmd(cmd, timeout=30)
            out = (res.get("stdout") or "") + (("\n[stderr]\n" + res["stderr"]) if res.get("stderr") else "")
            write_text(dest / name, out)
            self.result.add_source(kind="system_info", name=name, returncode=res.get("returncode"), exported=bool(out.strip()))

    def _collect_network_info(self) -> None:
        dest = self.output_dir / "linux" / "network"
        ensure_dir(dest)
        for name, cmd in {
            "connectivity_microsoftonline.txt": ["curl", "-I", "-sS", "-m", "10", "https://login.microsoftonline.com"],
            "connectivity_device_login.txt": ["curl", "-I", "-sS", "-m", "10", "https://device.login.microsoftonline.com"],
            "connectivity_enrollment.txt": ["curl", "-I", "-sS", "-m", "10", "https://enrollment.manage.microsoft.com"],
            "proxy_env.txt": ["bash", "-lc", "env | grep -i proxy || true"],
        }.items():
            res = run_cmd(cmd, timeout=30)
            out = (res.get("stdout") or "") + (("\n[stderr]\n" + res["stderr"]) if res.get("stderr") else "")
            write_text(dest / name, out)
            self.result.add_source(kind="network", name=name, returncode=res.get("returncode"), exported=bool(out.strip()))
