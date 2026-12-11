from __future__ import annotations

import json
import os
import platform
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Sequence


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def safe_name(name: str) -> str:
    return "".join(c if c.isalnum() or c in ("-", "_", ".") else "_" for c in name).strip("_")


def ensure_dir(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    return path


def which(cmd: str) -> str | None:
    return shutil.which(cmd)


def run_cmd(
    cmd: Sequence[str],
    timeout: int = 120,
    shell: bool = False,
    cwd: str | None = None,
) -> dict[str, Any]:
    """Run a command and return a structured result. Never raises on command failure."""
    result: dict[str, Any] = {
        "cmd": list(cmd) if not isinstance(cmd, str) else cmd,
        "returncode": None,
        "stdout": "",
        "stderr": "",
        "error": None,
    }
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            shell=shell,
            cwd=cwd,
            encoding="utf-8",
            errors="replace",
        )
        result["returncode"] = proc.returncode
        result["stdout"] = proc.stdout or ""
        result["stderr"] = proc.stderr or ""
    except FileNotFoundError as e:
        result["error"] = f"command not found: {e}"
    except subprocess.TimeoutExpired as e:
        result["error"] = f"timeout after {timeout}s"
        result["stdout"] = (e.stdout or "") if isinstance(e.stdout, str) else ""
        result["stderr"] = (e.stderr or "") if isinstance(e.stderr, str) else ""
    except Exception as e:  # noqa: BLE001
        result["error"] = f"{type(e).__name__}: {e}"
    return result


def write_text(path: Path, content: str) -> None:
    ensure_dir(path.parent)
    path.write_text(content, encoding="utf-8", errors="replace")


def write_json(path: Path, data: Any) -> None:
    ensure_dir(path.parent)
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False, default=str), encoding="utf-8")


def read_text(path: Path, max_bytes: int = 5_000_000) -> str:
    """Read a text file up to max_bytes. Returns empty string on failure."""
    try:
        with path.open("r", encoding="utf-8", errors="replace") as f:
            return f.read(max_bytes)
    except Exception:
        try:
            with path.open("r", encoding="latin-1", errors="replace") as f:
                return f.read(max_bytes)
        except Exception:
            return ""


def copy_file(src: Path, dest: Path, max_bytes: int = 50_000_000) -> dict[str, Any]:
    """Copy a file best-effort. Skips files larger than max_bytes."""
    info: dict[str, Any] = {"src": str(src), "dest": str(dest), "copied": False, "reason": None}
    try:
        if not src.exists():
            info["reason"] = "not found"
            return info
        if not src.is_file():
            info["reason"] = "not a file"
            return info
        size = src.stat().st_size
        info["size"] = size
        if size > max_bytes:
            info["reason"] = f"too large ({size} bytes > {max_bytes})"
            return info
        ensure_dir(dest.parent)
        shutil.copy2(src, dest)
        info["copied"] = True
    except Exception as e:  # noqa: BLE001
        info["reason"] = f"{type(e).__name__}: {e}"
    return info


def copy_tree_files(src: Path, dest: Path, patterns: Sequence[str] = ("*",), max_bytes: int = 50_000_000) -> list[dict[str, Any]]:
    """Copy matching files from src directory (non-recursive per pattern) into dest."""
    results: list[dict[str, Any]] = []
    if not src.exists() or not src.is_dir():
        return [{"src": str(src), "dest": str(dest), "copied": False, "reason": "source directory not found"}]
    for pattern in patterns:
        for item in sorted(src.glob(pattern)):
            if item.is_file():
                results.append(copy_file(item, dest / item.name, max_bytes=max_bytes))
    return results


def platform_info() -> dict[str, Any]:
    return {
        "system": platform.system(),
        "release": platform.release(),
        "version": platform.version(),
        "machine": platform.machine(),
        "python": sys.version.split()[0],
        "hostname": platform.node(),
        "timestamp_utc": utc_now(),
    }


def is_admin_windows() -> bool:
    if platform.system().lower() != "windows":
        return False
    try:
        import ctypes  # type: ignore

        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def is_root() -> bool:
    try:
        return os.geteuid() == 0  # type: ignore[attr-defined]
    except Exception:
        return False


def tail_text(text: str, max_lines: int = 400) -> str:
    lines = text.splitlines()
    if len(lines) <= max_lines:
        return text
    return "\n".join(lines[-max_lines:])
