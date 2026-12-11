from .base import CollectResult, CollectorBase
from .windows import WindowsCollector
from .macos import MacOSCollector
from .linux import LinuxCollector

__all__ = [
    "CollectResult",
    "CollectorBase",
    "WindowsCollector",
    "MacOSCollector",
    "LinuxCollector",
    "get_collector",
]


def get_collector(output_dir: str):
    import platform

    system = platform.system().lower()
    if system == "windows":
        return WindowsCollector(output_dir)
    if system == "darwin":
        return MacOSCollector(output_dir)
    if system == "linux":
        return LinuxCollector(output_dir)
    raise RuntimeError(f"Unsupported platform: {system}")
