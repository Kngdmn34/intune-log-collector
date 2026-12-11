from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..utils import ensure_dir, platform_info, utc_now, write_json


@dataclass
class CollectResult:
    output_dir: str
    platform: dict[str, Any] = field(default_factory=dict)
    started_at: str = ""
    finished_at: str = ""
    sources: list[dict[str, Any]] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    def add_source(self, **entry: Any) -> None:
        self.sources.append(entry)

    def to_dict(self) -> dict[str, Any]:
        return {
            "output_dir": self.output_dir,
            "platform": self.platform,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "sources": self.sources,
            "warnings": self.warnings,
            "errors": self.errors,
            "summary": {
                "source_count": len(self.sources),
                "copied_count": sum(1 for s in self.sources if s.get("copied") or s.get("exported")),
                "warning_count": len(self.warnings),
                "error_count": len(self.errors),
            },
        }


class CollectorBase:
    name = "base"

    def __init__(self, output_dir: str):
        self.output_dir = Path(output_dir)
        self.result = CollectResult(output_dir=str(self.output_dir))

    def collect(self) -> CollectResult:
        raise NotImplementedError

    def _begin(self) -> None:
        ensure_dir(self.output_dir)
        self.result.platform = platform_info()
        self.result.started_at = utc_now()

    def _finish(self) -> CollectResult:
        self.result.finished_at = utc_now()
        write_json(self.output_dir / "collection_manifest.json", self.result.to_dict())
        return self.result
