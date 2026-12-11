from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .rules import KNOWN_ERROR_CODES, RULES, Rule
from ..utils import read_text, utc_now, write_json


TEXT_EXTENSIONS = {
    ".log", ".txt", ".xml", ".json", ".csv", ".reg", ".html", ".htm", ".md", ".conf", ".ini", ".plist",
}
SKIP_EXTENSIONS = {".evtx", ".cab", ".zip", ".etl", ".bin", ".dat"}


@dataclass
class Finding:
    rule_id: str
    title: str
    category: str
    severity: str
    recommendation: str
    match_count: int
    evidence: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "category": self.category,
            "severity": self.severity,
            "recommendation": self.recommendation,
            "match_count": self.match_count,
            "evidence": self.evidence,
        }


class DiagnosticEngine:
    def __init__(self, input_dir: str, max_evidence_per_rule: int = 8):
        self.input_dir = Path(input_dir)
        self.max_evidence_per_rule = max_evidence_per_rule

    def analyze(self) -> dict[str, Any]:
        files = self._collect_text_files()
        findings: list[Finding] = []
        error_code_hits: dict[str, dict[str, Any]] = {}

        # Precompile rules
        compiled: list[tuple[Rule, list[re.Pattern[str]]]] = [
            (rule, [re.compile(p, re.IGNORECASE) for p in rule.patterns]) for rule in RULES
        ]

        file_cache: dict[Path, str] = {}
        for path in files:
            text = read_text(path)
            if not text:
                continue
            file_cache[path] = text
            self._scan_error_codes(path, text, error_code_hits)

        for rule, patterns in compiled:
            evidence: list[dict[str, Any]] = []
            match_count = 0
            for path, text in file_cache.items():
                for pat in patterns:
                    for m in pat.finditer(text):
                        match_count += 1
                        if len(evidence) < self.max_evidence_per_rule:
                            evidence.append(self._evidence_from_match(path, text, m))
                        # Keep scanning for count but cap evidence; avoid runaway on huge logs.
                        if match_count >= 200:
                            break
                    if match_count >= 200:
                        break
                if match_count >= 200:
                    break
            if match_count >= rule.min_matches:
                findings.append(
                    Finding(
                        rule_id=rule.id,
                        title=rule.title,
                        category=rule.category,
                        severity=rule.severity,
                        recommendation=rule.recommendation,
                        match_count=match_count,
                        evidence=evidence,
                    )
                )

        # Sort by severity then match count
        sev_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        findings.sort(key=lambda f: (sev_order.get(f.severity, 9), -f.match_count))

        known_hits = []
        for code, info in sorted(error_code_hits.items(), key=lambda kv: (-kv[1]["count"], kv[0])):
            known_hits.append({
                "code": code,
                "count": info["count"],
                "meaning": KNOWN_ERROR_CODES.get(code.lower()) or KNOWN_ERROR_CODES.get(code.upper()) or "Unknown/common code - inspect surrounding log context.",
                "samples": info["samples"][:5],
            })

        result = {
            "generated_at": utc_now(),
            "input_dir": str(self.input_dir),
            "files_scanned": len(file_cache),
            "findings": [f.to_dict() for f in findings],
            "error_codes": known_hits,
            "summary": self._summary(findings, known_hits),
        }

        write_json(self.input_dir / "diagnosis.json", result)
        return result

    def _collect_text_files(self) -> list[Path]:
        files: list[Path] = []
        if not self.input_dir.exists():
            return files
        for path in self.input_dir.rglob("*"):
            if not path.is_file():
                continue
            if path.name in {"collection_manifest.json", "diagnosis.json", "diagnosis.md"}:
                continue
            ext = path.suffix.lower()
            if ext in SKIP_EXTENSIONS:
                continue
            if ext in TEXT_EXTENSIONS or ext == "":
                # Avoid very large files in analyzer pass
                try:
                    if path.stat().st_size > 8_000_000:
                        continue
                except Exception:
                    continue
                files.append(path)
        return files

    def _scan_error_codes(self, path: Path, text: str, hits: dict[str, dict[str, Any]]) -> None:
        # Hex HRESULT / Win32 style codes (0x8.... or 0x0....)
        for m in re.finditer(r"\b(0x[0-9a-fA-F]{8})\b", text):
            code = "0x" + m.group(1)[2:].lower()
            entry = hits.setdefault(code, {"count": 0, "samples": []})
            entry["count"] += 1
            if len(entry["samples"]) < 5:
                entry["samples"].append(self._evidence_from_match(path, text, m))

        # AADSTS codes
        for m in re.finditer(r"\b(AADSTS\d{5,})\b", text, re.IGNORECASE):
            code = m.group(1).upper()
            entry = hits.setdefault(code, {"count": 0, "samples": []})
            entry["count"] += 1
            if len(entry["samples"]) < 5:
                entry["samples"].append(self._evidence_from_match(path, text, m))

    def _evidence_from_match(self, path: Path, text: str, m: re.Match[str]) -> dict[str, Any]:
        start = max(0, m.start() - 160)
        end = min(len(text), m.end() + 220)
        snippet = text[start:end].replace("\r", " ").replace("\n", " ").strip()
        snippet = re.sub(r"\s+", " ", snippet)
        if len(snippet) > 420:
            snippet = snippet[:420] + "..."
        # Line number
        line_no = text.count("\n", 0, m.start()) + 1
        try:
            rel = path.relative_to(self.input_dir)
            file_label = str(rel)
        except Exception:
            file_label = str(path)
        return {
            "file": file_label,
            "line": line_no,
            "snippet": snippet,
        }

    def _summary(self, findings: list[Finding], known_hits: list[dict[str, Any]]) -> dict[str, Any]:
        by_sev: dict[str, int] = {}
        for f in findings:
            by_sev[f.severity] = by_sev.get(f.severity, 0) + 1
        top = findings[:5]
        return {
            "total_findings": len(findings),
            "by_severity": by_sev,
            "top_findings": [{"severity": f.severity, "title": f.title, "category": f.category} for f in top],
            "distinct_error_codes": len(known_hits),
            "known_error_codes": [h["code"] for h in known_hits if h.get("meaning") and not h["meaning"].startswith("Unknown")][:10],
        }
