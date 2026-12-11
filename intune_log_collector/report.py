from __future__ import annotations

from pathlib import Path
from typing import Any

from .utils import read_text, utc_now, write_text


SEVERITY_ICON = {
    "critical": "[CRITICAL]",
    "high": "[HIGH]",
    "medium": "[MEDIUM]",
    "low": "[LOW]",
    "info": "[INFO]",
}


def _load_json_if_exists(path: Path) -> dict[str, Any] | None:
    import json

    if not path.exists():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except Exception:
        return None


def generate_report(bundle_dir: str) -> Path:
    """Generate diagnosis.md from diagnosis.json and collection_manifest.json in bundle_dir."""
    root = Path(bundle_dir)
    diagnosis = _load_json_if_exists(root / "diagnosis.json") or {}
    manifest = _load_json_if_exists(root / "collection_manifest.json") or {}

    lines: list[str] = []
    lines.append("# Intune Log Diagnosis Report")
    lines.append("")
    lines.append(f"- Generated (UTC): {utc_now()}")
    lines.append(f"- Bundle: `{root}`")

    platform = manifest.get("platform") or diagnosis.get("platform") or {}
    if platform:
        lines.append(f"- Host: {platform.get('hostname', 'unknown')}")
        lines.append(f"- OS: {platform.get('system', 'unknown')} {platform.get('release', '')} ({platform.get('machine', '')})")
    if manifest.get("started_at"):
        lines.append(f"- Collection started: {manifest.get('started_at')}")
    if manifest.get("finished_at"):
        lines.append(f"- Collection finished: {manifest.get('finished_at')}")
    lines.append("")

    # Summary
    summary = diagnosis.get("summary") or {}
    lines.append("## Summary")
    lines.append("")
    lines.append(f"- Files scanned: {diagnosis.get('files_scanned', 0)}")
    lines.append(f"- Findings: {summary.get('total_findings', 0)}")
    by_sev = summary.get("by_severity") or {}
    if by_sev:
        sev_str = ", ".join(f"{k}={v}" for k, v in sorted(by_sev.items(), key=lambda kv: ["critical","high","medium","low","info"].index(kv[0]) if kv[0] in ["critical","high","medium","low","info"] else 99))
        lines.append(f"- Severity breakdown: {sev_str}")
    lines.append(f"- Distinct error codes observed: {summary.get('distinct_error_codes', 0)}")
    if manifest.get("summary"):
        ms = manifest["summary"]
        lines.append(f"- Collection sources: {ms.get('source_count', 0)} (copied/exported: {ms.get('copied_count', 0)}, warnings: {ms.get('warning_count', 0)}, errors: {ms.get('error_count', 0)})")
    lines.append("")

    # Top findings
    findings = diagnosis.get("findings") or []
    lines.append("## Likely Root-Cause Signals")
    lines.append("")
    if not findings:
        lines.append("No known issue signatures were matched. Review the collected logs manually and check the raw error codes section below.")
        lines.append("")
    else:
        for i, f in enumerate(findings, start=1):
            sev = f.get("severity", "info")
            icon = SEVERITY_ICON.get(sev, "[INFO]")
            lines.append(f"### {i}. {icon} {f.get('title')}")
            lines.append("")
            lines.append(f"- Category: {f.get('category', 'unknown')}")
            lines.append(f"- Matches: {f.get('match_count', 0)}")
            lines.append(f"- Rule: `{f.get('rule_id', '')}`")
            lines.append("")
            lines.append("**Why this matters**")
            lines.append("")
            lines.append(f"{f.get('title')} was detected in the collected logs.")
            lines.append("")
            lines.append("**Recommended action**")
            lines.append("")
            lines.append(f"{f.get('recommendation', 'Review the evidence below.')}")
            lines.append("")
            evidence = f.get("evidence") or []
            if evidence:
                lines.append("**Evidence (samples)**")
                lines.append("")
                for ev in evidence[:5]:
                    lines.append(f"- `{ev.get('file')}` line {ev.get('line')}: {ev.get('snippet')}")
                lines.append("")

    # Error codes
    error_codes = diagnosis.get("error_codes") or []
    lines.append("## Observed Error Codes / Signatures")
    lines.append("")
    if not error_codes:
        lines.append("No recognizable HRESULT/AADSTS codes were extracted.")
        lines.append("")
    else:
        lines.append("| Code | Count | Meaning | Example source |")
        lines.append("|---|---:|---|---|")
        for item in error_codes[:40]:
            sample = (item.get("samples") or [{}])[0]
            src = ""
            if sample:
                src = f"{sample.get('file','')}:{sample.get('line','')}"
            meaning = (item.get("meaning") or "").replace("|", "\\|")
            lines.append(f"| `{item.get('code')}` | {item.get('count', 0)} | {meaning} | `{src}` |")
        lines.append("")

    # Collection notes
    warnings = manifest.get("warnings") or []
    errors = manifest.get("errors") or []
    lines.append("## Collection Notes")
    lines.append("")
    if warnings:
        lines.append("### Warnings")
        for w in warnings:
            lines.append(f"- {w}")
        lines.append("")
    if errors:
        lines.append("### Errors")
        for e in errors:
            lines.append(f"- {e}")
        lines.append("")
    if not warnings and not errors:
        lines.append("No collection warnings or errors recorded.")
        lines.append("")

    # What was collected
    sources = manifest.get("sources") or []
    lines.append("## Collected Sources")
    lines.append("")
    if sources:
        copied = [s for s in sources if s.get("copied") or s.get("exported") or s.get("hit")]
        missing = [s for s in sources if not (s.get("copied") or s.get("exported") or s.get("hit"))]
        lines.append(f"- Total source entries: {len(sources)}")
        lines.append(f"- Present/exported: {len(copied)}")
        lines.append(f"- Missing/unavailable: {len(missing)}")
        lines.append("")
        if missing:
            lines.append("### Unavailable / Missing Sources")
            for s in missing[:60]:
                label = s.get("channel") or s.get("path") or s.get("src") or s.get("key") or s.get("name") or s.get("kind")
                reason = s.get("reason") or s.get("export_message") or s.get("error") or ""
                lines.append(f"- {s.get('kind','source')}: {label}" + (f" — {reason}" if reason else ""))
            if len(missing) > 60:
                lines.append(f"- ... and {len(missing) - 60} more")
            lines.append("")
    else:
        lines.append("No source manifest found.")
        lines.append("")

    lines.append("## Next Steps for an Agent / Admin")
    lines.append("")
    lines.append("1. Start with the highest-severity findings above and confirm them using the evidence snippets.")
    lines.append("2. For app/policy failures, correlate timestamps in IME logs with the Event Viewer DMEP/Admin channel.")
    lines.append("3. Verify enrollment state, network reachability to Microsoft endpoints, and required licenses/assignments.")
    lines.append("4. If the issue is not matched by a rule, search the bundle for the policy/app name and the extracted error codes.")
    lines.append("")

    out = root / "diagnosis.md"
    write_text(out, "\n".join(lines))
    return out
