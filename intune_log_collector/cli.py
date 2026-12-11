from __future__ import annotations

import argparse
import platform
import shutil
import sys
from datetime import datetime
from pathlib import Path

from . import __version__
from .analyzer.engine import DiagnosticEngine
from .collector import get_collector
from .report import generate_report
from .utils import ensure_dir, utc_now, write_json


def _default_output_dir() -> Path:
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    host = platform.node() or "endpoint"
    safe_host = "".join(c if c.isalnum() or c in ("-", "_") else "_" for c in host).strip("_") or "endpoint"
    return Path.cwd() / f"intune-logs_{safe_host}_{ts}"


def cmd_collect(args: argparse.Namespace) -> int:
    out_dir = Path(args.output).resolve() if args.output else _default_output_dir().resolve()
    ensure_dir(out_dir)

    print(f"[intune-log-bot] Collecting Intune logs on {platform.system()}...")
    print(f"[intune-log-bot] Output: {out_dir}")

    collector = get_collector(str(out_dir))
    result = collector.collect()
    manifest = result.to_dict()

    print(f"[intune-log-bot] Collection complete.")
    print(f"  Sources: {manifest['summary']['source_count']}")
    print(f"  Copied/exported: {manifest['summary']['copied_count']}")
    print(f"  Warnings: {manifest['summary']['warning_count']}")
    print(f"  Errors: {manifest['summary']['error_count']}")
    print(f"  Manifest: {out_dir / 'collection_manifest.json'}")

    if args.zip:
        zip_path = _zip_bundle(out_dir)
        print(f"  Zip: {zip_path}")

    return 0 if manifest["summary"]["error_count"] == 0 else 2


def cmd_diagnose(args: argparse.Namespace) -> int:
    in_dir = Path(args.input).resolve()
    if not in_dir.exists():
        print(f"[intune-log-bot] ERROR: input directory not found: {in_dir}", file=sys.stderr)
        return 1

    print(f"[intune-log-bot] Analyzing logs in: {in_dir}")
    engine = DiagnosticEngine(str(in_dir))
    diagnosis = engine.analyze()
    report_path = generate_report(str(in_dir))

    summary = diagnosis.get("summary", {})
    print(f"[intune-log-bot] Diagnosis complete.")
    print(f"  Files scanned: {diagnosis.get('files_scanned', 0)}")
    print(f"  Findings: {summary.get('total_findings', 0)}")
    by_sev = summary.get("by_severity") or {}
    if by_sev:
        print(f"  Severity: {', '.join(f'{k}={v}' for k, v in by_sev.items())}")
    print(f"  Distinct error codes: {summary.get('distinct_error_codes', 0)}")
    print(f"  Report: {report_path}")
    print(f"  JSON: {in_dir / 'diagnosis.json'}")

    # Print top findings to console
    findings = diagnosis.get("findings") or []
    if findings:
        print("\nTop findings:")
        for f in findings[:5]:
            print(f"  - [{f.get('severity','').upper()}] {f.get('title')} (matches={f.get('match_count',0)})")
    else:
        print("\nNo known issue signatures matched. See diagnosis.md for next steps.")

    if args.zip:
        zip_path = _zip_bundle(in_dir)
        print(f"  Zip: {zip_path}")

    return 0


def cmd_run(args: argparse.Namespace) -> int:
    out_dir = Path(args.output).resolve() if args.output else _default_output_dir().resolve()
    ensure_dir(out_dir)

    print(f"[intune-log-bot] Running full collection + diagnosis on {platform.system()}...")
    print(f"[intune-log-bot] Output: {out_dir}")

    collector = get_collector(str(out_dir))
    result = collector.collect()
    manifest = result.to_dict()

    print(f"[intune-log-bot] Collection complete. Sources={manifest['summary']['source_count']} exported={manifest['summary']['copied_count']} warnings={manifest['summary']['warning_count']}")

    engine = DiagnosticEngine(str(out_dir))
    diagnosis = engine.analyze()
    report_path = generate_report(str(out_dir))

    summary = diagnosis.get("summary", {})
    print(f"[intune-log-bot] Diagnosis complete.")
    print(f"  Files scanned: {diagnosis.get('files_scanned', 0)}")
    print(f"  Findings: {summary.get('total_findings', 0)}")
    by_sev = summary.get("by_severity") or {}
    if by_sev:
        print(f"  Severity: {', '.join(f'{k}={v}' for k, v in by_sev.items())}")
    print(f"  Distinct error codes: {summary.get('distinct_error_codes', 0)}")
    print(f"  Report: {report_path}")

    findings = diagnosis.get("findings") or []
    if findings:
        print("\nTop findings:")
        for f in findings[:7]:
            print(f"  - [{f.get('severity','').upper()}] {f.get('title')} (matches={f.get('match_count',0)})")
    else:
        print("\nNo known issue signatures matched. See diagnosis.md for next steps.")

    zip_path = None
    if args.zip:
        zip_path = _zip_bundle(out_dir)
        print(f"  Zip: {zip_path}")

    print(f"\n[intune-log-bot] Done. Bundle: {out_dir}")
    return 0


def _zip_bundle(bundle_dir: Path) -> Path:
    # Create zip next to the bundle folder
    base = str(bundle_dir)
    zip_base = base
    # shutil.make_archive adds .zip
    archive = shutil.make_archive(zip_base, "zip", root_dir=str(bundle_dir))
    return Path(archive)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="intune-log-bot",
        description="Collect and diagnose Microsoft Intune endpoint logs (Windows/macOS/Linux).",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_collect = sub.add_parser("collect", help="Collect Intune-related logs into a bundle folder.")
    p_collect.add_argument("-o", "--output", help="Output directory for the log bundle. Default: ./intune-logs_<host>_<timestamp>")
    p_collect.add_argument("--zip", action="store_true", help="Also create a .zip of the bundle.")
    p_collect.set_defaults(func=cmd_collect)

    p_diag = sub.add_parser("diagnose", help="Analyze an existing log bundle and generate diagnosis report.")
    p_diag.add_argument("-i", "--input", required=True, help="Path to an existing bundle directory.")
    p_diag.add_argument("--zip", action="store_true", help="Also create a .zip of the bundle.")
    p_diag.set_defaults(func=cmd_diagnose)

    p_run = sub.add_parser("run", help="Collect logs, analyze them, and generate a diagnosis report (recommended).")
    p_run.add_argument("-o", "--output", help="Output directory for the log bundle. Default: ./intune-logs_<host>_<timestamp>")
    p_run.add_argument("--zip", action="store_true", help="Also create a .zip of the bundle.")
    p_run.set_defaults(func=cmd_run)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except KeyboardInterrupt:
        print("\n[intune-log-bot] Interrupted.", file=sys.stderr)
        return 130
    except Exception as e:  # noqa: BLE001
        print(f"[intune-log-bot] ERROR: {type(e).__name__}: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
