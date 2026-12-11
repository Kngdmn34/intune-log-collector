from pathlib import Path

from intune_log_collector.analyzer.engine import DiagnosticEngine
from intune_log_collector.report import generate_report


def test_analyzer_detects_common_signatures(tmp_path: Path):
    bundle = tmp_path / "bundle"
    logs = bundle / "windows" / "ime-logs"
    logs.mkdir(parents=True)

    # Synthetic IME-style log content with known signatures
    (logs / "IntuneManagementExtension.log").write_text(
        """
2026-01-01 10:00:00 ERROR Win32App Failed to install app. Error code 0x87D13BA2
2026-01-01 10:00:01 ERROR Download failed for content. HRESULT 0x80072EE7
2026-01-01 10:00:02 INFO  MDM Enroll: Failed with 0x80180002
AADSTS50076: MFA required
""".strip(),
        encoding="utf-8",
    )

    engine = DiagnosticEngine(str(bundle))
    result = engine.analyze()

    assert result["files_scanned"] == 1
    assert result["summary"]["total_findings"] >= 2
    codes = {c["code"].lower() for c in result["error_codes"]}
    assert "0x87d13ba2" in codes
    assert "0x80180002" in codes

    report = generate_report(str(bundle))
    assert report.exists()
    content = report.read_text(encoding="utf-8")
    assert "Intune Log Diagnosis Report" in content
    assert "0x87d13ba2" in content.lower()
