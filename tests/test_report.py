from datetime import datetime
from pathlib import Path

from agent_code_guard.models import (
    Finding,
    ScanResult,
    ScanSummary,
    Severity,
)
from agent_code_guard.report.generator import ReportGenerator


def _make_scan_result() -> ScanResult:
    findings = [
        Finding(
            id="SEC-001",
            scanner="env",
            severity=Severity.CRITICAL,
            title="Exposed AWS Key",
            description="AWS Access Key found in .env",
            file_path=".env",
            line_number=3,
            code_snippet="AWS_KEY=AKIAIOSFODNN7EXAMPLE",
            recommendation="Use IAM roles",
            llm_analysis=None,
            confidence=0.95,
            rule_id="SECRET-001",
        ),
        Finding(
            id="SEC-002",
            scanner="code",
            severity=Severity.HIGH,
            title="SQL Injection",
            description="Possible SQL injection via f-string",
            file_path="app.py",
            line_number=10,
            code_snippet='query = f"SELECT * FROM users WHERE id = {user_id}"',
            recommendation="Use parameterized queries",
            llm_analysis="Confirmed: f-string directly embeds user input into SQL query.",
            confidence=0.9,
            rule_id="CODE-001",
        ),
    ]
    summary = ScanSummary(
        total_files_scanned=25,
        total_findings=2,
        by_severity={"critical": 1, "high": 1},
        by_scanner={"env": 1, "code": 1},
        scan_duration=2.5,
    )
    return ScanResult(
        scan_id="scan-001",
        target_path="/home/user/my-project",
        start_time=datetime(2026, 5, 20, 10, 0, 0),
        end_time=datetime(2026, 5, 20, 10, 0, 5),
        findings=findings,
        scanner_results={"env": [findings[0]], "code": [findings[1]]},
        summary=summary,
    )


def test_report_generator_creates_html_file(tmp_path):
    result = _make_scan_result()
    output_path = tmp_path / "report.html"

    generator = ReportGenerator()
    generator.generate(result, output_path)

    assert output_path.exists()
    content = output_path.read_text()
    assert "Exposed AWS Key" in content
    assert "SQL Injection" in content


def test_report_contains_summary_stats(tmp_path):
    result = _make_scan_result()
    output_path = tmp_path / "report.html"

    generator = ReportGenerator()
    generator.generate(result, output_path)

    content = output_path.read_text()
    assert "25" in content  # files scanned
    assert "2" in content   # total findings
    assert "critical" in content.lower()


def test_report_contains_llm_analysis(tmp_path):
    result = _make_scan_result()
    output_path = tmp_path / "report.html"

    generator = ReportGenerator()
    generator.generate(result, output_path)

    content = output_path.read_text()
    assert "Confirmed" in content  # LLM analysis text
