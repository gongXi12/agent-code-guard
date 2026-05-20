from agent_code_guard.models import Severity, Finding, ScanResult, ScanSummary
from datetime import datetime


def test_severity_enum_values():
    assert Severity.CRITICAL.value == "critical"
    assert Severity.HIGH.value == "high"
    assert Severity.MEDIUM.value == "medium"
    assert Severity.LOW.value == "low"
    assert Severity.INFO.value == "info"


def test_severity_ordering():
    assert Severity.CRITICAL > Severity.HIGH
    assert Severity.HIGH > Severity.MEDIUM
    assert Severity.MEDIUM > Severity.LOW
    assert Severity.LOW > Severity.INFO


def test_finding_creation():
    finding = Finding(
        id="SEC-001",
        scanner="env",
        severity=Severity.CRITICAL,
        title="Exposed API Key",
        description="Found hardcoded API key in .env file",
        file_path=".env",
        line_number=5,
        code_snippet="API_KEY=sk-1234567890",
        recommendation="Move to environment variable",
        llm_analysis=None,
        confidence=0.95,
        rule_id="SECRET-001",
    )
    assert finding.id == "SEC-001"
    assert finding.severity == Severity.CRITICAL
    assert finding.confidence == 0.95


def test_finding_to_dict():
    finding = Finding(
        id="SEC-001",
        scanner="env",
        severity=Severity.CRITICAL,
        title="Exposed API Key",
        description="Found hardcoded API key",
        file_path=".env",
        line_number=5,
        code_snippet="API_KEY=sk-1234567890",
        recommendation="Move to env var",
        llm_analysis=None,
        confidence=0.95,
        rule_id="SECRET-001",
    )
    result = finding.to_dict()
    assert result["id"] == "SEC-001"
    assert result["severity"] == "critical"
    assert "llm_analysis" not in result  # None fields excluded


def test_scan_summary_creation():
    summary = ScanSummary(
        total_files_scanned=10,
        total_findings=3,
        by_severity={"critical": 1, "high": 2},
        by_scanner={"env": 2, "code": 1},
        scan_duration=1.5,
    )
    assert summary.total_files_scanned == 10
    assert summary.by_severity["critical"] == 1


def test_scan_result_creation():
    finding = Finding(
        id="SEC-001",
        scanner="env",
        severity=Severity.CRITICAL,
        title="Exposed API Key",
        description="Found hardcoded API key",
        file_path=".env",
        line_number=5,
        code_snippet="API_KEY=sk-1234567890",
        recommendation="Move to env var",
        llm_analysis=None,
        confidence=0.95,
        rule_id="SECRET-001",
    )
    summary = ScanSummary(
        total_files_scanned=10,
        total_findings=1,
        by_severity={"critical": 1},
        by_scanner={"env": 1},
        scan_duration=1.5,
    )
    result = ScanResult(
        scan_id="scan-001",
        target_path="./my-project",
        start_time=datetime(2026, 5, 20, 10, 0, 0),
        end_time=datetime(2026, 5, 20, 10, 0, 5),
        findings=[finding],
        scanner_results={"env": [finding]},
        summary=summary,
    )
    assert result.scan_id == "scan-001"
    assert len(result.findings) == 1
    assert result.summary.total_findings == 1
