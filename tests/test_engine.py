import pytest
from pathlib import Path
from agent_code_guard.models import Finding, Severity
from agent_code_guard.scanner.base import BaseScanner
from agent_code_guard.scanner.engine import ScanEngine


class DummyScanner(BaseScanner):
    """Test scanner that finds .txt files."""

    @property
    def name(self) -> str:
        return "dummy"

    def scan(self, target_path: Path) -> list[Finding]:
        findings = []
        for txt_file in target_path.rglob("*.txt"):
            findings.append(
                Finding(
                    id=f"DUMMY-{txt_file.name}",
                    scanner=self.name,
                    severity=Severity.INFO,
                    title=f"Found text file: {txt_file.name}",
                    description="Dummy finding for testing",
                    file_path=str(txt_file),
                    line_number=1,
                    code_snippet="dummy content",
                    recommendation="No action needed",
                    llm_analysis=None,
                    confidence=1.0,
                    rule_id="DUMMY-001",
                )
            )
        return findings


def test_base_scanner_is_abstract():
    with pytest.raises(TypeError):
        BaseScanner()


def test_engine_register_and_run(tmp_path):
    # Create a test file
    (tmp_path / "test.txt").write_text("hello")

    engine = ScanEngine()
    scanner = DummyScanner()
    engine.register(scanner)

    result = engine.scan(tmp_path)
    assert len(result.findings) == 1
    assert result.findings[0].scanner == "dummy"
    assert result.summary.total_findings == 1
    assert result.summary.by_scanner["dummy"] == 1


def test_engine_filter_by_scanner(tmp_path):
    (tmp_path / "test.txt").write_text("hello")

    engine = ScanEngine()
    engine.register(DummyScanner())

    result = engine.scan(tmp_path, scanners=["dummy"])
    assert len(result.findings) == 1

    result = engine.scan(tmp_path, scanners=["other"])
    assert len(result.findings) == 0


def test_engine_filter_by_severity(tmp_path):
    (tmp_path / "test.txt").write_text("hello")

    engine = ScanEngine()
    engine.register(DummyScanner())

    result = engine.scan(tmp_path, min_severity=Severity.HIGH)
    assert len(result.findings) == 0  # DummyScanner returns INFO

    result = engine.scan(tmp_path, min_severity=Severity.INFO)
    assert len(result.findings) == 1
