from pathlib import Path

from agent_code_guard.scanner.code_scanner import CodeScanner


def test_code_scanner_finds_sql_injection():
    scanner = CodeScanner(rules_path=Path("rules/code.yaml"))
    findings = scanner.scan(Path("tests/fixtures"))

    sql_findings = [f for f in findings if f.rule_id == "CODE-001"]
    assert len(sql_findings) >= 1
    assert sql_findings[0].severity.value == "critical"


def test_code_scanner_finds_command_injection():
    scanner = CodeScanner(rules_path=Path("rules/code.yaml"))
    findings = scanner.scan(Path("tests/fixtures"))

    cmd_findings = [f for f in findings if f.rule_id == "CODE-002"]
    assert len(cmd_findings) >= 1


def test_code_scanner_finds_hardcoded_credentials():
    scanner = CodeScanner(rules_path=Path("rules/code.yaml"))
    findings = scanner.scan(Path("tests/fixtures"))

    cred_findings = [f for f in findings if f.rule_id == "CODE-004"]
    assert len(cred_findings) >= 1


def test_code_scanner_finds_xss():
    scanner = CodeScanner(rules_path=Path("rules/code.yaml"))
    findings = scanner.scan(Path("tests/fixtures"))

    xss_findings = [f for f in findings if f.rule_id == "CODE-003"]
    assert len(xss_findings) >= 1
    assert xss_findings[0].severity.value == "high"


def test_code_scanner_skips_safe_code(tmp_path):
    safe_code = '''
import subprocess

def safe_function():
    subprocess.run(["echo", "hello"], shell=False)
'''
    (tmp_path / "safe.py").write_text(safe_code)

    scanner = CodeScanner(rules_path=Path("rules/code.yaml"))
    findings = scanner.scan(tmp_path)

    cmd_findings = [f for f in findings if f.rule_id == "CODE-002"]
    assert len(cmd_findings) == 0
