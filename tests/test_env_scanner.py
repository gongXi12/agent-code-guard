from pathlib import Path

from agent_code_guard.scanner.env_scanner import EnvScanner

PROJECT_ROOT = Path(__file__).parent.parent


def test_env_scanner_finds_secrets_in_env_file():
    scanner = EnvScanner(rules_path=PROJECT_ROOT / "rules" / "secrets.yaml")
    findings = scanner.scan(PROJECT_ROOT / "tests" / "fixtures")

    assert len(findings) > 0

    # Check AWS key found
    aws_findings = [f for f in findings if f.rule_id == "SECRET-001"]
    assert len(aws_findings) == 1
    assert aws_findings[0].severity.value == "critical"

    # Check OpenAI key found
    openai_findings = [f for f in findings if f.rule_id == "SECRET-002"]
    assert len(openai_findings) == 1


def test_env_scanner_skips_env_references():
    scanner = EnvScanner(rules_path=PROJECT_ROOT / "rules" / "secrets.yaml")
    findings = scanner.scan(PROJECT_ROOT / "tests" / "fixtures")

    # Should not flag ${VAR} references
    env_refs = [
        f for f in findings
        if "POSTGRES_URL" in f.code_snippet or "API_KEY" in f.code_snippet
    ]
    assert len(env_refs) == 0


def test_env_scanner_returns_empty_for_clean_dir(tmp_path):
    (tmp_path / "config.txt").write_text("PORT=3000")

    scanner = EnvScanner(rules_path=PROJECT_ROOT / "rules" / "secrets.yaml")
    findings = scanner.scan(tmp_path)
    assert len(findings) == 0


def test_env_scanner_finds_secrets_in_code_files(tmp_path):
    # Create a Python file with hardcoded secret
    (tmp_path / "config.py").write_text(
        'API_KEY = "sk-proj-1234567890abcdef1234567890"\n'
        'NORMAL = "safe_value"\n'
    )

    scanner = EnvScanner(rules_path=PROJECT_ROOT / "rules" / "secrets.yaml")
    findings = scanner.scan(tmp_path)

    # Should find the OpenAI key
    openai_findings = [f for f in findings if f.rule_id == "SECRET-002"]
    assert len(openai_findings) == 1
    assert "sk-proj-" in openai_findings[0].code_snippet
