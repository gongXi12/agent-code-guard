from pathlib import Path
from agent_code_guard.scanner.github_scanner import GitHubScanner


def test_github_scanner_finds_excessive_permissions():
    scanner = GitHubScanner(rules_path=Path("rules/github.yaml"))
    findings = scanner.scan(Path("tests/fixtures"))

    perm_findings = [f for f in findings if f.rule_id == "GH-001"]
    assert len(perm_findings) == 1


def test_github_scanner_finds_pull_request_target():
    scanner = GitHubScanner(rules_path=Path("rules/github.yaml"))
    findings = scanner.scan(Path("tests/fixtures"))

    prt_findings = [f for f in findings if f.rule_id == "GH-002"]
    assert len(prt_findings) == 1


def test_github_scanner_finds_unpinned_action():
    scanner = GitHubScanner(rules_path=Path("rules/github.yaml"))
    findings = scanner.scan(Path("tests/fixtures"))

    unpinned_findings = [f for f in findings if f.rule_id == "GH-003"]
    assert len(unpinned_findings) >= 1


def test_github_scanner_returns_empty_for_safe_workflow(tmp_path):
    safe_workflow = """
name: Safe Workflow
on: push

permissions:
  contents: read

jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: echo "building"
"""
    workflows_dir = tmp_path / ".github" / "workflows"
    workflows_dir.mkdir(parents=True)
    (workflows_dir / "safe.yml").write_text(safe_workflow)

    scanner = GitHubScanner(rules_path=Path("rules/github.yaml"))
    findings = scanner.scan(tmp_path)

    # Should only find unpinned checkout action
    assert len(findings) == 1
    assert findings[0].rule_id == "GH-003"
