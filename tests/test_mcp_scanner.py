# tests/test_mcp_scanner.py
from pathlib import Path
from agent_code_guard.scanner.mcp_scanner import McpScanner


def test_mcp_scanner_finds_hardcoded_secrets():
    scanner = McpScanner(rules_path=Path("rules/mcp.yaml"))
    findings = scanner.scan(Path("tests/fixtures"))

    assert len(findings) > 0

    # Check for hardcoded token
    secret_findings = [f for f in findings if f.rule_id == "MCP-001"]
    assert len(secret_findings) == 1
    assert "ghp_" in secret_findings[0].code_snippet


def test_mcp_scanner_returns_empty_for_clean_config(tmp_path):
    config = {
        "mcpServers": {
            "safe": {
                "command": "npx",
                "args": ["-y", "some-server"],
                "env": {"ROOT_DIR": "/safe/path"},
            }
        }
    }
    import json
    (tmp_path / ".mcp.json").write_text(json.dumps(config))

    scanner = McpScanner(rules_path=Path("rules/mcp.yaml"))
    findings = scanner.scan(tmp_path)
    assert len(findings) == 0
