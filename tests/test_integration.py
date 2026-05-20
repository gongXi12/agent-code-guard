# tests/test_integration.py
from pathlib import Path
from click.testing import CliRunner

from agent_code_guard.cli import main


def test_full_scan_pipeline(tmp_path):
    """Test the complete scan pipeline from CLI to report."""
    # Create test project
    project_dir = tmp_path / "test-project"
    project_dir.mkdir()

    # Create .env with secrets
    (project_dir / ".env").write_text(
        "AWS_KEY=AKIAIOSFODNN7EXAMPLE\n"
        "NORMAL_VAR=safe_value\n"
    )

    # Create MCP config with secret
    import json
    mcp_config = {
        "mcpServers": {
            "github": {
                "command": "npx",
                "env": {"GITHUB_TOKEN": "ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"},
            }
        }
    }
    (project_dir / ".mcp.json").write_text(json.dumps(mcp_config))

    # Run CLI
    runner = CliRunner()
    output_path = tmp_path / "report.html"
    result = runner.invoke(
        main,
        ["scan", str(project_dir), "--output", str(output_path)],
    )

    assert result.exit_code == 0
    assert output_path.exists()

    # Verify report content
    report_content = output_path.read_text()
    assert "AKIA" in report_content
    assert "ghp_" in report_content


def test_scan_with_no_findings(tmp_path):
    """Test scanning a clean directory."""
    clean_dir = tmp_path / "clean"
    clean_dir.mkdir()
    (clean_dir / "app.py").write_text("print('hello')\n")

    runner = CliRunner()
    output_path = tmp_path / "report.html"
    result = runner.invoke(
        main,
        ["scan", str(clean_dir), "--output", str(output_path)],
    )

    assert result.exit_code == 0
    assert output_path.exists()
