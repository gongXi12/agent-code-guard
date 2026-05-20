from click.testing import CliRunner
from agent_code_guard.cli import main


def test_cli_scan_command():
    runner = CliRunner()
    result = runner.invoke(main, ["scan", "tests/fixtures"])

    assert result.exit_code == 0
    assert "Security Scan Report" in result.output or "findings" in result.output.lower()


def test_cli_scan_with_output(tmp_path):
    runner = CliRunner()
    output_path = tmp_path / "report.html"
    result = runner.invoke(main, ["scan", "tests/fixtures", "--output", str(output_path)])

    assert result.exit_code == 0
    assert output_path.exists()


def test_cli_scan_with_severity_filter():
    runner = CliRunner()
    result = runner.invoke(main, ["scan", "tests/fixtures", "--min-severity", "critical"])

    assert result.exit_code == 0


def test_cli_scan_with_scanner_filter():
    runner = CliRunner()
    result = runner.invoke(main, ["scan", "tests/fixtures", "--scanners", "env"])

    assert result.exit_code == 0


def test_cli_help():
    runner = CliRunner()
    result = runner.invoke(main, ["--help"])

    assert result.exit_code == 0
    assert "scan" in result.output
