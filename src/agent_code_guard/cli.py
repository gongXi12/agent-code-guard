from pathlib import Path

import click

from agent_code_guard.models import Severity
from agent_code_guard.scanner.engine import ScanEngine
from agent_code_guard.scanner.env_scanner import EnvScanner
from agent_code_guard.scanner.mcp_scanner import McpScanner
from agent_code_guard.scanner.github_scanner import GitHubScanner
from agent_code_guard.scanner.code_scanner import CodeScanner
from agent_code_guard.report.generator import ReportGenerator


@click.group()
def main():
    """AI-powered code security scanner."""
    pass


@main.command()
@click.argument("target", type=click.Path(exists=True, path_type=Path))
@click.option("--output", "-o", type=click.Path(path_type=Path), default=None, help="Output report path")
@click.option("--format", "-f", "output_format", type=click.Choice(["html"]), default="html", help="Output format")
@click.option("--scanners", "-s", type=str, default=None, help="Comma-separated list of scanners to run")
@click.option("--min-severity", type=click.Choice(["critical", "high", "medium", "low", "info"]), default="info", help="Minimum severity to report")
@click.option("--llm", type=click.Choice(["claude", "openai", "ollama"]), default=None, help="LLM provider for analysis")
@click.option("--api-key", type=str, default=None, help="API key for LLM provider")
@click.option("--quiet", "-q", is_flag=True, help="Quiet mode - only output results")
def scan(target, output, output_format, scanners, min_severity, llm, api_key, quiet):
    """Scan a directory for security issues."""
    # LLM integration not yet implemented
    if llm or api_key:
        raise click.ClickException("LLM integration is not yet implemented. Coming in a future version.")

    target_path = Path(target)

    if not quiet:
        click.echo(f"Scanning {target_path}...")

    # Initialize engine
    engine = ScanEngine()

    # Register scanners
    scanner_list = scanners.split(",") if scanners else ["env", "mcp", "github", "code"]

    if "env" in scanner_list:
        engine.register(EnvScanner())
    if "mcp" in scanner_list:
        engine.register(McpScanner())
    if "github" in scanner_list:
        engine.register(GitHubScanner())
    if "code" in scanner_list:
        engine.register(CodeScanner())

    # Run scan
    result = engine.scan(
        target_path,
        scanners=scanner_list,
        min_severity=Severity(min_severity),
    )

    # Output results
    if not quiet:
        click.echo(f"\nScan complete: {result.summary.total_findings} findings")
        click.echo(f"  Critical: {result.summary.by_severity.get('critical', 0)}")
        click.echo(f"  High: {result.summary.by_severity.get('high', 0)}")
        click.echo(f"  Medium: {result.summary.by_severity.get('medium', 0)}")
        click.echo(f"  Low: {result.summary.by_severity.get('low', 0)}")
        click.echo(f"  Info: {result.summary.by_severity.get('info', 0)}")

    # Generate report
    if output_format == "html":
        if output is None:
            output = target_path / "security-report.html"

        generator = ReportGenerator()
        generator.generate(result, output)

        if not quiet:
            click.echo(f"\nReport saved to: {output}")


if __name__ == "__main__":
    main()
