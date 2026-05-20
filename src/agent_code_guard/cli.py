import asyncio
from pathlib import Path

import click

from agent_code_guard.models import Severity
from agent_code_guard.scanner.engine import ScanEngine
from agent_code_guard.scanner.env_scanner import EnvScanner
from agent_code_guard.scanner.mcp_scanner import McpScanner
from agent_code_guard.scanner.github_scanner import GitHubScanner
from agent_code_guard.scanner.code_scanner import CodeScanner
from agent_code_guard.report.generator import ReportGenerator


def _get_llm_provider(llm: str, api_key: str):
    """Get LLM provider based on CLI options."""
    if llm == "claude":
        from agent_code_guard.llm.claude import ClaudeProvider
        return ClaudeProvider(api_key=api_key)
    elif llm == "openai":
        from agent_code_guard.llm.openai import OpenAIProvider
        return OpenAIProvider(api_key=api_key)
    elif llm == "ollama":
        from agent_code_guard.llm.ollama import OllamaProvider
        return OllamaProvider()
    return None


def _run_llm_analysis(findings, provider, quiet=False):
    """Run LLM analysis on low-confidence findings."""
    if not provider:
        return

    async def analyze():
        if not await provider.is_available():
            if not quiet:
                click.echo("Warning: LLM provider is not available, skipping analysis")
            return

        low_confidence = [f for f in findings if f.confidence < 0.8]
        if not low_confidence:
            return

        if not quiet:
            click.echo(f"Running LLM analysis on {len(low_confidence)} low-confidence findings...")

        for finding in low_confidence:
            try:
                analysis = await provider.analyze(finding, finding.code_snippet)
                finding.llm_analysis = analysis
            except Exception as e:
                if not quiet:
                    click.echo(f"Warning: LLM analysis failed for {finding.id}: {e}")

    asyncio.run(analyze())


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

    # Run LLM analysis if configured
    if llm and api_key:
        provider = _get_llm_provider(llm, api_key)
        _run_llm_analysis(result.findings, provider, quiet)
    elif llm and not api_key:
        if not quiet:
            click.echo("Warning: --llm requires --api-key to enable LLM analysis")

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
