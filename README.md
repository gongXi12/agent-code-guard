# Agent Code Guard

AI-powered code security scanner for personal developers.

## Features

- **Secret Detection**: Scan for exposed API keys, tokens, and passwords in .env files and code
- **MCP Config Check**: Detect hardcoded secrets in MCP configuration files
- **GitHub Actions Audit**: Check for excessive permissions and security issues in workflows
- **Code Vulnerability Scan**: Find SQL injection, XSS, command injection, and hardcoded credentials
- **HTML Reports**: Beautiful, interactive reports with severity filtering
- **LLM Analysis**: Optional AI-powered analysis to reduce false positives

## Installation

```bash
pip install agent-code-guard
```

## Usage

### Basic Scan

```bash
agent-code-guard scan ./my-project
```

### Options

```bash
agent-code-guard scan ./my-project \
  --output report.html \
  --scanners env,mcp,github,code \
  --min-severity high \
  --llm claude \
  --api-key sk-xxx
```

### CLI Options

- `--output, -o`: Output report path (default: `security-report.html`)
- `--format, -f`: Output format (html)
- `--scanners, -s`: Comma-separated list of scanners (env,mcp,github,code)
- `--min-severity`: Minimum severity to report (critical/high/medium/low/info)
- `--llm`: LLM provider for analysis (claude/openai/ollama)
- `--api-key`: API key for LLM provider
- `--quiet, -q`: Quiet mode

## Configuration

Create `agent-code-guard.yaml` in your project root:

```yaml
llm:
  provider: claude
  api_key: ${ANTHROPIC_API_KEY}
  model: claude-sonnet-4-20250514
  confidence_threshold: 0.8
```

## GitHub Action

```yaml
name: Security Scan
on: [push, pull_request]

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: your-username/agent-code-guard-action@v1
        with:
          scanners: env,mcp,github,code
          min-severity: medium
```

## Development

```bash
# Install dev dependencies
pip install -e ".[dev]"

# Run tests
pytest

# Run with coverage
pytest --cov=agent_code_guard
```

## License

MIT
