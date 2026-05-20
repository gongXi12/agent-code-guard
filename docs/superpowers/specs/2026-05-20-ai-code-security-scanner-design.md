# AI Code Security Scanner Design Spec

## Overview

A Python-based code security scanner that detects common security issues in codebases, with optional LLM-powered analysis for reducing false positives. Targets personal developers who want quick, actionable security feedback.

## Architecture

```
agent-code-guard/
├── src/
│   ├── cli.py                  # CLI entry point
│   ├── scanner/                # Scanning engine
│   │   ├── engine.py           # Core dispatcher
│   │   ├── base.py             # Scanner base class
│   │   ├── env_scanner.py      # .env/secret leak scanner
│   │   ├── mcp_scanner.py      # MCP config scanner
│   │   ├── github_scanner.py   # GitHub Actions scanner
│   │   └── code_scanner.py     # Code vulnerability scanner
│   ├── llm/                    # LLM integration
│   │   ├── provider.py         # LLM provider interface
│   │   ├── claude.py           # Claude implementation
│   │   ├── openai.py           # OpenAI implementation
│   │   └── ollama.py           # Ollama local model
│   ├── report/                 # Report generation
│   │   ├── generator.py        # HTML report generator
│   │   └── templates/          # HTML templates
│   └── models/                 # Data models
│       └── finding.py          # Finding data structure
├── rules/                      # Rule definitions
│   ├── secrets.yaml            # Secret detection rules
│   ├── mcp.yaml                # MCP config rules
│   ├── github.yaml             # GitHub Actions rules
│   └── code.yaml               # Code vulnerability rules
├── pyproject.toml              # Project config
└── README.md
```

**Core flow**: CLI parses args → Engine loads rules → Scanners run in parallel → (Optional) LLM analyzes low-confidence findings → Generate HTML report

## Data Model

```python
@dataclass
class Finding:
    id: str                    # Unique identifier
    scanner: str               # Source scanner (env/mcp/github/code)
    severity: Severity         # critical/high/medium/low/info
    title: str                 # Short title
    description: str           # Detailed description
    file_path: str             # File path
    line_number: int           # Line number
    code_snippet: str          # Problematic code
    recommendation: str        # Fix suggestion
    llm_analysis: str | None   # LLM analysis result (optional)
    confidence: float          # 0.0-1.0
    rule_id: str               # Matched rule ID

@dataclass
class ScanResult:
    scan_id: str               # Scan ID
    target_path: str           # Scan target path
    start_time: datetime       # Start time
    end_time: datetime         # End time
    findings: list[Finding]    # All findings
    scanner_results: dict      # Raw results per scanner
    summary: ScanSummary       # Summary stats

@dataclass
class ScanSummary:
    total_files_scanned: int
    total_findings: int
    by_severity: dict[str, int]    # severity -> count
    by_scanner: dict[str, int]     # scanner -> count
    scan_duration: float           # seconds
```

## Scanner Modules

### 1. .env/Secret Leak Scanner (`env_scanner.py`)

**Targets**:
- `.env`, `.env.local`, `.env.production` files
- Hardcoded API keys, tokens, passwords in code
- Known patterns: `AKIA...`(AWS), `sk-...`(OpenAI), `ghp_...`(GitHub), `xoxb-...`(Slack)

**Detection**:
- Regex matching for known secret formats
- High-entropy string detection (likely random secrets)
- Variables marked as sensitive in comments but not handled

### 2. MCP Config Scanner (`mcp_scanner.py`)

**Targets**:
- `.mcp.json`, `mcp_config.json`, `claude_desktop_config.json`
- Check `env` fields for hardcoded secrets instead of env var references
- Check `command` fields for sensitive info

**Example issue**:
```json
{
  "mcpServers": {
    "github": {
      "env": {
        "GITHUB_TOKEN": "ghp_xxxxxxxxxxxx"  // Should use $GITHUB_TOKEN
      }
    }
  }
}
```

### 3. GitHub Actions Scanner (`github_scanner.py`)

**Targets**:
- `.github/workflows/*.yml`
- Check for `permissions: write-all` or excessive permissions
- Check for `pull_request_target` events (exploitable by malicious PRs)
- Check if third-party Actions are pinned to versions (supply chain protection)

### 4. Code Vulnerability Scanner (`code_scanner.py`)

**Targets**:
- SQL injection: `f"SELECT * FROM {user_input}"`, string concatenation in SQL
- XSS: `innerHTML`, `dangerouslySetInnerHTML`, unescaped user input
- Unauthorized interfaces: Flask/FastAPI routes missing `@login_required` or auth middleware, hardcoded admin credentials, exposed debug endpoints
- Command injection: `os.system(user_input)`, `subprocess.call(shell=True)`

**Detection**:
- Python AST analysis (high accuracy)
- Regex matching as supplement

## LLM Integration Layer

### Interface

```python
class LLMProvider(ABC):
    @abstractmethod
    async def analyze(self, finding: Finding, context: str) -> str:
        """Analyze a finding, return detailed analysis"""
        pass

    @abstractmethod
    async def is_available(self) -> bool:
        """Check if LLM is available"""
        pass
```

### Usage Strategy

- **Default off**: Pure rule-based scanning when no API key configured
- **Optional on**: LLM confirms low-confidence findings when API key provided
- **Batch processing**: Merge multiple findings in one LLM call to reduce API costs

### Configuration

```yaml
# agent-code-guard.yaml
llm:
  provider: claude          # claude / openai / ollama
  api_key: ${ANTHROPIC_API_KEY}  # Read from env var
  model: claude-sonnet-4-20250514
  base_url: null            # Custom API endpoint (for Ollama)
  confidence_threshold: 0.8 # Only send to LLM if below this
```

## HTML Report

### Content

1. **Overview panel**
   - Scan target, time, duration
   - Severity distribution (pie/donut chart)
   - Findings per scanner (bar chart)

2. **Findings list**
   - Sorted by severity
   - Filterable (by severity, scanner type)
   - Each includes: title, file location, code snippet, fix suggestion
   - LLM analysis (if available) with special styling

3. **Code display**
   - Syntax highlighting
   - Problem lines highlighted in red
   - Click to jump to file location

### Technical Implementation

- Pure static HTML, no external dependencies (works offline)
- Embedded CSS + JS (single file, easy to share)
- Jinja2 template engine
- Charts with Chart.js (embedded) or pure CSS

### Visual Style

- Dark theme primary, VS Code-like
- Severity colors: Critical(red), High(orange), Medium(yellow), Low(blue), Info(gray)
- Responsive layout, mobile-friendly

## CLI Interface

```bash
# Basic usage
agent-code-guard scan ./my-project

# Specify scanners
agent-code-guard scan ./my-project --scanners env,mcp,github,code

# Specify output
agent-code-guard scan ./my-project --output report.html --format html

# Configure LLM
agent-code-guard scan ./my-project --llm claude --api-key sk-xxx

# Filter by severity
agent-code-guard scan ./my-project --min-severity high

# Quiet mode
agent-code-guard scan ./my-project --quiet
```

## GitHub Action

```yaml
# .github/workflows/security-scan.yml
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
          fail-on: high
          report-name: security-report.html
      - uses: actions/upload-artifact@v4
        with:
          name: security-report
          path: security-report.html
```

## VS Code Plugin (P3 Phase)

- Sidebar panel showing scan results
- Real-time scanning of open files
- Inline annotations (like ESLint)
- Click to jump to problem location

## Implementation Priority

- **P0 (Core)**: .env/API Key/Token scanning + HTML report + CLI
- **P1 (Important)**: MCP config check + GitHub Actions check
- **P2 (Enhancement)**: SQL injection/XSS/unauthorized interface detection + GitHub Action
- **P3 (Extension)**: VS Code plugin

## Tech Stack

- Python 3.10+
- Click (CLI framework)
- Jinja2 (HTML templates)
- PyYAML (rule definitions)
- httpx (async HTTP for LLM calls)
- Python `ast` module (code analysis for Python files)

## Design Decisions

1. **Self-built scanning engine** (vs Semgrep-based): Lighter weight, better support for config files (.env, MCP, GitHub Actions)
2. **Hybrid AI mode**: Rules as primary, LLM optional for low-confidence findings
3. **Configurable LLM backends**: Support Claude, OpenAI, and Ollama for flexibility
4. **Single-file HTML reports**: Easy to share, works offline
5. **YAML rule definitions**: Easy to extend and maintain
