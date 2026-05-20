# AI Code Security Scanner Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build a Python CLI tool that scans codebases for security issues (secrets, misconfigurations, vulnerabilities) and generates HTML reports, with optional LLM analysis.

**Architecture:** Self-built scanning engine with YAML-defined rules, modular scanners (env, MCP, GitHub Actions, code), optional LLM integration for low-confidence findings, and Jinja2-based HTML report generation.

**Tech Stack:** Python 3.10+, Click (CLI), Jinja2 (templates), PyYAML (rules), httpx (async HTTP), Python `ast` module (code analysis)

---

## File Structure

```
agent-code-guard/
├── src/
│   └── agent_code_guard/
│       ├── __init__.py
│       ├── cli.py                  # CLI entry point
│       ├── models.py               # Finding, ScanResult, ScanSummary
│       ├── scanner/
│       │   ├── __init__.py
│       │   ├── base.py             # Scanner base class
│       │   ├── engine.py           # Core dispatcher
│       │   ├── env_scanner.py      # .env/secret leak scanner
│       │   ├── mcp_scanner.py      # MCP config scanner
│       │   ├── github_scanner.py   # GitHub Actions scanner
│       │   └── code_scanner.py     # Code vulnerability scanner
│       ├── llm/
│       │   ├── __init__.py
│       │   ├── provider.py         # LLM provider interface
│       │   ├── claude.py           # Claude implementation
│       │   ├── openai.py           # OpenAI implementation
│       │   └── ollama.py           # Ollama local model
│       └── report/
│           ├── __init__.py
│           ├── generator.py        # HTML report generator
│           └── templates/
│               └── report.html     # Jinja2 template
├── rules/
│   ├── secrets.yaml
│   ├── mcp.yaml
│   ├── github.yaml
│   └── code.yaml
├── tests/
│   ├── __init__.py
│   ├── test_models.py
│   ├── test_env_scanner.py
│   ├── test_mcp_scanner.py
│   ├── test_github_scanner.py
│   ├── test_code_scanner.py
│   ├── test_engine.py
│   ├── test_report.py
│   └── fixtures/
│       ├── sample.env
│       ├── sample_mcp.json
│       ├── sample_workflow.yml
│       └── sample_code.py
├── pyproject.toml
└── README.md
```

---

## Task 1: Project Setup

**Files:**
- Create: `pyproject.toml`
- Create: `src/agent_code_guard/__init__.py`
- Create: `tests/__init__.py`

- [ ] **Step 1: Create pyproject.toml**

```toml
[build-system]
requires = ["hatchling"]
build-backend = "hatchling.build"

[project]
name = "agent-code-guard"
version = "0.1.0"
description = "AI-powered code security scanner"
readme = "README.md"
requires-python = ">=3.10"
dependencies = [
    "click>=8.0",
    "jinja2>=3.0",
    "pyyaml>=6.0",
    "httpx>=0.24",
]

[project.optional-dependencies]
dev = [
    "pytest>=7.0",
    "pytest-asyncio>=0.21",
]

[project.scripts]
agent-code-guard = "agent_code_guard.cli:main"

[tool.pytest.ini_options]
testpaths = ["tests"]
asyncio_mode = "auto"
```

- [ ] **Step 2: Create package init**

```python
# src/agent_code_guard/__init__.py
"""AI-powered code security scanner."""

__version__ = "0.1.0"
```

- [ ] **Step 3: Create tests init**

```python
# tests/__init__.py
```

- [ ] **Step 4: Install dependencies and verify**

Run: `cd "e:/vibe coding/agent-code-guard" && pip install -e ".[dev]"`
Expected: Successfully installed

- [ ] **Step 5: Commit**

```bash
git init
git add pyproject.toml src/ tests/
git commit -m "chore: initialize project structure"
```

---

## Task 2: Data Models

**Files:**
- Create: `src/agent_code_guard/models.py`
- Create: `tests/test_models.py`

- [ ] **Step 1: Write failing test for Severity enum**

```python
# tests/test_models.py
from agent_code_guard.models import Severity, Finding, ScanResult, ScanSummary
from datetime import datetime


def test_severity_enum_values():
    assert Severity.CRITICAL.value == "critical"
    assert Severity.HIGH.value == "high"
    assert Severity.MEDIUM.value == "medium"
    assert Severity.LOW.value == "low"
    assert Severity.INFO.value == "info"


def test_severity_ordering():
    assert Severity.CRITICAL > Severity.HIGH
    assert Severity.HIGH > Severity.MEDIUM
    assert Severity.MEDIUM > Severity.LOW
    assert Severity.LOW > Severity.INFO
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd "e:/vibe coding/agent-code-guard" && pytest tests/test_models.py::test_severity_enum_values -v`
Expected: FAIL with "cannot import name 'Severity'"

- [ ] **Step 3: Implement Severity enum**

```python
# src/agent_code_guard/models.py
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum


class Severity(Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    def __lt__(self, other):
        if self.__class__ is other.__class__:
            order = {
                Severity.CRITICAL: 0,
                Severity.HIGH: 1,
                Severity.MEDIUM: 2,
                Severity.LOW: 3,
                Severity.INFO: 4,
            }
            return order[self] < order[other]
        return NotImplemented
```

- [ ] **Step 4: Run test to verify it passes**

Run: `cd "e:/vibe coding/agent-code-guard" && pytest tests/test_models.py::test_severity_enum_values tests/test_models.py::test_severity_ordering -v`
Expected: PASS

- [ ] **Step 5: Write failing test for Finding dataclass**

```python
# tests/test_models.py (append)
def test_finding_creation():
    finding = Finding(
        id="SEC-001",
        scanner="env",
        severity=Severity.CRITICAL,
        title="Exposed API Key",
        description="Found hardcoded API key in .env file",
        file_path=".env",
        line_number=5,
        code_snippet="API_KEY=sk-1234567890",
        recommendation="Move to environment variable",
        llm_analysis=None,
        confidence=0.95,
        rule_id="SECRET-001",
    )
    assert finding.id == "SEC-001"
    assert finding.severity == Severity.CRITICAL
    assert finding.confidence == 0.95


def test_finding_to_dict():
    finding = Finding(
        id="SEC-001",
        scanner="env",
        severity=Severity.CRITICAL,
        title="Exposed API Key",
        description="Found hardcoded API key",
        file_path=".env",
        line_number=5,
        code_snippet="API_KEY=sk-1234567890",
        recommendation="Move to env var",
        llm_analysis=None,
        confidence=0.95,
        rule_id="SECRET-001",
    )
    result = finding.to_dict()
    assert result["id"] == "SEC-001"
    assert result["severity"] == "critical"
    assert "llm_analysis" not in result  # None fields excluded
```

- [ ] **Step 6: Implement Finding dataclass**

```python
# src/agent_code_guard/models.py (append)
@dataclass
class Finding:
    id: str
    scanner: str
    severity: Severity
    title: str
    description: str
    file_path: str
    line_number: int
    code_snippet: str
    recommendation: str
    llm_analysis: str | None
    confidence: float
    rule_id: str

    def to_dict(self) -> dict:
        d = {
            "id": self.id,
            "scanner": self.scanner,
            "severity": self.severity.value,
            "title": self.title,
            "description": self.description,
            "file_path": self.file_path,
            "line_number": self.line_number,
            "code_snippet": self.code_snippet,
            "recommendation": self.recommendation,
            "confidence": self.confidence,
            "rule_id": self.rule_id,
        }
        if self.llm_analysis is not None:
            d["llm_analysis"] = self.llm_analysis
        return d
```

- [ ] **Step 7: Write failing test for ScanSummary and ScanResult**

```python
# tests/test_models.py (append)
def test_scan_summary_creation():
    summary = ScanSummary(
        total_files_scanned=10,
        total_findings=3,
        by_severity={"critical": 1, "high": 2},
        by_scanner={"env": 2, "code": 1},
        scan_duration=1.5,
    )
    assert summary.total_files_scanned == 10
    assert summary.by_severity["critical"] == 1


def test_scan_result_creation():
    finding = Finding(
        id="SEC-001",
        scanner="env",
        severity=Severity.CRITICAL,
        title="Exposed API Key",
        description="Found hardcoded API key",
        file_path=".env",
        line_number=5,
        code_snippet="API_KEY=sk-1234567890",
        recommendation="Move to env var",
        llm_analysis=None,
        confidence=0.95,
        rule_id="SECRET-001",
    )
    summary = ScanSummary(
        total_files_scanned=10,
        total_findings=1,
        by_severity={"critical": 1},
        by_scanner={"env": 1},
        scan_duration=1.5,
    )
    result = ScanResult(
        scan_id="scan-001",
        target_path="./my-project",
        start_time=datetime(2026, 5, 20, 10, 0, 0),
        end_time=datetime(2026, 5, 20, 10, 0, 5),
        findings=[finding],
        scanner_results={"env": [finding]},
        summary=summary,
    )
    assert result.scan_id == "scan-001"
    assert len(result.findings) == 1
    assert result.summary.total_findings == 1
```

- [ ] **Step 8: Implement ScanSummary and ScanResult**

```python
# src/agent_code_guard/models.py (append)
@dataclass
class ScanSummary:
    total_files_scanned: int
    total_findings: int
    by_severity: dict[str, int]
    by_scanner: dict[str, int]
    scan_duration: float


@dataclass
class ScanResult:
    scan_id: str
    target_path: str
    start_time: datetime
    end_time: datetime
    findings: list[Finding]
    scanner_results: dict[str, list[Finding]]
    summary: ScanSummary
```

- [ ] **Step 9: Run all model tests**

Run: `cd "e:/vibe coding/agent-code-guard" && pytest tests/test_models.py -v`
Expected: All 6 tests PASS

- [ ] **Step 10: Commit**

```bash
git add src/agent_code_guard/models.py tests/test_models.py
git commit -m "feat: add data models (Finding, ScanResult, ScanSummary)"
```

---

## Task 3: Scanner Base Class and Engine

**Files:**
- Create: `src/agent_code_guard/scanner/__init__.py`
- Create: `src/agent_code_guard/scanner/base.py`
- Create: `src/agent_code_guard/scanner/engine.py`
- Create: `tests/test_engine.py`
- Create: `tests/fixtures/sample.env`

- [ ] **Step 1: Create scanner package init**

```python
# src/agent_code_guard/scanner/__init__.py
from .base import BaseScanner
from .engine import ScanEngine

__all__ = ["BaseScanner", "ScanEngine"]
```

- [ ] **Step 2: Write failing test for BaseScanner**

```python
# tests/test_engine.py
import pytest
from pathlib import Path
from agent_code_guard.models import Finding, Severity
from agent_code_guard.scanner.base import BaseScanner
from agent_code_guard.scanner.engine import ScanEngine


class DummyScanner(BaseScanner):
    """Test scanner that finds .txt files."""

    @property
    def name(self) -> str:
        return "dummy"

    def scan(self, target_path: Path) -> list[Finding]:
        findings = []
        for txt_file in target_path.rglob("*.txt"):
            findings.append(
                Finding(
                    id=f"DUMMY-{txt_file.name}",
                    scanner=self.name,
                    severity=Severity.INFO,
                    title=f"Found text file: {txt_file.name}",
                    description="Dummy finding for testing",
                    file_path=str(txt_file),
                    line_number=1,
                    code_snippet="dummy content",
                    recommendation="No action needed",
                    llm_analysis=None,
                    confidence=1.0,
                    rule_id="DUMMY-001",
                )
            )
        return findings


def test_base_scanner_is_abstract():
    with pytest.raises(TypeError):
        BaseScanner()
```

- [ ] **Step 3: Implement BaseScanner**

```python
# src/agent_code_guard/scanner/base.py
from abc import ABC, abstractmethod
from pathlib import Path

from agent_code_guard.models import Finding


class BaseScanner(ABC):
    """Base class for all security scanners."""

    @property
    @abstractmethod
    def name(self) -> str:
        """Scanner name identifier."""
        pass

    @abstractmethod
    def scan(self, target_path: Path) -> list[Finding]:
        """Scan target path and return findings."""
        pass
```

- [ ] **Step 4: Run test to verify BaseScanner works**

Run: `cd "e:/vibe coding/agent-code-guard" && pytest tests/test_engine.py::test_base_scanner_is_abstract -v`
Expected: PASS

- [ ] **Step 5: Write failing test for ScanEngine**

```python
# tests/test_engine.py (append)
def test_engine_register_and_run(tmp_path):
    # Create a test file
    (tmp_path / "test.txt").write_text("hello")

    engine = ScanEngine()
    scanner = DummyScanner()
    engine.register(scanner)

    result = engine.scan(tmp_path)
    assert len(result.findings) == 1
    assert result.findings[0].scanner == "dummy"
    assert result.summary.total_findings == 1
    assert result.summary.by_scanner["dummy"] == 1


def test_engine_filter_by_scanner(tmp_path):
    (tmp_path / "test.txt").write_text("hello")

    engine = ScanEngine()
    engine.register(DummyScanner())

    result = engine.scan(tmp_path, scanners=["dummy"])
    assert len(result.findings) == 1

    result = engine.scan(tmp_path, scanners=["other"])
    assert len(result.findings) == 0


def test_engine_filter_by_severity(tmp_path):
    (tmp_path / "test.txt").write_text("hello")

    engine = ScanEngine()
    engine.register(DummyScanner())

    result = engine.scan(tmp_path, min_severity=Severity.HIGH)
    assert len(result.findings) == 0  # DummyScanner returns INFO

    result = engine.scan(tmp_path, min_severity=Severity.INFO)
    assert len(result.findings) == 1
```

- [ ] **Step 6: Implement ScanEngine**

```python
# src/agent_code_guard/scanner/engine.py
import uuid
from datetime import datetime
from pathlib import Path

from agent_code_guard.models import Finding, ScanResult, ScanSummary, Severity
from agent_code_guard.scanner.base import BaseScanner


class ScanEngine:
    """Core scanning engine that dispatches to registered scanners."""

    def __init__(self):
        self._scanners: dict[str, BaseScanner] = {}

    def register(self, scanner: BaseScanner) -> None:
        """Register a scanner."""
        self._scanners[scanner.name] = scanner

    def scan(
        self,
        target_path: Path,
        scanners: list[str] | None = None,
        min_severity: Severity = Severity.INFO,
    ) -> ScanResult:
        """Run scans and return aggregated results."""
        start_time = datetime.now()
        target_path = Path(target_path).resolve()

        # Filter scanners
        active_scanners = self._scanners.values()
        if scanners:
            active_scanners = [
                s for s in active_scanners if s.name in scanners
            ]

        # Run all scanners
        all_findings: list[Finding] = []
        scanner_results: dict[str, list[Finding]] = {}

        for scanner in active_scanners:
            findings = scanner.scan(target_path)
            scanner_results[scanner.name] = findings
            all_findings.extend(findings)

        # Filter by severity
        severity_order = {
            Severity.CRITICAL: 0,
            Severity.HIGH: 1,
            Severity.MEDIUM: 2,
            Severity.LOW: 3,
            Severity.INFO: 4,
        }
        min_order = severity_order[min_severity]
        all_findings = [
            f for f in all_findings if severity_order[f.severity] <= min_order
        ]

        # Sort by severity
        all_findings.sort(key=lambda f: f.severity)

        end_time = datetime.now()

        # Build summary
        by_severity: dict[str, int] = {}
        by_scanner: dict[str, int] = {}
        for finding in all_findings:
            by_severity[finding.severity.value] = (
                by_severity.get(finding.severity.value, 0) + 1
            )
            by_scanner[finding.scanner] = (
                by_scanner.get(finding.scanner, 0) + 1
            )

        # Count total files scanned
        total_files = sum(
            1 for _ in target_path.rglob("*") if _.is_file()
        )

        summary = ScanSummary(
            total_files_scanned=total_files,
            total_findings=len(all_findings),
            by_severity=by_severity,
            by_scanner=by_scanner,
            scan_duration=(end_time - start_time).total_seconds(),
        )

        return ScanResult(
            scan_id=str(uuid.uuid4()),
            target_path=str(target_path),
            start_time=start_time,
            end_time=end_time,
            findings=all_findings,
            scanner_results=scanner_results,
            summary=summary,
        )
```

- [ ] **Step 7: Run all engine tests**

Run: `cd "e:/vibe coding/agent-code-guard" && pytest tests/test_engine.py -v`
Expected: All 4 tests PASS

- [ ] **Step 8: Commit**

```bash
git add src/agent_code_guard/scanner/ tests/test_engine.py
git commit -m "feat: add scanner base class and engine"
```

---

## Task 4: .env/Secret Leak Scanner

**Files:**
- Create: `src/agent_code_guard/scanner/env_scanner.py`
- Create: `tests/test_env_scanner.py`
- Create: `tests/fixtures/sample.env`
- Create: `rules/secrets.yaml`

- [ ] **Step 1: Create test fixture**

```ini
# tests/fixtures/sample.env
# Normal config
APP_NAME=my-app
PORT=3000

# Dangerous: hardcoded secrets
AWS_KEY=AKIAIOSFODNN7EXAMPLE
OPENAI_KEY=sk-proj-1234567890abcdef
GITHUB_TOKEN=ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx
SLACK_TOKEN=xoxb-1234567890-1234567890123-abc

# Should not trigger
DATABASE_URL=${POSTGRES_URL}
API_KEY=${API_KEY}
```

- [ ] **Step 2: Create secrets rules**

```yaml
# rules/secrets.yaml
rules:
  - id: SECRET-001
    name: AWS Access Key
    pattern: 'AKIA[0-9A-Z]{16}'
    severity: critical
    description: "AWS Access Key ID detected"
    recommendation: "Use AWS IAM roles or environment variables"

  - id: SECRET-002
    name: OpenAI API Key
    pattern: 'sk-proj-[A-Za-z0-9]{20,}'
    severity: critical
    description: "OpenAI API key detected"
    recommendation: "Use environment variables for API keys"

  - id: SECRET-003
    name: GitHub Token
    pattern: 'ghp_[A-Za-z0-9]{36}'
    severity: critical
    description: "GitHub Personal Access Token detected"
    recommendation: "Use GitHub secrets or environment variables"

  - id: SECRET-004
    name: Slack Token
    pattern: 'xoxb-[0-9]+-[0-9]+-[A-Za-z0-9]+'
    severity: high
    description: "Slack Bot Token detected"
    recommendation: "Use environment variables for tokens"

  - id: SECRET-005
    name: Generic Secret
    pattern: '(?i)(api[_-]?key|secret|token|password)\s*=\s*[A-Za-z0-9+/=]{20,}'
    severity: medium
    description: "Possible hardcoded secret detected"
    recommendation: "Move sensitive values to environment variables"
```

- [ ] **Step 3: Write failing test for env scanner**

```python
# tests/test_env_scanner.py
from pathlib import Path
from agent_code_guard.scanner.env_scanner import EnvScanner


def test_env_scanner_finds_secrets_in_env_file():
    scanner = EnvScanner(rules_path=Path("rules/secrets.yaml"))
    findings = scanner.scan(Path("tests/fixtures"))

    assert len(findings) > 0

    # Check AWS key found
    aws_findings = [f for f in findings if f.rule_id == "SECRET-001"]
    assert len(aws_findings) == 1
    assert aws_findings[0].severity.value == "critical"

    # Check OpenAI key found
    openai_findings = [f for f in findings if f.rule_id == "SECRET-002"]
    assert len(openai_findings) == 1


def test_env_scanner_skips_env_references():
    scanner = EnvScanner(rules_path=Path("rules/secrets.yaml"))
    findings = scanner.scan(Path("tests/fixtures"))

    # Should not flag ${VAR} references
    env_refs = [
        f for f in findings
        if "POSTGRES_URL" in f.code_snippet or "API_KEY" in f.code_snippet
    ]
    assert len(env_refs) == 0


def test_env_scanner_returns_empty_for_clean_dir(tmp_path):
    (tmp_path / "config.txt").write_text("PORT=3000")

    scanner = EnvScanner(rules_path=Path("rules/secrets.yaml"))
    findings = scanner.scan(tmp_path)
    assert len(findings) == 0
```

- [ ] **Step 4: Run test to verify it fails**

Run: `cd "e:/vibe coding/agent-code-guard" && pytest tests/test_env_scanner.py -v`
Expected: FAIL with "cannot import name 'EnvScanner'"

- [ ] **Step 5: Implement EnvScanner**

```python
# src/agent_code_guard/scanner/env_scanner.py
import re
from pathlib import Path

import yaml

from agent_code_guard.models import Finding, Severity
from agent_code_guard.scanner.base import BaseScanner


class EnvScanner(BaseScanner):
    """Scans for exposed secrets in .env files and code."""

    def __init__(self, rules_path: Path | None = None):
        if rules_path is None:
            rules_path = Path(__file__).parent.parent.parent.parent / "rules" / "secrets.yaml"
        self.rules = self._load_rules(rules_path)

    @property
    def name(self) -> str:
        return "env"

    def _load_rules(self, rules_path: Path) -> list[dict]:
        with open(rules_path) as f:
            data = yaml.safe_load(f)
        return data.get("rules", [])

    def scan(self, target_path: Path) -> list[Finding]:
        findings = []

        # Scan .env files
        for env_file in target_path.rglob(".env*"):
            if env_file.is_file():
                findings.extend(self._scan_file(env_file))

        # Scan code files for hardcoded secrets
        code_extensions = {".py", ".js", ".ts", ".jsx", ".tsx", ".yaml", ".yml", ".json"}
        for code_file in target_path.rglob("*"):
            if code_file.is_file() and code_file.suffix in code_extensions:
                if not code_file.name.startswith(".env"):
                    findings.extend(self._scan_file(code_file))

        return findings

    def _scan_file(self, file_path: Path) -> list[Finding]:
        findings = []
        try:
            content = file_path.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            return findings

        for line_num, line in enumerate(content.splitlines(), 1):
            # Skip comments
            if line.strip().startswith("#"):
                continue

            # Skip env variable references like ${VAR}
            if re.search(r'\$\{[A-Z_]+\}', line):
                continue

            for rule in self.rules:
                pattern = rule["pattern"]
                if re.search(pattern, line):
                    findings.append(
                        Finding(
                            id=f"{rule['id']}-{file_path.name}-{line_num}",
                            scanner=self.name,
                            severity=Severity(rule["severity"]),
                            title=rule["name"],
                            description=rule["description"],
                            file_path=str(file_path),
                            line_number=line_num,
                            code_snippet=line.strip(),
                            recommendation=rule["recommendation"],
                            llm_analysis=None,
                            confidence=0.9,
                            rule_id=rule["id"],
                        )
                    )

        return findings
```

- [ ] **Step 6: Run tests to verify they pass**

Run: `cd "e:/vibe coding/agent-code-guard" && pytest tests/test_env_scanner.py -v`
Expected: All 3 tests PASS

- [ ] **Step 7: Commit**

```bash
git add src/agent_code_guard/scanner/env_scanner.py tests/test_env_scanner.py rules/secrets.yaml tests/fixtures/sample.env
git commit -m "feat: add .env/secret leak scanner"
```

---

## Task 5: MCP Config Scanner

**Files:**
- Create: `src/agent_code_guard/scanner/mcp_scanner.py`
- Create: `tests/test_mcp_scanner.py`
- Create: `tests/fixtures/sample_mcp.json`
- Create: `rules/mcp.yaml`

- [ ] **Step 1: Create test fixture**

```json
{
  "mcpServers": {
    "github": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-github"],
      "env": {
        "GITHUB_TOKEN": "ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
      }
    },
    "safe-server": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-filesystem"],
      "env": {
        "ROOT_DIR": "/home/user/documents"
      }
    }
  }
}
```

- [ ] **Step 2: Create MCP rules**

```yaml
# rules/mcp.yaml
rules:
  - id: MCP-001
    name: Hardcoded Secret in MCP Config
    description: "MCP configuration contains hardcoded secret instead of environment variable reference"
    severity: critical
    recommendation: "Use environment variable reference (e.g., $GITHUB_TOKEN) instead of hardcoded value"

  - id: MCP-002
    name: Sensitive Command Argument
    description: "MCP server command contains sensitive information in arguments"
    severity: high
    recommendation: "Move sensitive values to environment variables"
```

- [ ] **Step 3: Write failing test for MCP scanner**

```python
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
```

- [ ] **Step 4: Run test to verify it fails**

Run: `cd "e:/vibe coding/agent-code-guard" && pytest tests/test_mcp_scanner.py -v`
Expected: FAIL with "cannot import name 'McpScanner'"

- [ ] **Step 5: Implement McpScanner**

```python
# src/agent_code_guard/scanner/mcp_scanner.py
import json
import re
from pathlib import Path

import yaml

from agent_code_guard.models import Finding, Severity
from agent_code_guard.scanner.base import BaseScanner


class McpScanner(BaseScanner):
    """Scans MCP configuration files for hardcoded secrets."""

    MCP_FILES = [".mcp.json", "mcp_config.json", "claude_desktop_config.json"]
    SECRET_PATTERN = re.compile(
        r'(ghp_[A-Za-z0-9]{36}|sk-[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|xoxb-[0-9]+-[0-9]+-[A-Za-z0-9]+)'
    )

    def __init__(self, rules_path: Path | None = None):
        if rules_path is None:
            rules_path = Path(__file__).parent.parent.parent.parent / "rules" / "mcp.yaml"
        self.rules = self._load_rules(rules_path)

    @property
    def name(self) -> str:
        return "mcp"

    def _load_rules(self, rules_path: Path) -> list[dict]:
        with open(rules_path) as f:
            data = yaml.safe_load(f)
        return data.get("rules", [])

    def scan(self, target_path: Path) -> list[Finding]:
        findings = []

        for mcp_file in self.MCP_FILES:
            for config_path in target_path.rglob(mcp_file):
                if config_path.is_file():
                    findings.extend(self._scan_config(config_path))

        return findings

    def _scan_config(self, config_path: Path) -> list[Finding]:
        findings = []
        try:
            content = config_path.read_text(encoding="utf-8")
            config = json.loads(content)
        except Exception:
            return findings

        if "mcpServers" not in config:
            return findings

        for server_name, server_config in config["mcpServers"].items():
            if "env" not in server_config:
                continue

            for env_key, env_value in server_config["env"].items():
                if not isinstance(env_value, str):
                    continue

                # Check if value looks like a secret (not an env var reference)
                if env_value.startswith("$") or env_value.startswith("${"):
                    continue

                if self.SECRET_PATTERN.search(env_value):
                    findings.append(
                        Finding(
                            id=f"MCP-{config_path.name}-{server_name}-{env_key}",
                            scanner=self.name,
                            severity=Severity(self.rules[0]["severity"]),
                            title=self.rules[0]["name"],
                            description=self.rules[0]["description"],
                            file_path=str(config_path),
                            line_number=0,
                            code_snippet=f'{env_key}="{env_value}"',
                            recommendation=self.rules[0]["recommendation"],
                            llm_analysis=None,
                            confidence=0.95,
                            rule_id=self.rules[0]["id"],
                        )
                    )

        return findings
```

- [ ] **Step 6: Run tests to verify they pass**

Run: `cd "e:/vibe coding/agent-code-guard" && pytest tests/test_mcp_scanner.py -v`
Expected: All 2 tests PASS

- [ ] **Step 7: Commit**

```bash
git add src/agent_code_guard/scanner/mcp_scanner.py tests/test_mcp_scanner.py rules/mcp.yaml tests/fixtures/sample_mcp.json
git commit -m "feat: add MCP config scanner"
```

---

## Task 6: GitHub Actions Scanner

**Files:**
- Create: `src/agent_code_guard/scanner/github_scanner.py`
- Create: `tests/test_github_scanner.py`
- Create: `tests/fixtures/sample_workflow.yml`
- Create: `rules/github.yaml`

- [ ] **Step 1: Create test fixture**

```yaml
# tests/fixtures/sample_workflow.yml
name: Dangerous Workflow
on:
  pull_request_target:

permissions: write-all

jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: some-org/some-action@main
      - run: echo "deploying"
```

- [ ] **Step 2: Create GitHub Actions rules**

```yaml
# rules/github.yaml
rules:
  - id: GH-001
    name: Excessive Permissions
    description: "Workflow uses 'write-all' permissions instead of specific permissions"
    severity: high
    recommendation: "Specify only the permissions needed (e.g., permissions: contents: read)"

  - id: GH-002
    name: Pull Request Target Trigger
    description: "Workflow uses 'pull_request_target' which can be exploited by malicious PRs"
    severity: critical
    recommendation: "Use 'pull_request' instead, or ensure the workflow doesn't check out PR code"

  - id: GH-003
    name: Unpinned Action Version
    description: "Third-party action is not pinned to a specific version"
    severity: medium
    recommendation: "Pin action to a specific SHA (e.g., actions/checkout@abc123)"
```

- [ ] **Step 3: Write failing test for GitHub Actions scanner**

```python
# tests/test_github_scanner.py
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
```

- [ ] **Step 4: Run test to verify it fails**

Run: `cd "e:/vibe coding/agent-code-guard" && pytest tests/test_github_scanner.py -v`
Expected: FAIL with "cannot import name 'GitHubScanner'"

- [ ] **Step 5: Implement GitHubScanner**

```python
# src/agent_code_guard/scanner/github_scanner.py
import re
from pathlib import Path

import yaml

from agent_code_guard.models import Finding, Severity
from agent_code_guard.scanner.base import BaseScanner


class GitHubScanner(BaseScanner):
    """Scans GitHub Actions workflows for security issues."""

    def __init__(self, rules_path: Path | None = None):
        if rules_path is None:
            rules_path = Path(__file__).parent.parent.parent.parent / "rules" / "github.yaml"
        self.rules = self._load_rules(rules_path)

    @property
    def name(self) -> str:
        return "github"

    def _load_rules(self, rules_path: Path) -> dict[str, dict]:
        with open(rules_path) as f:
            data = yaml.safe_load(f)
        return {rule["id"]: rule for rule in data.get("rules", [])}

    def scan(self, target_path: Path) -> list[Finding]:
        findings = []

        for workflow_file in target_path.rglob(".github/workflows/*.yml"):
            if workflow_file.is_file():
                findings.extend(self._scan_workflow(workflow_file))

        for workflow_file in target_path.rglob(".github/workflows/*.yaml"):
            if workflow_file.is_file():
                findings.extend(self._scan_workflow(workflow_file))

        return findings

    def _scan_workflow(self, workflow_path: Path) -> list[Finding]:
        findings = []
        try:
            content = workflow_path.read_text(encoding="utf-8")
        except Exception:
            return findings

        lines = content.splitlines()

        # Check for write-all permissions
        if re.search(r'permissions:\s*write-all', content):
            for i, line in enumerate(lines, 1):
                if "write-all" in line:
                    rule = self.rules["GH-001"]
                    findings.append(
                        Finding(
                            id=f"GH-001-{workflow_path.name}",
                            scanner=self.name,
                            severity=Severity(rule["severity"]),
                            title=rule["name"],
                            description=rule["description"],
                            file_path=str(workflow_path),
                            line_number=i,
                            code_snippet=line.strip(),
                            recommendation=rule["recommendation"],
                            llm_analysis=None,
                            confidence=0.95,
                            rule_id="GH-001",
                        )
                    )
                    break

        # Check for pull_request_target
        for i, line in enumerate(lines, 1):
            if re.search(r'pull_request_target', line):
                rule = self.rules["GH-002"]
                findings.append(
                    Finding(
                        id=f"GH-002-{workflow_path.name}",
                        scanner=self.name,
                        severity=Severity(rule["severity"]),
                        title=rule["name"],
                        description=rule["description"],
                        file_path=str(workflow_path),
                        line_number=i,
                        code_snippet=line.strip(),
                        recommendation=rule["recommendation"],
                        llm_analysis=None,
                        confidence=0.95,
                        rule_id="GH-002",
                    )
                )
                break

        # Check for unpinned third-party actions
        action_pattern = re.compile(r'uses:\s+([^@]+)@(.+)')
        for i, line in enumerate(lines, 1):
            match = action_pattern.search(line)
            if match:
                action_name = match.group(1)
                version = match.group(2)

                # Skip official GitHub actions (they're trusted)
                if action_name.startswith("actions/"):
                    continue

                # Check if pinned to SHA (40 char hex)
                if not re.match(r'^[a-f0-9]{40}$', version):
                    rule = self.rules["GH-003"]
                    findings.append(
                        Finding(
                            id=f"GH-003-{workflow_path.name}-{i}",
                            scanner=self.name,
                            severity=Severity(rule["severity"]),
                            title=rule["name"],
                            description=f"{rule['description']}: {action_name}@{version}",
                            file_path=str(workflow_path),
                            line_number=i,
                            code_snippet=line.strip(),
                            recommendation=rule["recommendation"],
                            llm_analysis=None,
                            confidence=0.9,
                            rule_id="GH-003",
                        )
                    )

        return findings
```

- [ ] **Step 6: Run tests to verify they pass**

Run: `cd "e:/vibe coding/agent-code-guard" && pytest tests/test_github_scanner.py -v`
Expected: All 4 tests PASS

- [ ] **Step 7: Commit**

```bash
git add src/agent_code_guard/scanner/github_scanner.py tests/test_github_scanner.py rules/github.yaml tests/fixtures/sample_workflow.yml
git commit -m "feat: add GitHub Actions scanner"
```

---

## Task 7: Code Vulnerability Scanner

**Files:**
- Create: `src/agent_code_guard/scanner/code_scanner.py`
- Create: `tests/test_code_scanner.py`
- Create: `tests/fixtures/sample_code.py`
- Create: `rules/code.yaml`

- [ ] **Step 1: Create test fixture**

```python
# tests/fixtures/sample_code.py
import os
import subprocess
from flask import Flask, request

app = Flask(__name__)

# SQL Injection - dangerous
@app.route("/user")
def get_user():
    user_id = request.args.get("id")
    query = f"SELECT * FROM users WHERE id = {user_id}"
    return execute_query(query)

# SQL Injection - safe (parameterized)
@app.route("/user_safe")
def get_user_safe():
    user_id = request.args.get("id")
    return execute_query("SELECT * FROM users WHERE id = %s", (user_id,))

# Command Injection - dangerous
@app.route("/ping")
def ping():
    host = request.args.get("host")
    os.system(f"ping -c 1 {host}")
    return "done"

# XSS - dangerous
@app.route("/render")
def render():
    name = request.args.get("name")
    return f"<div innerHTML={name}></div>"

# Hardcoded credentials
ADMIN_PASSWORD = "super_secret_password_123"
DEBUG_ENDPOINT = "/debug/secret"
```

- [ ] **Step 2: Create code vulnerability rules**

```yaml
# rules/code.yaml
rules:
  - id: CODE-001
    name: SQL Injection
    description: "Possible SQL injection via string formatting"
    severity: critical
    recommendation: "Use parameterized queries instead of string formatting"

  - id: CODE-002
    name: Command Injection
    description: "Possible command injection via os.system or subprocess with shell=True"
    severity: critical
    recommendation: "Use subprocess.run with shell=False and pass arguments as list"

  - id: CODE-003
    name: XSS Vulnerability
    description: "Possible XSS vulnerability via innerHTML or unescaped output"
    severity: high
    recommendation: "Use proper HTML escaping or template engine auto-escaping"

  - id: CODE-004
    name: Hardcoded Credentials
    description: "Hardcoded password or credentials detected"
    severity: high
    recommendation: "Use environment variables or a secrets manager"
```

- [ ] **Step 3: Write failing test for code scanner**

```python
# tests/test_code_scanner.py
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
```

- [ ] **Step 4: Run test to verify it fails**

Run: `cd "e:/vibe coding/agent-code-guard" && pytest tests/test_code_scanner.py -v`
Expected: FAIL with "cannot import name 'CodeScanner'"

- [ ] **Step 5: Implement CodeScanner**

```python
# src/agent_code_guard/scanner/code_scanner.py
import ast
import re
from pathlib import Path

import yaml

from agent_code_guard.models import Finding, Severity
from agent_code_guard.scanner.base import BaseScanner


class CodeScanner(BaseScanner):
    """Scans Python code for security vulnerabilities using AST analysis."""

    SQL_INJECTION_PATTERNS = [
        re.compile(r'f["\'].*SELECT.*FROM.*{'),
        re.compile(r'f["\'].*INSERT.*INTO.*{'),
        re.compile(r'f["\'].*UPDATE.*SET.*{'),
        re.compile(r'f["\'].*DELETE.*FROM.*{'),
        re.compile(r'["\'].*SELECT.*["\'].*\+.*'),
    ]

    CMD_INJECTION_PATTERNS = [
        re.compile(r'os\.system\(.*f["\']'),
        re.compile(r'os\.system\(.*\+'),
        re.compile(r'subprocess\.call\(.*shell\s*=\s*True'),
        re.compile(r'subprocess\.run\(.*shell\s*=\s*True'),
    ]

    XSS_PATTERNS = [
        re.compile(r'innerHTML'),
        re.compile(r'dangerouslySetInnerHTML'),
    ]

    HARDCODED_CRED_PATTERNS = [
        re.compile(r'(?i)(password|passwd|pwd)\s*=\s*["\'][^"\']{8,}["\']'),
        re.compile(r'(?i)(secret|token)\s*=\s*["\'][^"\']{16,}["\']'),
    ]

    def __init__(self, rules_path: Path | None = None):
        if rules_path is None:
            rules_path = Path(__file__).parent.parent.parent.parent / "rules" / "code.yaml"
        self.rules = self._load_rules(rules_path)

    @property
    def name(self) -> str:
        return "code"

    def _load_rules(self, rules_path: Path) -> dict[str, dict]:
        with open(rules_path) as f:
            data = yaml.safe_load(f)
        return {rule["id"]: rule for rule in data.get("rules", [])}

    def scan(self, target_path: Path) -> list[Finding]:
        findings = []

        for py_file in target_path.rglob("*.py"):
            if py_file.is_file():
                findings.extend(self._scan_python_file(py_file))

        return findings

    def _scan_python_file(self, file_path: Path) -> list[Finding]:
        findings = []
        try:
            content = file_path.read_text(encoding="utf-8", errors="ignore")
            lines = content.splitlines()
        except Exception:
            return findings

        # Regex-based scanning
        for i, line in enumerate(lines, 1):
            # SQL injection
            for pattern in self.SQL_INJECTION_PATTERNS:
                if pattern.search(line):
                    rule = self.rules["CODE-001"]
                    findings.append(
                        Finding(
                            id=f"CODE-001-{file_path.name}-{i}",
                            scanner=self.name,
                            severity=Severity(rule["severity"]),
                            title=rule["name"],
                            description=rule["description"],
                            file_path=str(file_path),
                            line_number=i,
                            code_snippet=line.strip(),
                            recommendation=rule["recommendation"],
                            llm_analysis=None,
                            confidence=0.85,
                            rule_id="CODE-001",
                        )
                    )
                    break

            # Command injection
            for pattern in self.CMD_INJECTION_PATTERNS:
                if pattern.search(line):
                    rule = self.rules["CODE-002"]
                    findings.append(
                        Finding(
                            id=f"CODE-002-{file_path.name}-{i}",
                            scanner=self.name,
                            severity=Severity(rule["severity"]),
                            title=rule["name"],
                            description=rule["description"],
                            file_path=str(file_path),
                            line_number=i,
                            code_snippet=line.strip(),
                            recommendation=rule["recommendation"],
                            llm_analysis=None,
                            confidence=0.85,
                            rule_id="CODE-002",
                        )
                    )
                    break

            # XSS
            for pattern in self.XSS_PATTERNS:
                if pattern.search(line):
                    rule = self.rules["CODE-003"]
                    findings.append(
                        Finding(
                            id=f"CODE-003-{file_path.name}-{i}",
                            scanner=self.name,
                            severity=Severity(rule["severity"]),
                            title=rule["name"],
                            description=rule["description"],
                            file_path=str(file_path),
                            line_number=i,
                            code_snippet=line.strip(),
                            recommendation=rule["recommendation"],
                            llm_analysis=None,
                            confidence=0.8,
                            rule_id="CODE-003",
                        )
                    )
                    break

            # Hardcoded credentials
            for pattern in self.HARDCODED_CRED_PATTERNS:
                if pattern.search(line):
                    rule = self.rules["CODE-004"]
                    findings.append(
                        Finding(
                            id=f"CODE-004-{file_path.name}-{i}",
                            scanner=self.name,
                            severity=Severity(rule["severity"]),
                            title=rule["name"],
                            description=rule["description"],
                            file_path=str(file_path),
                            line_number=i,
                            code_snippet=line.strip(),
                            recommendation=rule["recommendation"],
                            llm_analysis=None,
                            confidence=0.9,
                            rule_id="CODE-004",
                        )
                    )
                    break

        return findings
```

- [ ] **Step 6: Run tests to verify they pass**

Run: `cd "e:/vibe coding/agent-code-guard" && pytest tests/test_code_scanner.py -v`
Expected: All 4 tests PASS

- [ ] **Step 7: Commit**

```bash
git add src/agent_code_guard/scanner/code_scanner.py tests/test_code_scanner.py rules/code.yaml tests/fixtures/sample_code.py
git commit -m "feat: add code vulnerability scanner (SQL injection, XSS, command injection)"
```

---

## Task 8: HTML Report Generator

**Files:**
- Create: `src/agent_code_guard/report/__init__.py`
- Create: `src/agent_code_guard/report/generator.py`
- Create: `src/agent_code_guard/report/templates/report.html`
- Create: `tests/test_report.py`

- [ ] **Step 1: Create report package init**

```python
# src/agent_code_guard/report/__init__.py
from .generator import ReportGenerator

__all__ = ["ReportGenerator"]
```

- [ ] **Step 2: Write failing test for report generator**

```python
# tests/test_report.py
from datetime import datetime
from pathlib import Path

from agent_code_guard.models import (
    Finding,
    ScanResult,
    ScanSummary,
    Severity,
)
from agent_code_guard.report.generator import ReportGenerator


def _make_scan_result() -> ScanResult:
    findings = [
        Finding(
            id="SEC-001",
            scanner="env",
            severity=Severity.CRITICAL,
            title="Exposed AWS Key",
            description="AWS Access Key found in .env",
            file_path=".env",
            line_number=3,
            code_snippet="AWS_KEY=AKIAIOSFODNN7EXAMPLE",
            recommendation="Use IAM roles",
            llm_analysis=None,
            confidence=0.95,
            rule_id="SECRET-001",
        ),
        Finding(
            id="SEC-002",
            scanner="code",
            severity=Severity.HIGH,
            title="SQL Injection",
            description="Possible SQL injection via f-string",
            file_path="app.py",
            line_number=10,
            code_snippet='query = f"SELECT * FROM users WHERE id = {user_id}"',
            recommendation="Use parameterized queries",
            llm_analysis="Confirmed: f-string directly embeds user input into SQL query.",
            confidence=0.9,
            rule_id="CODE-001",
        ),
    ]
    summary = ScanSummary(
        total_files_scanned=25,
        total_findings=2,
        by_severity={"critical": 1, "high": 1},
        by_scanner={"env": 1, "code": 1},
        scan_duration=2.5,
    )
    return ScanResult(
        scan_id="scan-001",
        target_path="/home/user/my-project",
        start_time=datetime(2026, 5, 20, 10, 0, 0),
        end_time=datetime(2026, 5, 20, 10, 0, 5),
        findings=findings,
        scanner_results={"env": [findings[0]], "code": [findings[1]]},
        summary=summary,
    )


def test_report_generator_creates_html_file(tmp_path):
    result = _make_scan_result()
    output_path = tmp_path / "report.html"

    generator = ReportGenerator()
    generator.generate(result, output_path)

    assert output_path.exists()
    content = output_path.read_text()
    assert "Exposed AWS Key" in content
    assert "SQL Injection" in content


def test_report_contains_summary_stats(tmp_path):
    result = _make_scan_result()
    output_path = tmp_path / "report.html"

    generator = ReportGenerator()
    generator.generate(result, output_path)

    content = output_path.read_text()
    assert "25" in content  # files scanned
    assert "2" in content   # total findings
    assert "critical" in content.lower()


def test_report_contains_llm_analysis(tmp_path):
    result = _make_scan_result()
    output_path = tmp_path / "report.html"

    generator = ReportGenerator()
    generator.generate(result, output_path)

    content = output_path.read_text()
    assert "Confirmed" in content  # LLM analysis text
```

- [ ] **Step 3: Run test to verify it fails**

Run: `cd "e:/vibe coding/agent-code-guard" && pytest tests/test_report.py -v`
Expected: FAIL with "cannot import name 'ReportGenerator'"

- [ ] **Step 4: Create HTML template**

```html
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Security Scan Report</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body {
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
            background: #1e1e1e;
            color: #d4d4d4;
            line-height: 1.6;
        }
        .container { max-width: 1200px; margin: 0 auto; padding: 20px; }

        /* Header */
        .header {
            background: #252526;
            border-bottom: 1px solid #3c3c3c;
            padding: 20px;
            margin-bottom: 20px;
        }
        .header h1 { color: #569cd6; font-size: 24px; }
        .header .meta { color: #808080; font-size: 14px; margin-top: 8px; }

        /* Stats Grid */
        .stats-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 16px;
            margin-bottom: 24px;
        }
        .stat-card {
            background: #252526;
            border: 1px solid #3c3c3c;
            border-radius: 8px;
            padding: 16px;
        }
        .stat-card .label { color: #808080; font-size: 12px; text-transform: uppercase; }
        .stat-card .value { color: #d4d4d4; font-size: 28px; font-weight: bold; }

        /* Severity Colors */
        .severity-critical { color: #f44747; border-left: 4px solid #f44747; }
        .severity-high { color: #ff8c00; border-left: 4px solid #ff8c00; }
        .severity-medium { color: #e5c07b; border-left: 4px solid #e5c07b; }
        .severity-low { color: #569cd6; border-left: 4px solid #569cd6; }
        .severity-info { color: #808080; border-left: 4px solid #808080; }

        /* Findings List */
        .findings-list { margin-top: 24px; }
        .finding-card {
            background: #252526;
            border: 1px solid #3c3c3c;
            border-radius: 8px;
            margin-bottom: 12px;
            overflow: hidden;
        }
        .finding-header {
            padding: 16px;
            cursor: pointer;
            display: flex;
            align-items: center;
            gap: 12px;
        }
        .finding-header:hover { background: #2d2d2d; }
        .finding-title { flex: 1; }
        .finding-title h3 { font-size: 16px; }
        .finding-title .file-path { color: #808080; font-size: 13px; }
        .severity-badge {
            padding: 4px 8px;
            border-radius: 4px;
            font-size: 12px;
            font-weight: bold;
            text-transform: uppercase;
        }
        .badge-critical { background: #f4474722; color: #f44747; }
        .badge-high { background: #ff8c0022; color: #ff8c00; }
        .badge-medium { background: #e5c07b22; color: #e5c07b; }
        .badge-low { background: #569cd622; color: #569cd6; }
        .badge-info { background: #80808022; color: #808080; }

        .finding-details {
            padding: 0 16px 16px;
            display: none;
        }
        .finding-details.open { display: block; }
        .code-block {
            background: #1e1e1e;
            border: 1px solid #3c3c3c;
            border-radius: 4px;
            padding: 12px;
            font-family: 'Fira Code', 'Consolas', monospace;
            font-size: 13px;
            overflow-x: auto;
            margin: 8px 0;
        }
        .recommendation {
            background: #2d2d2d;
            border-left: 3px solid #569cd6;
            padding: 12px;
            margin: 8px 0;
            border-radius: 0 4px 4px 0;
        }
        .llm-analysis {
            background: #2d2d2d;
            border-left: 3px solid #c586c0;
            padding: 12px;
            margin: 8px 0;
            border-radius: 0 4px 4px 0;
        }
        .llm-analysis::before { content: "LLM Analysis: "; font-weight: bold; color: #c586c0; }

        /* Filters */
        .filters {
            display: flex;
            gap: 8px;
            margin-bottom: 16px;
            flex-wrap: wrap;
        }
        .filter-btn {
            background: #252526;
            border: 1px solid #3c3c3c;
            color: #d4d4d4;
            padding: 6px 12px;
            border-radius: 4px;
            cursor: pointer;
            font-size: 13px;
        }
        .filter-btn.active { background: #007acc; border-color: #007acc; }
        .filter-btn:hover { background: #2d2d2d; }
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>Security Scan Report</h1>
            <div class="meta">
                Target: {{ result.target_path }} |
                Scanned: {{ result.start_time.strftime('%Y-%m-%d %H:%M:%S') }} |
                Duration: {{ "%.1f"|format(result.summary.scan_duration) }}s
            </div>
        </div>

        <div class="stats-grid">
            <div class="stat-card">
                <div class="label">Files Scanned</div>
                <div class="value">{{ result.summary.total_files_scanned }}</div>
            </div>
            <div class="stat-card">
                <div class="label">Total Findings</div>
                <div class="value">{{ result.summary.total_findings }}</div>
            </div>
            {% for severity, count in result.summary.by_severity.items() %}
            <div class="stat-card severity-{{ severity }}">
                <div class="label">{{ severity }}</div>
                <div class="value">{{ count }}</div>
            </div>
            {% endfor %}
        </div>

        <div class="filters">
            <button class="filter-btn active" data-filter="all">All</button>
            {% for severity in ['critical', 'high', 'medium', 'low', 'info'] %}
            <button class="filter-btn" data-filter="{{ severity }}">{{ severity }}</button>
            {% endfor %}
        </div>

        <div class="findings-list">
            {% for finding in result.findings %}
            <div class="finding-card severity-{{ finding.severity.value }}" data-severity="{{ finding.severity.value }}">
                <div class="finding-header" onclick="this.nextElementSibling.classList.toggle('open')">
                    <span class="severity-badge badge-{{ finding.severity.value }}">{{ finding.severity.value }}</span>
                    <div class="finding-title">
                        <h3>{{ finding.title }}</h3>
                        <div class="file-path">{{ finding.file_path }}:{{ finding.line_number }}</div>
                    </div>
                </div>
                <div class="finding-details">
                    <p>{{ finding.description }}</p>
                    <div class="code-block">{{ finding.code_snippet }}</div>
                    <div class="recommendation">{{ finding.recommendation }}</div>
                    {% if finding.llm_analysis %}
                    <div class="llm-analysis">{{ finding.llm_analysis }}</div>
                    {% endif %}
                </div>
            </div>
            {% endfor %}
        </div>
    </div>

    <script>
        document.querySelectorAll('.filter-btn').forEach(btn => {
            btn.addEventListener('click', () => {
                document.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
                btn.classList.add('active');

                const filter = btn.dataset.filter;
                document.querySelectorAll('.finding-card').forEach(card => {
                    if (filter === 'all' || card.dataset.severity === filter) {
                        card.style.display = '';
                    } else {
                        card.style.display = 'none';
                    }
                });
            });
        });
    </script>
</body>
</html>
```

- [ ] **Step 5: Implement ReportGenerator**

```python
# src/agent_code_guard/report/generator.py
from pathlib import Path

from jinja2 import Environment, FileSystemLoader

from agent_code_guard.models import ScanResult


class ReportGenerator:
    """Generates HTML security scan reports."""

    def __init__(self, template_dir: Path | None = None):
        if template_dir is None:
            template_dir = Path(__file__).parent / "templates"
        self.env = Environment(loader=FileSystemLoader(str(template_dir)))

    def generate(self, result: ScanResult, output_path: Path) -> None:
        """Generate HTML report from scan result."""
        template = self.env.get_template("report.html")
        html = template.render(result=result)

        output_path = Path(output_path)
        output_path.write_text(html, encoding="utf-8")
```

- [ ] **Step 6: Run tests to verify they pass**

Run: `cd "e:/vibe coding/agent-code-guard" && pytest tests/test_report.py -v`
Expected: All 3 tests PASS

- [ ] **Step 7: Commit**

```bash
git add src/agent_code_guard/report/ tests/test_report.py
git commit -m "feat: add HTML report generator with VS Code-like dark theme"
```

---

## Task 9: CLI Entry Point

**Files:**
- Create: `src/agent_code_guard/cli.py`
- Create: `tests/test_cli.py`

- [ ] **Step 1: Write failing test for CLI**

```python
# tests/test_cli.py
from click.testing import CliRunner
from agent_code_guard.cli import main


def test_cli_scan_command():
    runner = CliRunner()
    result = runner.invoke(main, ["scan", "tests/fixtures"])

    assert result.exit_code == 0
    assert "Security Scan Report" in result.output or "Findings" in result.output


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
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd "e:/vibe coding/agent-code-guard" && pytest tests/test_cli.py -v`
Expected: FAIL with "cannot import name 'main'"

- [ ] **Step 3: Implement CLI**

```python
# src/agent_code_guard/cli.py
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
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `cd "e:/vibe coding/agent-code-guard" && pytest tests/test_cli.py -v`
Expected: All 5 tests PASS

- [ ] **Step 5: Commit**

```bash
git add src/agent_code_guard/cli.py tests/test_cli.py
git commit -m "feat: add CLI entry point with scan command"
```

---

## Task 10: LLM Integration Layer

**Files:**
- Create: `src/agent_code_guard/llm/__init__.py`
- Create: `src/agent_code_guard/llm/provider.py`
- Create: `src/agent_code_guard/llm/claude.py`
- Create: `src/agent_code_guard/llm/openai.py`
- Create: `src/agent_code_guard/llm/ollama.py`
- Create: `tests/test_llm.py`

- [ ] **Step 1: Create LLM package init**

```python
# src/agent_code_guard/llm/__init__.py
from .provider import LLMProvider
from .claude import ClaudeProvider
from .openai import OpenAIProvider
from .ollama import OllamaProvider

__all__ = ["LLMProvider", "ClaudeProvider", "OpenAIProvider", "OllamaProvider"]
```

- [ ] **Step 2: Write failing test for LLM provider interface**

```python
# tests/test_llm.py
import pytest
from agent_code_guard.models import Finding, Severity
from agent_code_guard.llm.provider import LLMProvider
from agent_code_guard.llm.claude import ClaudeProvider
from agent_code_guard.llm.openai import OpenAIProvider
from agent_code_guard.llm.ollama import OllamaProvider


def test_llm_provider_is_abstract():
    with pytest.raises(TypeError):
        LLMProvider()


def test_claude_provider_creation():
    provider = ClaudeProvider(api_key="test-key")
    assert provider.model == "claude-sonnet-4-20250514"


def test_openai_provider_creation():
    provider = OpenAIProvider(api_key="test-key")
    assert provider.model == "gpt-4"


def test_ollama_provider_creation():
    provider = OllamaProvider(base_url="http://localhost:11434")
    assert provider.base_url == "http://localhost:11434"
```

- [ ] **Step 3: Run test to verify it fails**

Run: `cd "e:/vibe coding/agent-code-guard" && pytest tests/test_llm.py -v`
Expected: FAIL with "cannot import name 'LLMProvider'"

- [ ] **Step 4: Implement LLM provider interface**

```python
# src/agent_code_guard/llm/provider.py
from abc import ABC, abstractmethod

from agent_code_guard.models import Finding


class LLMProvider(ABC):
    """Abstract base class for LLM providers."""

    @abstractmethod
    async def analyze(self, finding: Finding, context: str) -> str:
        """
        Analyze a security finding and return detailed analysis.

        Args:
            finding: The security finding to analyze
            context: Additional context (e.g., surrounding code)

        Returns:
            Detailed analysis including:
            - Whether this is a true positive
            - Risk assessment
            - Specific fix recommendations
        """
        pass

    @abstractmethod
    async def is_available(self) -> bool:
        """Check if the LLM provider is available and configured."""
        pass
```

- [ ] **Step 5: Implement Claude provider**

```python
# src/agent_code_guard/llm/claude.py
import httpx

from agent_code_guard.llm.provider import LLMProvider
from agent_code_guard.models import Finding


class ClaudeProvider(LLMProvider):
    """Claude API provider for LLM analysis."""

    def __init__(self, api_key: str, model: str = "claude-sonnet-4-20250514"):
        self.api_key = api_key
        self.model = model
        self.base_url = "https://api.anthropic.com/v1/messages"

    async def analyze(self, finding: Finding, context: str) -> str:
        """Analyze a finding using Claude API."""
        prompt = f"""Analyze this security finding and determine if it's a true positive:

Title: {finding.title}
Description: {finding.description}
File: {finding.file_path}:{finding.line_number}
Code: {finding.code_snippet}
Current confidence: {finding.confidence}

Context:
{context}

Please provide:
1. Is this a true positive? (yes/no/maybe)
2. Risk assessment (critical/high/medium/low)
3. Specific fix recommendation
4. Any additional context or caveats"""

        async with httpx.AsyncClient() as client:
            response = await client.post(
                self.base_url,
                headers={
                    "x-api-key": self.api_key,
                    "anthropic-version": "2023-06-01",
                    "content-type": "application/json",
                },
                json={
                    "model": self.model,
                    "max_tokens": 1024,
                    "messages": [{"role": "user", "content": prompt}],
                },
            )
            response.raise_for_status()
            data = response.json()
            return data["content"][0]["text"]

    async def is_available(self) -> bool:
        """Check if Claude API is available."""
        try:
            async with httpx.AsyncClient() as client:
                response = await client.get(
                    "https://api.anthropic.com/v1/messages",
                    headers={"x-api-key": self.api_key},
                    timeout=5.0,
                )
                return response.status_code != 401
        except Exception:
            return False
```

- [ ] **Step 6: Implement OpenAI provider**

```python
# src/agent_code_guard/llm/openai.py
import httpx

from agent_code_guard.llm.provider import LLMProvider
from agent_code_guard.models import Finding


class OpenAIProvider(LLMProvider):
    """OpenAI API provider for LLM analysis."""

    def __init__(self, api_key: str, model: str = "gpt-4"):
        self.api_key = api_key
        self.model = model
        self.base_url = "https://api.openai.com/v1/chat/completions"

    async def analyze(self, finding: Finding, context: str) -> str:
        """Analyze a finding using OpenAI API."""
        prompt = f"""Analyze this security finding and determine if it's a true positive:

Title: {finding.title}
Description: {finding.description}
File: {finding.file_path}:{finding.line_number}
Code: {finding.code_snippet}
Current confidence: {finding.confidence}

Context:
{context}

Please provide:
1. Is this a true positive? (yes/no/maybe)
2. Risk assessment (critical/high/medium/low)
3. Specific fix recommendation
4. Any additional context or caveats"""

        async with httpx.AsyncClient() as client:
            response = await client.post(
                self.base_url,
                headers={
                    "Authorization": f"Bearer {self.api_key}",
                    "Content-Type": "application/json",
                },
                json={
                    "model": self.model,
                    "messages": [{"role": "user", "content": prompt}],
                    "max_tokens": 1024,
                },
            )
            response.raise_for_status()
            data = response.json()
            return data["choices"][0]["message"]["content"]

    async def is_available(self) -> bool:
        """Check if OpenAI API is available."""
        try:
            async with httpx.AsyncClient() as client:
                response = await client.get(
                    "https://api.openai.com/v1/models",
                    headers={"Authorization": f"Bearer {self.api_key}"},
                    timeout=5.0,
                )
                return response.status_code == 200
        except Exception:
            return False
```

- [ ] **Step 7: Implement Ollama provider**

```python
# src/agent_code_guard/llm/ollama.py
import httpx

from agent_code_guard.llm.provider import LLMProvider
from agent_code_guard.models import Finding


class OllamaProvider(LLMProvider):
    """Ollama local model provider for LLM analysis."""

    def __init__(self, base_url: str = "http://localhost:11434", model: str = "llama3"):
        self.base_url = base_url
        self.model = model

    async def analyze(self, finding: Finding, context: str) -> str:
        """Analyze a finding using Ollama."""
        prompt = f"""Analyze this security finding and determine if it's a true positive:

Title: {finding.title}
Description: {finding.description}
File: {finding.file_path}:{finding.line_number}
Code: {finding.code_snippet}
Current confidence: {finding.confidence}

Context:
{context}

Please provide:
1. Is this a true positive? (yes/no/maybe)
2. Risk assessment (critical/high/medium/low)
3. Specific fix recommendation
4. Any additional context or caveats"""

        async with httpx.AsyncClient() as client:
            response = await client.post(
                f"{self.base_url}/api/generate",
                json={
                    "model": self.model,
                    "prompt": prompt,
                    "stream": False,
                },
            )
            response.raise_for_status()
            data = response.json()
            return data["response"]

    async def is_available(self) -> bool:
        """Check if Ollama is available."""
        try:
            async with httpx.AsyncClient() as client:
                response = await client.get(
                    f"{self.base_url}/api/tags",
                    timeout=5.0,
                )
                return response.status_code == 200
        except Exception:
            return False
```

- [ ] **Step 8: Run tests to verify they pass**

Run: `cd "e:/vibe coding/agent-code-guard" && pytest tests/test_llm.py -v`
Expected: All 4 tests PASS

- [ ] **Step 9: Commit**

```bash
git add src/agent_code_guard/llm/ tests/test_llm.py
git commit -m "feat: add LLM integration layer (Claude, OpenAI, Ollama)"
```

---

## Task 11: Integration Test and End-to-End Verification

**Files:**
- Create: `tests/test_integration.py`

- [ ] **Step 1: Write integration test**

```python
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
```

- [ ] **Step 2: Run integration test**

Run: `cd "e:/vibe coding/agent-code-guard" && pytest tests/test_integration.py -v`
Expected: All 2 tests PASS

- [ ] **Step 3: Run full test suite**

Run: `cd "e:/vibe coding/agent-code-guard" && pytest tests/ -v`
Expected: All tests PASS

- [ ] **Step 4: Commit**

```bash
git add tests/test_integration.py
git commit -m "test: add integration tests for full scan pipeline"
```

---

## Task 12: README and Documentation

**Files:**
- Create: `README.md`

- [ ] **Step 1: Create README**

```markdown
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
```

- [ ] **Step 2: Commit**

```bash
git add README.md
git commit -m "docs: add README with usage instructions"
```

---

## Self-Review Checklist

**Spec Coverage:**
- [x] .env/Secret leak scanning (Task 4)
- [x] MCP config scanning (Task 5)
- [x] GitHub Actions scanning (Task 6)
- [x] Code vulnerability scanning (Task 7)
- [x] HTML report generation (Task 8)
- [x] CLI interface (Task 9)
- [x] LLM integration (Task 10)
- [x] GitHub Action (documented in README, Task 12)

**Placeholder Scan:**
- [x] No TBD/TODO found
- [x] All steps have actual code
- [x] All tests have expected results

**Type Consistency:**
- [x] Finding dataclass matches across all scanners
- [x] Severity enum consistent throughout
- [x] Scanner base class interface consistent

---

## Execution Options

**Plan complete and saved to `docs/superpowers/plans/2026-05-20-ai-code-security-scanner.md`. Two execution options:**

**1. Subagent-Driven (recommended)** - I dispatch a fresh subagent per task, review between tasks, fast iteration

**2. Inline Execution** - Execute tasks in this session using executing-plans, batch execution with checkpoints

**Which approach?**
