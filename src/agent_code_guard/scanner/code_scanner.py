import re
from pathlib import Path

import yaml

from agent_code_guard.models import Finding, Severity
from agent_code_guard.scanner.base import BaseScanner

# Project root is 4 levels up from this file
_PROJECT_ROOT = Path(__file__).resolve().parents[3]
_DEFAULT_RULES_PATH = _PROJECT_ROOT / "rules" / "code.yaml"


class CodeScanner(BaseScanner):
    """Scans Python code for security vulnerabilities using regex patterns."""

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
            rules_path = _DEFAULT_RULES_PATH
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
        target_path = Path(target_path).resolve()

        for py_file in target_path.rglob("*.py"):
            if py_file.is_file():
                findings.extend(self._scan_python_file(py_file, target_path))

        return findings

    def _scan_python_file(self, file_path: Path, target_path: Path) -> list[Finding]:
        findings = []
        try:
            if file_path.stat().st_size > 1_000_000:
                return findings
            content = file_path.read_text(encoding="utf-8", errors="ignore")
            lines = content.splitlines()
        except Exception:
            return findings

        rel_path = str(file_path.relative_to(target_path))

        for i, line in enumerate(lines, 1):
            # SQL injection
            for pattern in self.SQL_INJECTION_PATTERNS:
                if pattern.search(line):
                    rule = self.rules["CODE-001"]
                    findings.append(
                        Finding(
                            id=f"CODE-001-{rel_path}-{i}",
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
                            id=f"CODE-002-{rel_path}-{i}",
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
                            id=f"CODE-003-{rel_path}-{i}",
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
                            id=f"CODE-004-{rel_path}-{i}",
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
