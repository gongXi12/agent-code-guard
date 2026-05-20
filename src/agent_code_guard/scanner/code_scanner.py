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

    # Pattern groups: (patterns, rule_id, confidence)
    RULE_CONFIGS = [
        (
            [
                re.compile(r'f["\'].*SELECT.*FROM.*{'),
                re.compile(r'f["\'].*INSERT.*INTO.*{'),
                re.compile(r'f["\'].*UPDATE.*SET.*{'),
                re.compile(r'f["\'].*DELETE.*FROM.*{'),
                re.compile(r'["\'].*SELECT.*["\'].*\+.*'),
            ],
            "CODE-001",
            0.85,
        ),
        (
            [
                re.compile(r'os\.system\(.*f["\']'),
                re.compile(r'os\.system\(.*\+'),
                re.compile(r'subprocess\.call\(.*shell\s*=\s*True'),
                re.compile(r'subprocess\.run\(.*shell\s*=\s*True'),
            ],
            "CODE-002",
            0.85,
        ),
        (
            [
                re.compile(r'innerHTML'),
                re.compile(r'dangerouslySetInnerHTML'),
            ],
            "CODE-003",
            0.80,
        ),
        (
            [
                re.compile(r'(?i)(password|passwd|pwd)\s*=\s*["\'][^"\']{8,}["\']'),
                re.compile(r'(?i)(secret|token)\s*=\s*["\'][^"\']{16,}["\']'),
            ],
            "CODE-004",
            0.90,
        ),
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
            for patterns, rule_id, confidence in self.RULE_CONFIGS:
                for pattern in patterns:
                    if pattern.search(line):
                        rule = self.rules[rule_id]
                        findings.append(
                            Finding(
                                id=f"{rule_id}-{rel_path}-{i}",
                                scanner=self.name,
                                severity=Severity(rule["severity"]),
                                title=rule["name"],
                                description=rule["description"],
                                file_path=str(file_path),
                                line_number=i,
                                code_snippet=line.strip(),
                                recommendation=rule["recommendation"],
                                llm_analysis=None,
                                confidence=confidence,
                                rule_id=rule_id,
                            )
                        )
                        break  # Only one rule per line

        return findings
