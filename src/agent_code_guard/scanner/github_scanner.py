import re
from pathlib import Path

import yaml

from agent_code_guard.models import Finding, Severity
from agent_code_guard.scanner.base import BaseScanner

_PROJECT_ROOT = Path(__file__).resolve().parents[3]
_DEFAULT_RULES_PATH = _PROJECT_ROOT / "rules" / "github.yaml"


class GitHubScanner(BaseScanner):
    """Scans GitHub Actions workflows for security issues."""

    def __init__(self, rules_path: Path | None = None):
        if rules_path is None:
            rules_path = _DEFAULT_RULES_PATH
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
        target_path = Path(target_path).resolve()

        for workflow_file in target_path.rglob(".github/workflows/*.yml"):
            if workflow_file.is_file():
                findings.extend(self._scan_workflow(workflow_file, target_path))

        for workflow_file in target_path.rglob(".github/workflows/*.yaml"):
            if workflow_file.is_file():
                findings.extend(self._scan_workflow(workflow_file, target_path))

        return findings

    def _scan_workflow(self, workflow_path: Path, target_path: Path) -> list[Finding]:
        findings = []
        try:
            if workflow_path.stat().st_size > 1_000_000:
                return findings
            content = workflow_path.read_text(encoding="utf-8")
        except Exception:
            return findings

        rel_path = str(workflow_path.relative_to(target_path))
        lines = content.splitlines()

        # Check for write-all permissions
        if re.search(r'permissions:\s*write-all', content):
            for i, line in enumerate(lines, 1):
                if "write-all" in line:
                    rule = self.rules["GH-001"]
                    findings.append(
                        Finding(
                            id=f"GH-001-{rel_path}",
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
                        id=f"GH-002-{rel_path}",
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
                            id=f"GH-003-{rel_path}-{i}",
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
