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

        # Scan .env files (both dotfiles like .env and extension files like sample.env)
        for env_file in target_path.rglob("*"):
            if env_file.is_file() and (env_file.name.startswith(".env") or env_file.suffix == ".env"):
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
