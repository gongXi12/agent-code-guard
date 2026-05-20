import json
import re
from pathlib import Path

import yaml

from agent_code_guard.models import Finding, Severity
from agent_code_guard.scanner.base import BaseScanner

# Project root is 4 levels up from this file
_PROJECT_ROOT = Path(__file__).resolve().parents[3]
_DEFAULT_RULES_PATH = _PROJECT_ROOT / "rules" / "mcp.yaml"


class McpScanner(BaseScanner):
    """Scans MCP configuration files for hardcoded secrets."""

    MCP_FILES = [".mcp.json", "mcp_config.json", "claude_desktop_config.json"]

    def __init__(self, rules_path: Path | None = None):
        if rules_path is None:
            rules_path = _DEFAULT_RULES_PATH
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
        scanned: set[str] = set()
        target_path = Path(target_path).resolve()

        # Scan known MCP config filenames
        for mcp_file in self.MCP_FILES:
            for config_path in target_path.rglob(mcp_file):
                resolved = str(config_path.resolve())
                if config_path.is_file() and resolved not in scanned:
                    scanned.add(resolved)
                    findings.extend(self._scan_config(config_path, target_path))

        # Also scan any JSON file containing mcpServers
        for json_path in target_path.rglob("*.json"):
            resolved = str(json_path.resolve())
            if resolved in scanned:
                continue
            try:
                content = json_path.read_text(encoding="utf-8")
                config = json.loads(content)
                if isinstance(config, dict) and "mcpServers" in config:
                    scanned.add(resolved)
                    findings.extend(self._scan_config(json_path, target_path))
            except Exception:
                continue

        return findings

    def _scan_config(self, config_path: Path, target_path: Path) -> list[Finding]:
        findings = []
        try:
            # Skip files larger than 1MB
            if config_path.stat().st_size > 1_000_000:
                return findings
            content = config_path.read_text(encoding="utf-8")
            config = json.loads(content)
        except Exception:
            return findings

        if "mcpServers" not in config:
            return findings

        rel_path = str(config_path.relative_to(target_path))

        for server_name, server_config in config["mcpServers"].items():
            if "env" not in server_config:
                continue

            for env_key, env_value in server_config["env"].items():
                if not isinstance(env_value, str):
                    continue

                # Check if value looks like a secret (not an env var reference)
                if env_value.startswith("$") or env_value.startswith("${"):
                    continue

                # Find line number by searching for the value in content
                line_number = 0
                for i, line in enumerate(content.splitlines(), 1):
                    if env_value in line:
                        line_number = i
                        break

                # Check against each rule's pattern
                for rule in self.rules:
                    pattern = rule.get("pattern")
                    if pattern and re.search(pattern, env_value):
                        findings.append(
                            Finding(
                                id=f"{rule['id']}-{rel_path}-{server_name}-{env_key}",
                                scanner=self.name,
                                severity=Severity(rule["severity"]),
                                title=rule["name"],
                                description=rule["description"],
                                file_path=str(config_path),
                                line_number=line_number,
                                code_snippet=f'{env_key}="{env_value}"',
                                recommendation=rule["recommendation"],
                                llm_analysis=None,
                                confidence=0.95,
                                rule_id=rule["id"],
                            )
                        )
                        break  # Only match first rule per value

        return findings
