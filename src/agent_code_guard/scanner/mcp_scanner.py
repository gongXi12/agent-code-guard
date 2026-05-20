import json
import re
from pathlib import Path

import yaml

from agent_code_guard.models import Finding, Severity
from agent_code_guard.scanner.base import BaseScanner

# Project root is 4 levels up from this file: scanner/mcp_scanner.py -> scanner -> agent_code_guard -> src -> project_root
_PROJECT_ROOT = Path(__file__).resolve().parents[3]
_DEFAULT_RULES_PATH = _PROJECT_ROOT / "rules" / "mcp.yaml"


class McpScanner(BaseScanner):
    """Scans MCP configuration files for hardcoded secrets."""

    MCP_FILES = [".mcp.json", "mcp_config.json", "claude_desktop_config.json"]
    SECRET_PATTERN = re.compile(
        r'(ghp_[A-Za-z0-9]{36}|sk-[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|xoxb-[0-9]+-[0-9]+-[A-Za-z0-9]+)'
    )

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
        scanned = set()

        # Scan known MCP config filenames
        for mcp_file in self.MCP_FILES:
            for config_path in target_path.rglob(mcp_file):
                if config_path.is_file() and config_path not in scanned:
                    scanned.add(config_path)
                    findings.extend(self._scan_config(config_path))

        # Also scan any JSON file containing mcpServers
        for json_path in target_path.rglob("*.json"):
            if json_path in scanned:
                continue
            try:
                content = json_path.read_text(encoding="utf-8")
                config = json.loads(content)
                if isinstance(config, dict) and "mcpServers" in config:
                    scanned.add(json_path)
                    findings.extend(self._scan_config(json_path))
            except Exception:
                continue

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
