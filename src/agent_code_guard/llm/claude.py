import httpx

from agent_code_guard.llm.provider import LLMProvider
from agent_code_guard.models import Finding


def _build_prompt(finding: Finding, context: str) -> str:
    """Build analysis prompt from finding and context."""
    return f"""Analyze this security finding and determine if it's a true positive:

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


class ClaudeProvider(LLMProvider):
    """Claude API provider for LLM analysis."""

    def __init__(self, api_key: str, model: str = "claude-sonnet-4-20250514"):
        self.api_key = api_key
        self.model = model
        self.base_url = "https://api.anthropic.com/v1/messages"

    async def analyze(self, finding: Finding, context: str) -> str:
        """Analyze a finding using Claude API."""
        prompt = _build_prompt(finding, context)

        async with httpx.AsyncClient(timeout=30.0) as client:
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
        """Check if Claude API is available by validating the API key format."""
        # Anthropic doesn't have a GET endpoint to validate keys.
        # Check key format (must start with 'sk-ant-') and let analyze() surface real errors.
        if not self.api_key or not self.api_key.startswith("sk-ant-"):
            return False
        return True
