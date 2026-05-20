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
