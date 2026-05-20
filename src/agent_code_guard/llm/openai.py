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
