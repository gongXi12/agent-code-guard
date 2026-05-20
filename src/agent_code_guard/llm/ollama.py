import httpx

from agent_code_guard.llm.claude import _build_prompt
from agent_code_guard.llm.provider import LLMProvider
from agent_code_guard.models import Finding


class OllamaProvider(LLMProvider):
    """Ollama local model provider for LLM analysis."""

    def __init__(self, base_url: str = "http://localhost:11434", model: str = "llama3"):
        self.base_url = base_url
        self.model = model

    async def analyze(self, finding: Finding, context: str) -> str:
        """Analyze a finding using Ollama."""
        prompt = _build_prompt(finding, context)

        async with httpx.AsyncClient(timeout=30.0) as client:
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
