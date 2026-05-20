import pytest

from agent_code_guard.models import Finding, Severity
from agent_code_guard.llm.provider import LLMProvider
from agent_code_guard.llm.claude import ClaudeProvider
from agent_code_guard.llm.openai import OpenAIProvider
from agent_code_guard.llm.ollama import OllamaProvider


def test_llm_provider_is_abstract():
    with pytest.raises(TypeError):
        LLMProvider()


def test_claude_provider_creation():
    provider = ClaudeProvider(api_key="test-key")
    assert provider.model == "claude-sonnet-4-20250514"


def test_openai_provider_creation():
    provider = OpenAIProvider(api_key="test-key")
    assert provider.model == "gpt-4"


def test_ollama_provider_creation():
    provider = OllamaProvider(base_url="http://localhost:11434")
    assert provider.base_url == "http://localhost:11434"
