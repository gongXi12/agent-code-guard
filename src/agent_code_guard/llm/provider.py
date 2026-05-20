from abc import ABC, abstractmethod

from agent_code_guard.models import Finding


class LLMProvider(ABC):
    """Abstract base class for LLM providers."""

    @abstractmethod
    async def analyze(self, finding: Finding, context: str) -> str:
        """
        Analyze a security finding and return detailed analysis.

        Args:
            finding: The security finding to analyze
            context: Additional context (e.g., surrounding code)

        Returns:
            Detailed analysis including:
            - Whether this is a true positive
            - Risk assessment
            - Specific fix recommendations
        """
        pass

    @abstractmethod
    async def is_available(self) -> bool:
        """Check if the LLM provider is available and configured."""
        pass
