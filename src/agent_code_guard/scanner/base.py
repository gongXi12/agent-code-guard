from abc import ABC, abstractmethod
from pathlib import Path

from agent_code_guard.models import Finding


class BaseScanner(ABC):
    """Base class for all security scanners."""

    @property
    @abstractmethod
    def name(self) -> str:
        """Scanner name identifier."""
        pass

    @abstractmethod
    def scan(self, target_path: Path) -> list[Finding]:
        """Scan target path and return findings."""
        pass
