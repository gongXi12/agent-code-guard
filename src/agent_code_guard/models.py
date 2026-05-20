from dataclasses import dataclass
from datetime import datetime
from enum import Enum
from functools import total_ordering


@total_ordering
class Severity(Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    def __lt__(self, other):
        if self.__class__ is other.__class__:
            order = {
                Severity.INFO: 0,
                Severity.LOW: 1,
                Severity.MEDIUM: 2,
                Severity.HIGH: 3,
                Severity.CRITICAL: 4,
            }
            return order[self] < order[other]
        return NotImplemented


@dataclass
class Finding:
    id: str
    scanner: str
    severity: Severity
    title: str
    description: str
    file_path: str
    line_number: int
    code_snippet: str
    recommendation: str
    llm_analysis: str | None
    confidence: float
    rule_id: str

    def to_dict(self) -> dict:
        d = {
            "id": self.id,
            "scanner": self.scanner,
            "severity": self.severity.value,
            "title": self.title,
            "description": self.description,
            "file_path": self.file_path,
            "line_number": self.line_number,
            "code_snippet": self.code_snippet,
            "recommendation": self.recommendation,
            "confidence": self.confidence,
            "rule_id": self.rule_id,
        }
        if self.llm_analysis is not None:
            d["llm_analysis"] = self.llm_analysis
        return d


@dataclass
class ScanSummary:
    total_files_scanned: int
    total_findings: int
    by_severity: dict[str, int]
    by_scanner: dict[str, int]
    scan_duration: float


@dataclass
class ScanResult:
    scan_id: str
    target_path: str
    start_time: datetime
    end_time: datetime
    findings: list[Finding]
    scanner_results: dict[str, list[Finding]]
    summary: ScanSummary
