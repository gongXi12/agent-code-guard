import uuid
from datetime import datetime
from pathlib import Path

from agent_code_guard.models import Finding, ScanResult, ScanSummary, Severity
from agent_code_guard.scanner.base import BaseScanner


class ScanEngine:
    """Core scanning engine that dispatches to registered scanners."""

    def __init__(self):
        self._scanners: dict[str, BaseScanner] = {}

    def register(self, scanner: BaseScanner) -> None:
        """Register a scanner."""
        self._scanners[scanner.name] = scanner

    def scan(
        self,
        target_path: Path,
        scanners: list[str] | None = None,
        min_severity: Severity = Severity.INFO,
    ) -> ScanResult:
        """Run scans and return aggregated results."""
        start_time = datetime.now()
        target_path = Path(target_path).resolve()

        # Filter scanners
        active_scanners = self._scanners.values()
        if scanners:
            active_scanners = [
                s for s in active_scanners if s.name in scanners
            ]

        # Run all scanners
        all_findings: list[Finding] = []
        scanner_results: dict[str, list[Finding]] = {}

        for scanner in active_scanners:
            findings = scanner.scan(target_path)
            scanner_results[scanner.name] = findings
            all_findings.extend(findings)

        # Filter by severity
        severity_order = {
            Severity.CRITICAL: 0,
            Severity.HIGH: 1,
            Severity.MEDIUM: 2,
            Severity.LOW: 3,
            Severity.INFO: 4,
        }
        min_order = severity_order[min_severity]
        all_findings = [
            f for f in all_findings if severity_order[f.severity] <= min_order
        ]

        # Sort by severity
        all_findings.sort(key=lambda f: f.severity)

        end_time = datetime.now()

        # Build summary
        by_severity: dict[str, int] = {}
        by_scanner: dict[str, int] = {}
        for finding in all_findings:
            by_severity[finding.severity.value] = (
                by_severity.get(finding.severity.value, 0) + 1
            )
            by_scanner[finding.scanner] = (
                by_scanner.get(finding.scanner, 0) + 1
            )

        # Count total files scanned
        total_files = sum(
            1 for _ in target_path.rglob("*") if _.is_file()
        )

        summary = ScanSummary(
            total_files_scanned=total_files,
            total_findings=len(all_findings),
            by_severity=by_severity,
            by_scanner=by_scanner,
            scan_duration=(end_time - start_time).total_seconds(),
        )

        return ScanResult(
            scan_id=str(uuid.uuid4()),
            target_path=str(target_path),
            start_time=start_time,
            end_time=end_time,
            findings=all_findings,
            scanner_results=scanner_results,
            summary=summary,
        )
