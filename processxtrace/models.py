
"""
ProcessXTrace - Data Models.

Defines the structured data used throughout the application,
including process information, network connections, security
findings, and scan results.

Author: Rush-pent
License: MIT
"""

from dataclasses import dataclass, field, asdict
from enum import Enum
from typing import Optional
from datetime import datetime, timezone


class Severity(str, Enum):
    """Security finding severity levels."""

    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


@dataclass
class NetworkConnection:
    """Represents a network connection associated with a process."""

    protocol: str
    local_address: str
    local_port: int

    remote_address: Optional[str] = None
    remote_port: Optional[int] = None
    status: Optional[str] = None
    pid: Optional[int] = None


@dataclass
class ProcessInfo:
    """Represents information collected from a running process."""

    pid: int

    ppid: Optional[int] = None
    name: Optional[str] = None
    username: Optional[str] = None
    uid: Optional[int] = None
    executable: Optional[str] = None
    status: Optional[str] = None
    working_directory: Optional[str] = None
    created_at: Optional[float] = None

    command_line: list[str] = field(default_factory=list)

    cpu_percent: Optional[float] = None
    memory_percent: Optional[float] = None

    executable_deleted: bool = False

    sources: list[str] = field(default_factory=list)

    connections: list[NetworkConnection] = field(
        default_factory=list
    )


@dataclass
class Finding:
    """Represents a security anomaly detected during a scan."""

    rule_id: str
    title: str
    description: str
    severity: Severity

    pid: Optional[int] = None
    process_name: Optional[str] = None

    evidence: dict = field(default_factory=dict)

    recommendation: str = ""

    detected_at: str = field(
        default_factory=lambda: datetime.now(
            timezone.utc
        ).isoformat()
    )


@dataclass
class ScanResult:
    """Stores the complete result of a security scan."""

    hostname: str
    operating_system: str
    kernel_version: str

    started_at: str = field(
        default_factory=lambda: datetime.now(
            timezone.utc
        ).isoformat()
    )

    finished_at: Optional[str] = None
    duration_seconds: float = 0.0

    elevated_privileges: bool = False

    processes: list[ProcessInfo] = field(
        default_factory=list
    )

    findings: list[Finding] = field(
        default_factory=list
    )

    warnings: list[str] = field(
        default_factory=list
    )

    @property
    def total_processes(self) -> int:
        """Return the number of collected processes."""

        return len(self.processes)

    @property
    def total_findings(self) -> int:
        """Return the number of detected findings."""

        return len(self.findings)

    @property
    def severity_counts(self) -> dict[str, int]:
        """Return the number of findings by severity."""

        counts = {
            severity.value: 0
            for severity in Severity
        }

        for finding in self.findings:
            counts[finding.severity.value] += 1

        return counts

    @property
    def highest_severity(self) -> Optional[Severity]:
        """Return the highest detected severity."""

        priority = {
            Severity.INFO: 0,
            Severity.LOW: 1,
            Severity.MEDIUM: 2,
            Severity.HIGH: 3,
            Severity.CRITICAL: 4
        }

        if not self.findings:
            return None

        return max(
            (finding.severity for finding in self.findings),
            key=lambda severity: priority[severity]
        )

    def to_dict(self) -> dict:
        """Convert the scan result into a serializable dictionary."""

        result = asdict(self)

        result["total_processes"] = self.total_processes
        result["total_findings"] = self.total_findings
        result["severity_counts"] = self.severity_counts

        highest = self.highest_severity

        result["highest_severity"] = (
            highest.value if highest is not None else None
        )

        return result
