
"""
ProcessXTrace - Security Detection Engine.

Analyzes collected process information and detects suspicious
execution patterns, deleted executables, network activity,
and process visibility inconsistencies.

Author: Rush-pent
License: MIT
"""

from processxtrace.models import (
    ProcessInfo,
    Finding,
    Severity
)

from processxtrace.network import is_external_connection


TEMPORARY_DIRECTORIES = (
    "/tmp/",
    "/var/tmp/",
    "/dev/shm/",
    "/run/user/"
)


def is_temporary_executable(path: str) -> bool:
    """Check whether an executable is located in a temporary directory."""

    return path.startswith(TEMPORARY_DIRECTORIES)


def is_memory_backed_executable(path: str) -> bool:
    """Identify executable paths associated with memfd objects."""

    return path.startswith(("/memfd:", "memfd:"))


def stable_pid_differences(
    first_procfs: set[int],
    first_psutil: set[int],
    second_procfs: set[int],
    second_psutil: set[int]
) -> tuple[set[int], set[int]]:
    """Identify PID discrepancies observed in two consecutive samples."""

    procfs_only = (
        (first_procfs - first_psutil)
        & (second_procfs - second_psutil)
    )

    psutil_only = (
        (first_psutil - first_procfs)
        & (second_psutil - second_procfs)
    )

    return procfs_only, psutil_only


def detect_visibility_anomalies(
    procfs_only: set[int],
    psutil_only: set[int]
) -> list[Finding]:
    """Generate findings for persistent process visibility differences."""

    findings = []

    for pid in sorted(procfs_only):

        findings.append(
            Finding(
                rule_id="PXT-001",
                title="Process visibility discrepancy",
                description=(
                    "The process was visible through direct "
                    "procfs enumeration but absent from "
                    "psutil enumeration in consecutive samples."
                ),
                severity=Severity.MEDIUM,
                pid=pid,
                evidence={
                    "visible_in": "procfs",
                    "missing_from": "psutil",
                    "consecutive_samples": 2
                },
                recommendation=(
                    "Verify process identity, permissions, "
                    "and process lifecycle before escalation."
                )
            )
        )

    for pid in sorted(psutil_only):

        findings.append(
            Finding(
                rule_id="PXT-002",
                title="Process missing from procfs enumeration",
                description=(
                    "The process was visible through psutil "
                    "but absent from direct procfs enumeration "
                    "in consecutive samples."
                ),
                severity=Severity.MEDIUM,
                pid=pid,
                evidence={
                    "visible_in": "psutil",
                    "missing_from": "procfs",
                    "consecutive_samples": 2
                },
                recommendation=(
                    "Investigate the process using additional "
                    "system information and trusted forensic tools."
                )
            )
        )

    return findings


def detect_process_anomalies(
    process: ProcessInfo
) -> list[Finding]:
    """Analyze an individual process for security anomalies."""

    findings = []

    executable = process.executable

    # Missing information is not evidence of malicious activity.
    if not executable:
        return findings

    temporary = is_temporary_executable(executable)

    memory_backed = is_memory_backed_executable(
        executable
    )

    external_connections = [
        connection
        for connection in process.connections
        if is_external_connection(connection)
    ]

    evidence = {
        "executable": executable,
        "uid": process.uid,
        "ppid": process.ppid,
        "executable_deleted": process.executable_deleted,
        "external_connections": len(external_connections)
    }

    # PXT-003: Deleted executable.
    if process.executable_deleted and not memory_backed:

        severity = (
            Severity.MEDIUM
            if temporary
            else Severity.LOW
        )

        findings.append(
            Finding(
                rule_id="PXT-003",
                title="Deleted executable",
                description=(
                    "A running process references an executable "
                    "that has been removed from the filesystem."
                ),
                severity=severity,
                pid=process.pid,
                process_name=process.name,
                evidence=evidence.copy(),
                recommendation=(
                    "Check whether a legitimate software update "
                    "or an unexpected file removal occurred."
                )
            )
        )

    # PXT-004: Execution from a temporary directory.
    if temporary:

        severity = (
            Severity.MEDIUM
            if process.uid == 0
            else Severity.LOW
        )

        findings.append(
            Finding(
                rule_id="PXT-004",
                title="Temporary directory execution",
                description=(
                    "A process is executing from a directory "
                    "commonly used for temporary files."
                ),
                severity=severity,
                pid=process.pid,
                process_name=process.name,
                evidence=evidence.copy(),
                recommendation=(
                    "Verify the origin, ownership, and expected "
                    "behavior of the executable."
                )
            )
        )

    # PXT-005: Memory-backed executable.
    if memory_backed:

        findings.append(
            Finding(
                rule_id="PXT-005",
                title="Memory-backed executable",
                description=(
                    "The executable path references a memfd "
                    "object rather than a conventional "
                    "filesystem executable."
                ),
                severity=Severity.LOW,
                pid=process.pid,
                process_name=process.name,
                evidence=evidence.copy(),
                recommendation=(
                    "Determine whether memory-backed execution "
                    "is expected for this application."
                )
            )
        )

    # PXT-006: External network activity combined with
    # another potentially suspicious execution characteristic.
    suspicious_execution = (
        temporary
        or memory_backed
        or process.executable_deleted
    )

    if suspicious_execution and external_connections:

        network_evidence = evidence.copy()

        network_evidence["remote_endpoints"] = [
            {
                "protocol": connection.protocol,
                "address": connection.remote_address,
                "port": connection.remote_port,
                "status": connection.status
            }
            for connection in external_connections
        ]

        findings.append(
            Finding(
                rule_id="PXT-006",
                title="External network activity with execution anomaly",
                description=(
                    "A process with an unusual executable "
                    "characteristic has one or more sockets "
                    "associated with globally routable "
                    "remote addresses."
                ),
                severity=Severity.MEDIUM,
                pid=process.pid,
                process_name=process.name,
                evidence=network_evidence,
                recommendation=(
                    "Investigate the executable and remote "
                    "endpoints. Confirm whether the activity "
                    "is expected before taking action."
                )
            )
        )

    return findings


def detect_findings(
    processes: list[ProcessInfo],
    procfs_only: set[int] | None = None,
    psutil_only: set[int] | None = None
) -> list[Finding]:
    """Run all detection rules against collected process data."""

    findings = detect_visibility_anomalies(
        procfs_only or set(),
        psutil_only or set()
    )

    for process in processes:

        findings.extend(
            detect_process_anomalies(process)
        )

    severity_priority = {
        Severity.CRITICAL: 4,
        Severity.HIGH: 3,
        Severity.MEDIUM: 2,
        Severity.LOW: 1,
        Severity.INFO: 0
    }

    findings.sort(
        key=lambda finding: (
            -severity_priority[finding.severity],
            finding.pid if finding.pid is not None else -1,
            finding.rule_id
        )
    )

    return findings
