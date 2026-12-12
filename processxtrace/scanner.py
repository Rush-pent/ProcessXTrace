
"""
ProcessXTrace - Core Scan Engine.

Coordinates process enumeration, cross-view detection,
network connection analysis, and security findings.

Author: Rush-pent
License: MIT
"""

import os
import time
import socket
import platform

from datetime import datetime, timezone

import psutil

from processxtrace.models import ScanResult

from processxtrace.procfs import (
    list_proc_pids,
    read_process,
    read_process_stat,
    read_boot_time
)

from processxtrace.network import (
    collect_network_connections,
    group_connections_by_pid
)

from processxtrace.detector import (
    stable_pid_differences,
    detect_findings
)


DEFAULT_SAMPLE_DELAY = 0.25


def collect_pid_views(
    warnings: list[str]
) -> tuple[set[int] | None, set[int] | None]:
    """Collect process IDs from both enumeration sources."""

    procfs_pids = None
    psutil_pids = None

    try:
        procfs_pids = list_proc_pids()

    except OSError as error:
        warnings.append(
            f"Procfs enumeration failed: {error}"
        )

    try:
        psutil_pids = set(psutil.pids())

    except (psutil.Error, OSError) as error:
        warnings.append(
            f"Psutil enumeration failed: {error}"
        )

    return procfs_pids, psutil_pids


def scan_system(
    sample_delay: float = DEFAULT_SAMPLE_DELAY,
    include_network: bool = True
) -> ScanResult:
    """Perform a complete read-only Linux security scan."""

    if platform.system() != "Linux":
        raise RuntimeError(
            "ProcessXTrace currently supports Linux only."
        )

    if not 0 <= sample_delay <= 60:
        raise ValueError(
            "Sample delay must be between 0 and 60 seconds."
        )

    start_time = time.monotonic()

    result = ScanResult(
        hostname=socket.gethostname(),
        operating_system=platform.system(),
        kernel_version=platform.release(),
        elevated_privileges=os.geteuid() == 0
    )

    if not result.elevated_privileges:
        result.warnings.append(
            "Running without elevated privileges. "
            "Process visibility may be incomplete."
        )

    boot_time = read_boot_time()

    if boot_time is None:
        result.warnings.append(
            "Unable to determine the system boot time."
        )

    # First process enumeration sample.
    first_procfs, first_psutil = collect_pid_views(
        result.warnings
    )

    if first_procfs is None and first_psutil is None:
        raise RuntimeError(
            "Both process enumeration sources failed."
        )

    candidate_pids = (
        (first_procfs or set())
        | (first_psutil or set())
    )

    if not candidate_pids:
        raise RuntimeError(
            "No process IDs could be collected."
        )

    process_identities = {}

    unavailable_processes = 0
    terminated_processes = 0

    # Collect detailed information for each observed PID.
    for pid in sorted(candidate_pids):

        try:
            initial_stat = read_process_stat(pid)

            process = read_process(
                pid,
                boot_time=boot_time
            )

            if process is None:
                terminated_processes += 1
                continue

            final_stat = read_process_stat(pid)

            if (
                initial_stat["start_ticks"]
                != final_stat["start_ticks"]
            ):
                terminated_processes += 1
                continue

            if (
                first_psutil is not None
                and pid in first_psutil
            ):
                process.sources.append("psutil")

            process_identities[pid] = (
                initial_stat["start_ticks"]
            )

            result.processes.append(process)

        except (FileNotFoundError, ProcessLookupError):
            terminated_processes += 1

        except (OSError, ValueError):
            unavailable_processes += 1

    if terminated_processes:
        result.warnings.append(
            f"{terminated_processes} process(es) terminated "
            "or changed identity during collection."
        )

    if unavailable_processes:
        result.warnings.append(
            f"Unable to collect details for "
            f"{unavailable_processes} process(es)."
        )

    if not result.processes:
        result.warnings.append(
            "No detailed process information was collected."
        )

    # Collect network connections.
    connections_by_pid = {}

    if include_network:

        connections, network_warnings = (
            collect_network_connections()
        )

        result.warnings.extend(network_warnings)

        connections_by_pid = group_connections_by_pid(
            connections
        )

    else:
        result.warnings.append(
            "Network connection analysis was disabled."
        )

    # Allow a short interval before the second PID sample.
    time.sleep(sample_delay)

    # Second process enumeration sample.
    second_procfs, second_psutil = collect_pid_views(
        result.warnings
    )

    procfs_only = set()
    psutil_only = set()

    if all(
        view is not None
        for view in (
            first_procfs,
            first_psutil,
            second_procfs,
            second_psutil
        )
    ):
        procfs_only, psutil_only = stable_pid_differences(
            first_procfs,
            first_psutil,
            second_procfs,
            second_psutil
        )

    else:
        result.warnings.append(
            "Cross-view detection could not be completed "
            "because one or more PID samples failed."
        )

    # Associate connections only with matching process identities.
    skipped_associations = 0

    for process in result.processes:

        connections = connections_by_pid.get(
            process.pid,
            []
        )

        if not connections:
            continue

        try:
            current_stat = read_process_stat(
                process.pid
            )

            original_start = process_identities[
                process.pid
            ]

            if current_stat["start_ticks"] != original_start:
                skipped_associations += 1
                continue

            process.connections = connections

        except (OSError, ValueError):
            skipped_associations += 1

    if skipped_associations:
        result.warnings.append(
            f"Network associations skipped for "
            f"{skipped_associations} process(es) "
            "because their identities could not be verified."
        )

    # Execute all security detection rules.
    result.findings = detect_findings(
        processes=result.processes,
        procfs_only=procfs_only,
        psutil_only=psutil_only
    )

    # Finalize scan metadata.
    result.finished_at = datetime.now(
        timezone.utc
    ).isoformat()

    result.duration_seconds = round(
        time.monotonic() - start_time,
        3
    )

    return result
