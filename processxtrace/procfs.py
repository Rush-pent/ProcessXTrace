
"""
ProcessXTrace - Linux Procfs Scanner.

Collects process information directly from the Linux /proc
filesystem without modifying the operating system.

Author: Rush-pent
License: MIT
"""

import os
import pwd

from pathlib import Path
from typing import Optional

from processxtrace.models import ProcessInfo


PROC_ROOT = Path("/proc")


def list_proc_pids(
    proc_root: Path = PROC_ROOT
) -> set[int]:
    """Collect process IDs visible in the proc filesystem."""

    pids = set()

    with os.scandir(proc_root) as entries:
        for entry in entries:
            if entry.name.isascii() and entry.name.isdigit():
                pid = int(entry.name)

                if pid > 0:
                    pids.add(pid)

    return pids


def read_text(path: Path) -> Optional[str]:
    """Read an optional procfs text file safely."""

    try:
        return path.read_text(
            encoding="utf-8",
            errors="replace"
        )

    except OSError:
        return None


def read_symlink(path: Path) -> Optional[str]:
    """Read the target of a symbolic link."""

    try:
        return os.readlink(path)

    except OSError:
        return None


def read_process_stat(
    pid: int,
    proc_root: Path = PROC_ROOT
) -> dict:
    """Extract process identity and state from /proc/PID/stat."""

    path = proc_root / str(pid) / "stat"

    content = path.read_text(
        encoding="utf-8",
        errors="replace"
    )

    start = content.find("(")
    end = content.rfind(")")

    if start == -1 or end <= start:
        raise ValueError(f"Invalid stat format for PID {pid}")

    name = content[start + 1:end]
    fields = content[end + 1:].split()

    if len(fields) < 20:
        raise ValueError(f"Incomplete stat data for PID {pid}")

    return {
        "name": name,
        "state": fields[0],
        "ppid": int(fields[1]),
        "start_ticks": int(fields[19])
    }


def read_process_status(
    pid: int,
    proc_root: Path = PROC_ROOT
) -> dict[str, str]:
    """Parse the process status file into a dictionary."""

    path = proc_root / str(pid) / "status"

    content = read_text(path)

    if content is None:
        return {}

    status = {}

    for line in content.splitlines():
        if ":" in line:
            key, value = line.split(":", 1)
            status[key.strip()] = value.strip()

    return status


def read_process_uid(
    status: dict[str, str]
) -> Optional[int]:
    """Extract the real user ID from process status data."""

    uid_data = status.get("Uid")

    if not uid_data:
        return None

    try:
        return int(uid_data.split()[0])

    except (ValueError, IndexError):
        return None


def resolve_username(
    uid: Optional[int]
) -> Optional[str]:
    """Resolve a numeric user ID into a Linux username."""

    if uid is None:
        return None

    try:
        return pwd.getpwuid(uid).pw_name

    except (KeyError, OSError):
        return None


def read_command_line(
    pid: int,
    proc_root: Path = PROC_ROOT
) -> list[str]:
    """Extract null-separated process command-line arguments."""

    path = proc_root / str(pid) / "cmdline"

    try:
        content = path.read_bytes()

        if not content:
            return []

        arguments = content.split(b"\x00")

        if arguments[-1] == b"":
            arguments.pop()

        return [
            argument.decode("utf-8", errors="replace")
            for argument in arguments
        ]

    except OSError:
        return []


def read_boot_time(
    proc_root: Path = PROC_ROOT
) -> Optional[float]:
    """Read the system boot timestamp."""

    content = read_text(proc_root / "stat")

    if content is None:
        return None

    for line in content.splitlines():
        if line.startswith("btime "):
            try:
                return float(line.split()[1])

            except (ValueError, IndexError):
                return None

    return None


def calculate_creation_time(
    start_ticks: int,
    boot_time: Optional[float]
) -> Optional[float]:
    """Convert process start ticks into a Unix timestamp."""

    if boot_time is None:
        return None

    ticks_per_second = os.sysconf("SC_CLK_TCK")

    return boot_time + (
        start_ticks / ticks_per_second
    )


def read_process(
    pid: int,
    proc_root: Path = PROC_ROOT,
    boot_time: Optional[float] = None
) -> Optional[ProcessInfo]:
    """Collect information about a running Linux process."""

    if pid <= 0:
        raise ValueError("PID must be greater than zero")

    process_path = proc_root / str(pid)

    try:
        initial_stat = read_process_stat(
            pid,
            proc_root
        )

        status = read_process_status(
            pid,
            proc_root
        )

        uid = read_process_uid(status)

        executable = read_symlink(
            process_path / "exe"
        )

        working_directory = read_symlink(
            process_path / "cwd"
        )

        command_line = read_command_line(
            pid,
            proc_root
        )

        executable_deleted = (
            executable is not None
            and executable.endswith(" (deleted)")
        )

        username = resolve_username(uid)

        created_at = calculate_creation_time(
            initial_stat["start_ticks"],
            boot_time
        )

        final_stat = read_process_stat(
            pid,
            proc_root
        )

        # Avoid mixing information from reused process IDs.
        if (
            initial_stat["start_ticks"]
            != final_stat["start_ticks"]
        ):
            return None

        return ProcessInfo(
            pid=pid,
            ppid=initial_stat["ppid"],
            name=initial_stat["name"],
            username=username,
            uid=uid,
            executable=executable,
            status=initial_stat["state"],
            working_directory=working_directory,
            created_at=created_at,
            command_line=command_line,
            executable_deleted=executable_deleted,
            sources=["procfs"]
        )

    except (FileNotFoundError, ProcessLookupError):
        # The process terminated during data collection.
        return None
