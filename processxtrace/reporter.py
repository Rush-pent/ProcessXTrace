
"""
ProcessXTrace - Security Reporting Engine.

Provides terminal-based security reports and JSON exports
for process information, network activity, and findings.

Author: Rush-pent
License: MIT
"""

import os
import json
import unicodedata

from pathlib import Path

from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.text import Text

from processxtrace.models import (
    ScanResult,
    ProcessInfo,
    Severity
)


SEVERITY_COLORS = {
    Severity.INFO: "cyan",
    Severity.LOW: "green",
    Severity.MEDIUM: "yellow",
    Severity.HIGH: "dark_orange",
    Severity.CRITICAL: "bold red"
}


def safe_text(value) -> Text:
    """Convert untrusted data into safe terminal text."""

    if value is None:
        return Text("N/A", style="dim")

    content = str(value)

    sanitized = "".join(
        character
        if not unicodedata.category(character).startswith("C")
        else f"\\u{ord(character):04x}"
        for character in content
    )

    return Text(sanitized)


def format_endpoint(
    address: str | None,
    port: int | None
) -> str:
    """Format IPv4 and IPv6 network endpoints."""

    if address is None:
        return "N/A"

    if port is None:
        return address

    if ":" in address:
        return f"[{address}]:{port}"

    return f"{address}:{port}"


def print_banner(console: Console) -> None:
    """Display the application banner."""

    banner = Text(
        "ProcessXTrace",
        style="bold bright_magenta"
    )

    banner.append(
        "\nLook beyond the process list.",
        style="bright_cyan"
    )

    banner.append(
        "\nLinux Process Security Analysis Tool",
        style="dim"
    )

    console.print(
        Panel(
            banner,
            border_style="bright_magenta",
            expand=True
        )
    )


def print_summary(
    result: ScanResult,
    console: Console
) -> None:
    """Display general system and scan information."""

    table = Table(
        title="Scan Summary",
        border_style="bright_cyan",
        header_style="bold cyan",
        show_lines=False
    )

    table.add_column("Property", style="cyan")
    table.add_column("Value")

    table.add_row(
        "Hostname",
        safe_text(result.hostname)
    )

    table.add_row(
        "Operating System",
        safe_text(result.operating_system)
    )

    table.add_row(
        "Kernel Version",
        safe_text(result.kernel_version)
    )

    table.add_row(
        "Started At",
        safe_text(result.started_at)
    )

    table.add_row(
        "Finished At",
        safe_text(result.finished_at)
    )

    table.add_row(
        "Duration",
        f"{result.duration_seconds:.3f} seconds"
    )

    table.add_row(
        "Elevated Privileges",
        Text(
            "Yes" if result.elevated_privileges else "No",
            style=(
                "green"
                if result.elevated_privileges
                else "yellow"
            )
        )
    )

    table.add_row(
        "Collected Processes",
        str(result.total_processes)
    )

    table.add_row(
        "Security Findings",
        str(result.total_findings)
    )

    table.add_row(
        "Warnings",
        str(len(result.warnings))
    )

    highest = result.highest_severity

    table.add_row(
        "Highest Severity",
        Text(
            highest.value,
            style=SEVERITY_COLORS[highest]
        )
        if highest is not None
        else Text("None detected", style="dim")
    )

    console.print(table)


def print_severity_summary(
    result: ScanResult,
    console: Console
) -> None:
    """Display finding counts by severity."""

    table = Table(
        title="Severity Distribution",
        border_style="bright_magenta",
        header_style="bold magenta"
    )

    table.add_column("Severity")
    table.add_column("Findings", justify="right")

    counts = result.severity_counts

    for severity in Severity:

        table.add_row(
            Text(
                severity.value,
                style=SEVERITY_COLORS[severity]
            ),
            str(counts[severity.value])
        )

    console.print(table)


def print_processes(
    processes: list[ProcessInfo],
    console: Console
) -> None:
    """Display collected process information."""

    if not processes:
        console.print(
            "[yellow]No process information available.[/yellow]"
        )
        return

    table = Table(
        title="Collected Processes",
        border_style="cyan",
        header_style="bold cyan"
    )

    table.add_column("PID", justify="right")
    table.add_column("PPID", justify="right")
    table.add_column("Name")
    table.add_column("User")
    table.add_column("State")
    table.add_column("Executable", overflow="fold")
    table.add_column("Connections", justify="right")
    table.add_column("Deleted")

    for process in sorted(
        processes,
        key=lambda item: item.pid
    ):

        if process.executable is None:
            deleted_status = Text("Unknown", style="dim")

        elif process.executable_deleted:
            deleted_status = Text("Yes", style="yellow")

        else:
            deleted_status = Text("No")

        table.add_row(
            str(process.pid),
            safe_text(process.ppid),
            safe_text(process.name),
            safe_text(process.username),
            safe_text(process.status),
            safe_text(process.executable),
            str(len(process.connections)),
            deleted_status
        )

    console.print(table)


def print_findings(
    result: ScanResult,
    console: Console
) -> None:
    """Display security findings and associated evidence."""

    if not result.findings:

        console.print(
            Panel(
                "No security anomalies were detected by "
                "the implemented detection rules.\n"
                "This does not guarantee that the system "
                "is free from threats.",
                title="Detection Results",
                border_style="green"
            )
        )

        return

    table = Table(
        title="Security Findings",
        border_style="yellow",
        header_style="bold yellow",
        show_lines=True
    )

    table.add_column("Rule ID")
    table.add_column("Severity")
    table.add_column("PID", justify="right")
    table.add_column("Process")
    table.add_column("Finding", overflow="fold")

    for finding in result.findings:

        table.add_row(
            safe_text(finding.rule_id),
            Text(
                finding.severity.value,
                style=SEVERITY_COLORS[finding.severity]
            ),
            safe_text(finding.pid),
            safe_text(finding.process_name),
            safe_text(finding.title)
        )

    console.print(table)

    for finding in result.findings:

        details = Text()

        details.append(
            "Description:\n",
            style="bold cyan"
        )

        details.append_text(
            safe_text(finding.description)
        )

        details.append("\n\n")

        details.append(
            "Evidence:\n",
            style="bold cyan"
        )

        for key, value in finding.evidence.items():

            details.append_text(safe_text(key))
            details.append(": ")
            details.append_text(safe_text(value))
            details.append("\n")

        details.append(
            "\nRecommendation:\n",
            style="bold green"
        )

        details.append_text(
            safe_text(finding.recommendation)
        )

        console.print(
            Panel(
                details,
                title=safe_text(
                    f"{finding.rule_id} | "
                    f"{finding.title}"
                ),
                border_style=SEVERITY_COLORS[
                    finding.severity
                ]
            )
        )


def print_network_connections(
    processes: list[ProcessInfo],
    console: Console
) -> None:
    """Display network connections associated with processes."""

    table = Table(
        title="Associated Network Connections",
        border_style="bright_cyan",
        header_style="bold cyan"
    )

    table.add_column("PID", justify="right")
    table.add_column("Process")
    table.add_column("Protocol")
    table.add_column("Local Endpoint", overflow="fold")
    table.add_column("Remote Endpoint", overflow="fold")
    table.add_column("Status")

    connection_count = 0

    for process in processes:

        for connection in process.connections:

            local = format_endpoint(
                connection.local_address,
                connection.local_port
            )

            remote = format_endpoint(
                connection.remote_address,
                connection.remote_port
            )

            table.add_row(
                str(process.pid),
                safe_text(process.name),
                safe_text(connection.protocol),
                safe_text(local),
                safe_text(remote),
                safe_text(connection.status)
            )

            connection_count += 1

    if connection_count == 0:

        console.print(
            "[dim]No associated network connections "
            "were collected for the selected processes.[/dim]"
        )

        return

    console.print(table)


def print_warnings(
    result: ScanResult,
    console: Console
) -> None:
    """Display scan warnings and visibility limitations."""

    if not result.warnings:
        return

    content = Text()

    for index, warning in enumerate(
        result.warnings,
        start=1
    ):

        content.append(
            f"{index}. ",
            style="bold yellow"
        )

        content.append_text(safe_text(warning))
        content.append("\n")

    console.print(
        Panel(
            content,
            title="Scan Warnings",
            border_style="yellow"
        )
    )


def render_report(
    result: ScanResult,
    show_processes: bool = False,
    console: Console | None = None
) -> None:
    """Render the complete terminal security report."""

    if console is None:
        console = Console()

    print_banner(console)

    print_summary(result, console)

    print_severity_summary(result, console)

    print_findings(result, console)

    if show_processes:

        print_processes(
            result.processes,
            console
        )

        selected_processes = result.processes

    else:

        affected_pids = {
            finding.pid
            for finding in result.findings
            if finding.pid is not None
        }

        selected_processes = [
            process
            for process in result.processes
            if process.pid in affected_pids
        ]

    print_network_connections(
        selected_processes,
        console
    )

    print_warnings(result, console)


def export_json(
    result: ScanResult,
    output_path: str | Path,
    include_command_lines: bool = False
) -> Path:
    """Export scan results to a new private JSON report."""

    path = Path(output_path).expanduser()

    data = result.to_dict()

    if not include_command_lines:

        for process in data.get("processes", []):

            process.pop("command_line", None)

    data["command_lines_included"] = (
        include_command_lines
    )

    content = json.dumps(
        data,
        indent=4,
        ensure_ascii=True
    )

    # Create a private report without overwriting existing files.
    descriptor = os.open(
        path,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL,
        0o600
    )

    with os.fdopen(
        descriptor,
        "w",
        encoding="utf-8"
    ) as file:

        file.write(content)
        file.write("\n")

    return path
