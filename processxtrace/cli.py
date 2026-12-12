
"""
ProcessXTrace - Command Line Interface.

Handles command-line arguments, scan execution,
terminal reporting, JSON exports, and exit codes.

Author: Rush-pent
License: MIT
"""

import argparse
import platform
import sys

from processxtrace import __version__


EXIT_SUCCESS = 0
EXIT_FINDINGS = 1
EXIT_ERROR = 2
EXIT_INTERRUPTED = 130

DEFAULT_SAMPLE_DELAY = 0.25


def validate_sample_delay(value: str) -> float:
    """Validate the delay between process enumeration samples."""

    try:
        delay = float(value)

    except ValueError:
        raise argparse.ArgumentTypeError(
            "Sample delay must be a number."
        )

    if not 0 <= delay <= 60:
        raise argparse.ArgumentTypeError(
            "Sample delay must be between 0 and 60 seconds."
        )

    return delay


def build_parser() -> argparse.ArgumentParser:
    """Create and configure the command-line argument parser."""

    parser = argparse.ArgumentParser(
        prog="ProcessXTrace",
        description=(
            "Linux Process Security Analysis Tool. "
            "Detect suspicious execution patterns, "
            "process visibility discrepancies, deleted "
            "executables, and associated network connections."
        ),
        epilog=(
            "ProcessXTrace is a read-only diagnostic tool. "
            "Security findings require manual investigation."
        ),
        allow_abbrev=False
    )

    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}"
    )

    parser.add_argument(
        "--scan",
        action="store_true",
        help="Perform a system security scan."
    )

    parser.add_argument(
        "--all-processes",
        action="store_true",
        help="Display all collected processes and connections."
    )

    parser.add_argument(
        "--no-network",
        action="store_true",
        help="Disable network connection analysis."
    )

    parser.add_argument(
        "--sample-delay",
        type=validate_sample_delay,
        default=DEFAULT_SAMPLE_DELAY,
        metavar="SECONDS",
        help=(
            "Delay before the second PID enumeration "
            "sample (default: 0.25 seconds)."
        )
    )

    parser.add_argument(
        "--json",
        metavar="FILE",
        help="Export scan results to a new JSON file."
    )

    parser.add_argument(
        "--include-command-lines",
        action="store_true",
        help=(
            "Include process command-line arguments in "
            "the JSON report. May expose sensitive data."
        )
    )

    return parser


def main(argv: list[str] | None = None) -> int:
    """Execute the command-line application."""

    parser = build_parser()

    if argv is None:
        argv = sys.argv[1:]

    if not argv:
        parser.print_help()
        return EXIT_SUCCESS

    args = parser.parse_args(argv)

    if not args.scan:
        parser.error("--scan is required for scan options.")

    if args.include_command_lines and not args.json:
        parser.error(
            "--include-command-lines requires --json."
        )

    if platform.system() != "Linux":
        print(
            "Error: ProcessXTrace currently supports Linux only.",
            file=sys.stderr
        )

        return EXIT_ERROR

    try:
        from rich.console import Console
        from rich.text import Text

        from processxtrace.scanner import scan_system

        from processxtrace.reporter import (
            render_report,
            export_json,
            safe_text
        )

        console = Console()
        error_console = Console(stderr=True)

    except ImportError as error:
        print(
            f"Unable to load required modules: {ascii(str(error))}",
            file=sys.stderr
        )

        print(
            "Install dependencies using: "
            "python3 -m pip install -r requirements.txt",
            file=sys.stderr
        )

        return EXIT_ERROR

    try:
        with console.status(
            "[bold cyan]Scanning system processes...[/bold cyan]",
            spinner="dots"
        ):

            result = scan_system(
                sample_delay=args.sample_delay,
                include_network=not args.no_network
            )

        render_report(
            result=result,
            show_processes=args.all_processes,
            console=console
        )

        if args.json:

            output_path = export_json(
                result=result,
                output_path=args.json,
                include_command_lines=args.include_command_lines
            )

            message = Text(
                "\nJSON report saved: ",
                style="bold green"
            )

            message.append_text(
                safe_text(output_path)
            )

            console.print(message)

        if result.total_findings > 0:
            return EXIT_FINDINGS

        return EXIT_SUCCESS

    except KeyboardInterrupt:

        error_console.print(
            "\n[yellow]Scan interrupted by user.[/yellow]"
        )

        return EXIT_INTERRUPTED

    except FileExistsError:

        error_console.print(
            "[red]Error: The output file already exists. "
            "Choose a different filename.[/red]"
        )

        return EXIT_ERROR

    except PermissionError as error:

        message = Text(
            "Permission error: ",
            style="bold red"
        )

        message.append_text(
            safe_text(error)
        )

        error_console.print(message)

        return EXIT_ERROR

    except (OSError, RuntimeError, ValueError) as error:

        message = Text(
            "Execution error: ",
            style="bold red"
        )

        message.append_text(
            safe_text(error)
        )

        error_console.print(message)

        return EXIT_ERROR
