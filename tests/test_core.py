
"""
ProcessXTrace - Core Unit Tests.

Tests detection rules, process visibility comparisons,
network utilities, data models, CLI validation,
and secure JSON reporting.

Author: Rush-pent
License: MIT
"""

import json
import stat
import socket
import unittest

from pathlib import Path
from tempfile import TemporaryDirectory

from processxtrace.models import (
    ProcessInfo,
    NetworkConnection,
    ScanResult,
    Finding,
    Severity
)

from processxtrace.detector import (
    stable_pid_differences,
    detect_visibility_anomalies,
    detect_process_anomalies,
    detect_findings,
    is_temporary_executable,
    is_memory_backed_executable
)

from processxtrace.network import (
    get_protocol,
    group_connections_by_pid,
    is_external_connection,
    is_loopback_connection,
    get_unattributed_connections,
    get_listening_connections,
    get_established_connections
)

from processxtrace.reporter import (
    export_json,
    safe_text,
    format_endpoint
)

from processxtrace.cli import build_parser


class TestCrossViewDetection(unittest.TestCase):
    """Test process visibility comparison."""

    def test_identical_pid_views(self):

        procfs_only, psutil_only = stable_pid_differences(
            {1, 100, 200},
            {1, 100, 200},
            {1, 100, 200},
            {1, 100, 200}
        )

        self.assertEqual(procfs_only, set())
        self.assertEqual(psutil_only, set())

    def test_persistent_procfs_difference(self):

        procfs_only, psutil_only = stable_pid_differences(
            {1, 100, 500},
            {1, 100},
            {1, 100, 500},
            {1, 100}
        )

        self.assertEqual(procfs_only, {500})
        self.assertEqual(psutil_only, set())

    def test_persistent_psutil_difference(self):

        procfs_only, psutil_only = stable_pid_differences(
            {1, 100},
            {1, 100, 600},
            {1, 100},
            {1, 100, 600}
        )

        self.assertEqual(procfs_only, set())
        self.assertEqual(psutil_only, {600})

    def test_transient_difference(self):

        procfs_only, psutil_only = stable_pid_differences(
            {1, 100, 500},
            {1, 100},
            {1, 100},
            {1, 100}
        )

        self.assertEqual(procfs_only, set())
        self.assertEqual(psutil_only, set())

    def test_visibility_findings(self):

        findings = detect_visibility_anomalies(
            {500},
            {600}
        )

        self.assertEqual(len(findings), 2)

        self.assertEqual(
            {finding.rule_id for finding in findings},
            {"PXT-001", "PXT-002"}
        )


class TestProcessDetection(unittest.TestCase):
    """Test process security detection rules."""

    def test_normal_process(self):

        process = ProcessInfo(
            pid=100,
            name="python3",
            executable="/usr/bin/python3"
        )

        self.assertEqual(
            detect_process_anomalies(process),
            []
        )

    def test_missing_executable(self):

        process = ProcessInfo(
            pid=101,
            executable=None
        )

        self.assertEqual(
            detect_process_anomalies(process),
            []
        )

    def test_deleted_executable(self):

        process = ProcessInfo(
            pid=102,
            executable="/usr/bin/example (deleted)",
            executable_deleted=True
        )

        findings = detect_process_anomalies(process)

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_id, "PXT-003")
        self.assertEqual(findings[0].severity, Severity.LOW)

    def test_temporary_executable(self):

        process = ProcessInfo(
            pid=103,
            executable="/tmp/example",
            uid=1000
        )

        findings = detect_process_anomalies(process)

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_id, "PXT-004")
        self.assertEqual(findings[0].severity, Severity.LOW)

    def test_root_temporary_executable(self):

        process = ProcessInfo(
            pid=104,
            executable="/dev/shm/example",
            uid=0
        )

        findings = detect_process_anomalies(process)

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_id, "PXT-004")
        self.assertEqual(findings[0].severity, Severity.MEDIUM)

    def test_memory_backed_executable(self):

        process = ProcessInfo(
            pid=105,
            executable="/memfd:example (deleted)",
            executable_deleted=True
        )

        findings = detect_process_anomalies(process)

        self.assertEqual(
            {finding.rule_id for finding in findings},
            {"PXT-005"}
        )

    def test_external_network_correlation(self):

        process = ProcessInfo(
            pid=106,
            executable="/tmp/example",
            uid=1000,
            connections=[
                NetworkConnection(
                    protocol="TCP",
                    local_address="192.168.1.10",
                    local_port=45000,
                    remote_address="8.8.8.8",
                    remote_port=443,
                    status="ESTABLISHED",
                    pid=106
                )
            ]
        )

        findings = detect_process_anomalies(process)

        self.assertEqual(
            {finding.rule_id for finding in findings},
            {"PXT-004", "PXT-006"}
        )

    def test_local_network_correlation(self):

        process = ProcessInfo(
            pid=107,
            executable="/tmp/example",
            connections=[
                NetworkConnection(
                    protocol="TCP",
                    local_address="192.168.1.10",
                    local_port=45000,
                    remote_address="192.168.1.20",
                    remote_port=443,
                    status="ESTABLISHED",
                    pid=107
                )
            ]
        )

        findings = detect_process_anomalies(process)

        self.assertNotIn(
            "PXT-006",
            {finding.rule_id for finding in findings}
        )

    def test_temporary_path_detection(self):

        self.assertTrue(
            is_temporary_executable("/tmp/example")
        )

        self.assertFalse(
            is_temporary_executable("/usr/bin/example")
        )

        self.assertFalse(
            is_temporary_executable("/tmp-example/file")
        )

    def test_memory_path_detection(self):

        self.assertTrue(
            is_memory_backed_executable("/memfd:example")
        )

        self.assertFalse(
            is_memory_backed_executable("/usr/bin/example")
        )

    def test_findings_sorted_by_severity(self):

        processes = [
            ProcessInfo(
                pid=200,
                executable="/tmp/example",
                uid=1000
            ),
            ProcessInfo(
                pid=201,
                executable="/tmp/example",
                uid=0
            )
        ]

        findings = detect_findings(processes)

        self.assertEqual(len(findings), 2)

        self.assertEqual(
            findings[0].severity,
            Severity.MEDIUM
        )

        self.assertEqual(
            findings[1].severity,
            Severity.LOW
        )


class TestNetworkUtilities(unittest.TestCase):
    """Test network classification and connection grouping."""

    def setUp(self):

        self.connection = NetworkConnection(
            protocol="TCP",
            local_address="192.168.1.10",
            local_port=45000,
            remote_address="8.8.8.8",
            remote_port=443,
            status="ESTABLISHED",
            pid=100
        )

    def test_tcp_protocol(self):

        self.assertEqual(
            get_protocol(
                socket.AF_INET,
                socket.SOCK_STREAM
            ),
            "TCP"
        )

    def test_udp_ipv6_protocol(self):

        self.assertEqual(
            get_protocol(
                socket.AF_INET6,
                socket.SOCK_DGRAM
            ),
            "UDP6"
        )

    def test_external_address(self):

        self.assertTrue(
            is_external_connection(self.connection)
        )

    def test_private_address(self):

        self.connection.remote_address = "192.168.1.20"

        self.assertFalse(
            is_external_connection(self.connection)
        )

    def test_loopback_address(self):

        self.connection.remote_address = "127.0.0.1"

        self.assertTrue(
            is_loopback_connection(self.connection)
        )

        self.assertFalse(
            is_external_connection(self.connection)
        )

    def test_ipv6_loopback(self):

        self.connection.remote_address = "::1"

        self.assertTrue(
            is_loopback_connection(self.connection)
        )

    def test_invalid_address(self):

        self.connection.remote_address = "invalid-address"

        self.assertFalse(
            is_external_connection(self.connection)
        )

    def test_group_connections(self):

        grouped = group_connections_by_pid(
            [self.connection]
        )

        self.assertIn(100, grouped)

        self.assertEqual(
            grouped[100],
            [self.connection]
        )

    def test_unattributed_connection(self):

        self.connection.pid = None

        connections = get_unattributed_connections(
            [self.connection]
        )

        self.assertEqual(len(connections), 1)

        self.assertEqual(
            group_connections_by_pid(connections),
            {}
        )

    def test_listening_connection(self):

        self.connection.status = "LISTEN"

        self.assertEqual(
            get_listening_connections([self.connection]),
            [self.connection]
        )

    def test_established_connection(self):

        self.assertEqual(
            get_established_connections([self.connection]),
            [self.connection]
        )


class TestDataModels(unittest.TestCase):
    """Test scan result properties and serialization."""

    def setUp(self):

        self.result = ScanResult(
            hostname="test-host",
            operating_system="Linux",
            kernel_version="test-kernel"
        )

    def test_empty_scan_result(self):

        self.assertEqual(self.result.total_processes, 0)
        self.assertEqual(self.result.total_findings, 0)
        self.assertIsNone(self.result.highest_severity)

    def test_process_count(self):

        self.result.processes.append(
            ProcessInfo(pid=100)
        )

        self.assertEqual(
            self.result.total_processes,
            1
        )

    def test_severity_counts(self):

        self.result.findings.append(
            Finding(
                rule_id="TEST-001",
                title="Test finding",
                description="Unit test",
                severity=Severity.MEDIUM
            )
        )

        self.assertEqual(
            self.result.severity_counts["MEDIUM"],
            1
        )

        self.assertEqual(
            self.result.highest_severity,
            Severity.MEDIUM
        )

    def test_serialization(self):

        data = self.result.to_dict()

        self.assertEqual(
            data["hostname"],
            "test-host"
        )

        self.assertIn("severity_counts", data)

        json.dumps(data)

    def test_independent_mutable_fields(self):

        first = ProcessInfo(pid=100)
        second = ProcessInfo(pid=200)

        first.command_line.append("example")

        self.assertEqual(second.command_line, [])


class TestReporter(unittest.TestCase):
    """Test terminal safety and JSON export."""

    def setUp(self):

        self.result = ScanResult(
            hostname="test-host",
            operating_system="Linux",
            kernel_version="test-kernel",
            processes=[
                ProcessInfo(
                    pid=100,
                    name="example",
                    command_line=["example", "--test"]
                )
            ]
        )

    def test_ipv4_endpoint(self):

        self.assertEqual(
            format_endpoint("127.0.0.1", 8080),
            "127.0.0.1:8080"
        )

    def test_ipv6_endpoint(self):

        self.assertEqual(
            format_endpoint("::1", 8080),
            "[::1]:8080"
        )

    def test_terminal_sanitization(self):

        content = safe_text(
            "\x1b[31mexample"
        ).plain

        self.assertNotIn("\x1b", content)

    def test_markup_preserved_as_text(self):

        content = safe_text("[red]example[/red]")

        self.assertEqual(
            content.plain,
            "[red]example[/red]"
        )

    def test_json_export(self):

        with TemporaryDirectory() as directory:

            path = Path(directory) / "report.json"

            export_json(self.result, path)

            data = json.loads(
                path.read_text(encoding="utf-8")
            )

            self.assertEqual(data["total_processes"], 1)

            self.assertNotIn(
                "command_line",
                data["processes"][0]
            )

    def test_json_with_command_lines(self):

        with TemporaryDirectory() as directory:

            path = Path(directory) / "report.json"

            export_json(
                self.result,
                path,
                include_command_lines=True
            )

            data = json.loads(
                path.read_text(encoding="utf-8")
            )

            self.assertIn(
                "command_line",
                data["processes"][0]
            )

    def test_json_private_permissions(self):

        with TemporaryDirectory() as directory:

            path = Path(directory) / "report.json"

            export_json(self.result, path)

            permissions = stat.S_IMODE(
                path.stat().st_mode
            )

            self.assertEqual(permissions & 0o077, 0)

    def test_prevent_overwrite(self):

        with TemporaryDirectory() as directory:

            path = Path(directory) / "report.json"

            export_json(self.result, path)

            with self.assertRaises(FileExistsError):

                export_json(self.result, path)


class TestCLI(unittest.TestCase):
    """Test command-line argument parsing."""

    def test_scan_argument(self):

        parser = build_parser()

        args = parser.parse_args(["--scan"])

        self.assertTrue(args.scan)

    def test_network_disabled(self):

        parser = build_parser()

        args = parser.parse_args([
            "--scan",
            "--no-network"
        ])

        self.assertTrue(args.no_network)

    def test_custom_sample_delay(self):

        parser = build_parser()

        args = parser.parse_args([
            "--scan",
            "--sample-delay",
            "1.5"
        ])

        self.assertEqual(args.sample_delay, 1.5)


if __name__ == "__main__":
    unittest.main()
