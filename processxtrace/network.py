
"""
ProcessXTrace - Network Connection Analysis.

Collects TCP and UDP connections and associates them
with running Linux processes.

Author: Rush-pent
License: MIT
"""

import os
import socket

import psutil

from processxtrace.models import NetworkConnection


def get_protocol(
    family: int,
    socket_type: int
) -> str:
    """Identify the connection protocol and IP version."""

    if socket_type == socket.SOCK_STREAM:
        protocol = "TCP"

    elif socket_type == socket.SOCK_DGRAM:
        protocol = "UDP"

    else:
        protocol = "UNKNOWN"

    if family == socket.AF_INET6:
        protocol += "6"

    return protocol


def collect_network_connections() -> tuple[
    list[NetworkConnection],
    list[str]
]:
    """Collect system-wide IPv4 and IPv6 connections."""

    connections = []
    warnings = []

    if os.geteuid() != 0:
        warnings.append(
            "Network visibility may be incomplete "
            "without elevated privileges."
        )

    try:
        raw_connections = psutil.net_connections(
            kind="inet"
        )

    except (psutil.Error, OSError) as error:
        warnings.append(
            f"Unable to collect network connections: {error}"
        )

        return connections, warnings

    for connection in raw_connections:

        if not connection.laddr:
            continue

        protocol = get_protocol(
            connection.family,
            connection.type
        )

        local_address = connection.laddr.ip
        local_port = connection.laddr.port

        remote_address = None
        remote_port = None

        if connection.raddr:
            remote_address = connection.raddr.ip
            remote_port = connection.raddr.port

        status = connection.status

        if status == psutil.CONN_NONE:
            status = None

        elif hasattr(status, "value"):
            status = status.value

        connections.append(
            NetworkConnection(
                protocol=protocol,
                local_address=local_address,
                local_port=local_port,
                remote_address=remote_address,
                remote_port=remote_port,
                status=status,
                pid=connection.pid
            )
        )

    unidentified_connections = sum(
        1 for connection in connections
        if connection.pid is None
    )

    if unidentified_connections:
        warnings.append(
            f"{unidentified_connections} network connection(s) "
            "could not be associated with a process ID."
        )

    return connections, warnings


def group_connections_by_pid(
    connections: list[NetworkConnection]
) -> dict[int, list[NetworkConnection]]:
    """Group collected network connections by process ID."""

    grouped = {}

    for connection in connections:

        if connection.pid is None:
            continue

        grouped.setdefault(
            connection.pid,
            []
        ).append(connection)

    return grouped


def get_listening_connections(
    connections: list[NetworkConnection]
) -> list[NetworkConnection]:
    """Return TCP connections in listening state."""

    return [
        connection
        for connection in connections
        if connection.status == "LISTEN"
    ]


def get_established_connections(
    connections: list[NetworkConnection]
) -> list[NetworkConnection]:
    """Return established TCP connections."""

    return [
        connection
        for connection in connections
        if connection.status == "ESTABLISHED"
    ]


def get_unattributed_connections(
    connections: list[NetworkConnection]
) -> list[NetworkConnection]:
    """Return connections without an identifiable process ID."""

    return [
        connection
        for connection in connections
        if connection.pid is None
    ]


def is_loopback_connection(
    connection: NetworkConnection
) -> bool:
    """Check whether the remote endpoint is a loopback address."""

    from ipaddress import ip_address

    if connection.remote_address is None:
        return False

    try:
        address = ip_address(
            connection.remote_address
        )

        return address.is_loopback

    except ValueError:
        return False


def is_external_connection(
    connection: NetworkConnection
) -> bool:
    """Check whether the remote endpoint is globally routable."""

    from ipaddress import ip_address

    if connection.remote_address is None:
        return False

    try:
        address = ip_address(
            connection.remote_address
        )

        return (
            address.is_global
            and not address.is_multicast
        )

    except ValueError:
        return False
