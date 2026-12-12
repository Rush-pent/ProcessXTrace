
<div align="center">

<img src="assets/banner.png" alt="ProcessXTrace Banner" width="100%">

# ProcessXTrace

### Look beyond the process list.

![Version](https://img.shields.io/badge/Version-1.0.0-blueviolet)
![Python](https://img.shields.io/badge/Python-3.10%2B-blue)
![Platform](https://img.shields.io/badge/Platform-Linux-orange)
![License](https://img.shields.io/badge/License-MIT-green)
![Security](https://img.shields.io/badge/Security-Blue%20Team-red)
![Mode](https://img.shields.io/badge/Mode-Read%20Only-cyan)
![Status](https://img.shields.io/badge/Status-Initial%20Release-blueviolet)

**Linux Process Security Analysis Tool**

Process Enumeration | Threat Hunting | Network Analysis | Security Reporting

</div>

---

## Overview

ProcessXTrace is an open-source Linux security analysis
tool designed to identify suspicious process execution
patterns, process visibility discrepancies, deleted
executables, memory-backed executables, and associated
network activity.

The project combines process information collected
directly from the Linux `/proc` filesystem with
information provided by the `psutil` library.

ProcessXTrace is designed for security analysts,
threat hunters, system administrators, cybersecurity
students, and Linux enthusiasts.

It operates as a read-only diagnostic tool and does
not terminate processes or modify system configurations.

---

## Features

- Direct Linux procfs process enumeration.
- Cross-view process visibility comparison.
- Consecutive PID sampling.
- Process identity verification.
- Deleted executable detection.
- Temporary directory execution detection.
- Memory-backed executable detection.
- TCP and UDP connection analysis.
- IPv4 and IPv6 support.
- External network activity correlation.
- Process-to-network connection mapping.
- Security findings with unique rule identifiers.
- Severity classification.
- Security recommendations.
- Terminal injection protection.
- Rich terminal interface.
- JSON report export.
- Restrictive report file permissions.
- Protection against accidental report overwriting.
- Command-line interface.
- Automated unit tests.
- No external API requirements.
- No telemetry implemented.

---

## Detection Rules

| Rule ID | Description | Severity |
|---------|-------------|----------|
| PXT-001 | Process missing from psutil enumeration | MEDIUM |
| PXT-002 | Process missing from procfs enumeration | MEDIUM |
| PXT-003 | Deleted executable | LOW / MEDIUM |
| PXT-004 | Temporary directory execution | LOW / MEDIUM |
| PXT-005 | Memory-backed executable | LOW |
| PXT-006 | Execution anomaly combined with external network activity | MEDIUM |

Security findings are indicators that require further
investigation. They do not automatically confirm
malicious activity or system compromise.

---

## How It Works

```mermaid
flowchart TD
    A[ProcessXTrace CLI] --> B[Scan Engine]
    B --> C[Procfs Enumeration]
    B --> D[Psutil Enumeration]
    C --> E[Process Information Collection]
    D --> E
    E --> F[Network Connection Analysis]
    F --> G[Second PID Sample]
    G --> H[Cross-View Comparison]
    H --> I[Process Identity Verification]
    I --> J[Security Detection Engine]
    J --> K[Security Findings]
    K --> L[Terminal Report]
    K --> M[Optional JSON Report]
```

ProcessXTrace collects process identifiers from two
enumeration methods, gathers process metadata,
analyzes network connections, and applies a set
of security detection rules.

Two consecutive PID samples help reduce false
positives caused by normal process creation and
termination.

---

## Project Structure

```text
ProcessXTrace/
├── assets/
│   └── banner.png
├── processxtrace/
│   ├── __init__.py
│   ├── cli.py
│   ├── detector.py
│   ├── models.py
│   ├── network.py
│   ├── procfs.py
│   ├── reporter.py
│   └── scanner.py
├── tests/
│   └── test_core.py
├── main.py
├── requirements.txt
├── README.md
├── LICENSE
└── .gitignore
```

---

## Requirements

- Linux operating system
- Python 3.10 or later
- pip
- Python virtual environment (recommended)

### Dependencies

| Library | Purpose |
|---------|---------|
| psutil | Process enumeration and network analysis |
| Rich | Terminal interface and security reporting |

All other dependencies are included in the Python
standard library.

---

## Installation

Clone the repository:

```bash
git clone https://github.com/Rush-pent/ProcessXTrace.git
```

Enter the project directory:

```bash
cd ProcessXTrace
```

Create a virtual environment:

```bash
python3 -m venv .venv
```

Activate the virtual environment:

```bash
source .venv/bin/activate
```

Install the required dependencies:

```bash
python -m pip install -r requirements.txt
```

Verify the installation:

```bash
python main.py --version
```

---

## Usage

### Display Help

```bash
python main.py --help
```

### Display Version

```bash
python main.py --version
```

### Standard Security Scan

```bash
python main.py --scan
```

### Complete Process Report

```bash
python main.py --scan --all-processes
```

### Disable Network Analysis

```bash
python main.py --scan --no-network
```

### Custom Sampling Delay

```bash
python main.py --scan --sample-delay 1
```

### Export JSON Report

```bash
python main.py --scan --json report.json
```

### Include Process Command Lines

```bash
python main.py --scan --json report.json --include-command-lines
```

Warning: Process command-line arguments may contain
passwords, access tokens, or other sensitive information.

### Scan with Elevated Privileges

After reviewing the source code and installed dependencies:

```bash
sudo .venv/bin/python main.py --scan
```

Elevated privileges may improve process and network
visibility but do not guarantee complete visibility.

---

## Command-Line Arguments

| Argument | Description |
|----------|-------------|
| `--help` | Display available commands |
| `--version` | Display application version |
| `--scan` | Perform a security scan |
| `--all-processes` | Display all collected processes |
| `--no-network` | Disable network analysis |
| `--sample-delay` | Configure the PID sampling delay |
| `--json FILE` | Export results to a new JSON file |
| `--include-command-lines` | Include command-line arguments in JSON |

---

## Process Information

ProcessXTrace collects available information including:

- Process ID (PID)
- Parent Process ID (PPID)
- Process name
- Username
- User ID (UID)
- Process state
- Executable path
- Working directory
- Process creation timestamp
- Command-line arguments
- Deleted executable status
- Enumeration sources
- Associated network connections

Unavailable information is not automatically
classified as suspicious.

---

## Network Analysis

The network analysis module supports:

- TCP connections
- UDP sockets
- IPv4 addresses
- IPv6 addresses
- Local endpoints
- Remote endpoints
- Listening sockets
- Established connections
- External address classification
- Process ID association

ProcessXTrace does not perform active network scans,
packet interception, or connections to remote endpoints.

---

## Security Severity Levels

| Severity | Description |
|----------|-------------|
| INFO | Informational observation |
| LOW | Minor security anomaly |
| MEDIUM | Requires further investigation |
| HIGH | Significant security anomaly |
| CRITICAL | Serious security issue |

The current detection rules generate LOW and MEDIUM
findings. Higher severity levels are reserved for
future detection capabilities.

---

## JSON Reporting

ProcessXTrace supports structured JSON exports
containing:

- System information
- Scan timestamps
- Scan duration
- Process metadata
- Network connections associated with collected processes
- Security findings
- Detection evidence
- Security recommendations
- Severity statistics
- Scan warnings

JSON reports are created with restrictive file
permissions and existing files are not overwritten.

Process command-line arguments are excluded
from JSON reports by default.

Reports are stored locally and are not encrypted.

---

## Exit Codes

| Code | Description |
|------|-------------|
| 0 | No findings detected, or informational command |
| 1 | One or more security findings detected |
| 2 | Execution or argument error |
| 130 | Execution interrupted by the user |

An exit code of 0 does not guarantee that the
system is free from security threats.

---

## Testing

ProcessXTrace includes 43 unit tests covering:

- Process visibility comparisons
- Persistent and transient PID discrepancies
- Security detection rules
- Network utilities
- Data models
- JSON serialization
- Report file permissions
- Report overwrite protection
- Terminal sanitization
- CLI argument parsing

Run the test suite:

```bash
python -m unittest discover -s tests -v
```

---

## Security and Privacy

ProcessXTrace is designed to operate as a local,
non-invasive security analysis tool.

- No implemented telemetry.
- No external API communication.
- No automatic data transmission.
- No process termination.
- No kernel modifications.
- No automatic remediation.
- No packet interception.
- No persistent background service.
- No automatic report creation.

Users should review exported reports before sharing
them publicly, as they may contain sensitive system
and network information.

---

## Limitations

ProcessXTrace operates entirely in user space.

Both direct procfs enumeration and psutil rely on
information provided by the Linux operating system.

These enumeration methods are not independent
sources of kernel-level evidence.

A compromised kernel may manipulate the information
returned to user-space applications.

ProcessXTrace cannot guarantee the detection of:

- Kernel-level rootkits.
- Advanced process hiding techniques.
- Hypervisor-level compromises.
- Firmware-level malware.
- All forms of fileless malware.
- Processes that start and terminate between samples.

Process information and network visibility may also
be affected by permissions, namespaces, and normal
system activity.

Detection rules are heuristic and may produce
false positives or false negatives.

ProcessXTrace should be used as an additional
investigation tool, not as a replacement for an
EDR, antivirus, or dedicated forensic platform.

---

## Roadmap

Potential future improvements:

- [ ] Executable SHA-256 hashing
- [ ] Process baseline comparison
- [ ] Process tree visualization
- [ ] CPU and memory usage analysis
- [ ] Suspicious parent-child relationship detection
- [ ] Additional process enumeration methods
- [ ] Custom detection rules
- [ ] CSV report export
- [ ] Continuous process monitoring
- [ ] SIEM integration
- [ ] Expanded integration testing
- [ ] Digital forensic capabilities

---

## Disclaimer

ProcessXTrace is intended for educational purposes,
defensive security, threat hunting, and authorized
system analysis.

Only use this software on systems that you own or
have explicit permission to investigate.

The software is provided without warranties.
Security findings require manual validation.

---

## License

This project is released under the MIT License.

See the [LICENSE](LICENSE) file for details.

---

## Author

**Rush-pent**

Cybersecurity | Python Development | Blue Team | Threat Hunting

GitHub: [Rush-pent](https://github.com/Rush-pent)

---

<div align="center">

### ProcessXTrace

**Look beyond the process list.**

If you find this project useful, consider giving
the repository a star.

Developed by Rush-pent.

</div>
