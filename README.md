# SentinelScan

**Local-first DevSecOps and Cloud Security Assessment CLI**

SentinelScan is a command-line security assessment tool designed to help developers identify security weaknesses across source code, dependencies, infrastructure configurations, containers, cloud-related configurations, and other security domains.

It brings multiple security checks into a single CLI workflow and provides findings, severity classifications, security posture scoring, and prioritized remediation guidance.

> **Project status:** Alpha — v1.3.0

---

## Features

SentinelScan provides security assessment capabilities across multiple domains:

| Scanner | Description |
|---|---|
| **Secrets** | Detects potentially exposed secrets, credentials, tokens, and sensitive values in source files. |
| **SAST** | Identifies potentially insecure coding patterns through static source-code analysis. |
| **IaC** | Analyzes Infrastructure-as-Code configurations for security misconfigurations. |
| **SCA** | Checks project dependencies for known vulnerabilities. |
| **Docker** | Identifies Dockerfile and container configuration weaknesses. |
| **Kubernetes** | Analyzes Kubernetes configuration manifests for potential security issues. |
| **AWS** | Performs security checks on supported AWS-related configurations. |
| **DAST** | Provides dynamic/web security assessment capabilities. |
| **Network** | Performs supported network security checks. |
| **Graph** | Provides security relationship and graph-based analysis capabilities. |
| **Paths** | Analyzes potential security and attack paths. |
| **Posture** | Aggregates security findings into a posture report with scoring and prioritized remediation guidance. |

### Security posture assessment

The posture scanner provides:

- Overall security score
- Security grade
- Findings summary
- Domain-wise score breakdown
- Severity distribution
- Score deduction explainability
- Prioritized remediation guidance
- Potential attack-path risk information

---

## Installation

### Requirements

- Python 3.11 or newer
- Windows, Linux, or macOS
- pip

### Install from TestPyPI

SentinelScan is currently published on **TestPyPI** for testing and validation.

```bash
python -m pip install --index-url https://test.pypi.org/simple/ --extra-index-url https://pypi.org/simple sentinelscan-lakxya
```

### Verify installation

```bash
sentinelscan --version
```

```bash
sentinelscan --help
```

---

## Usage

Run SentinelScan from the root directory of the project you want to assess.

### Full security assessment

```bash
sentinelscan scan .
```

### Security posture report

```bash
sentinelscan posture .
```

### Individual scanners

```bash
sentinelscan secrets .
```

```bash
sentinelscan sast .
```

```bash
sentinelscan iac .
```

```bash
sentinelscan sca .
```

```bash
sentinelscan docker .
```

```bash
sentinelscan k8s .
```

```bash
sentinelscan aws .
```

```bash
sentinelscan dast .
```

```bash
sentinelscan network .
```

```bash
sentinelscan graph .
```

```bash
sentinelscan paths .
```

Use the command help to see the available options for each scanner:

```bash
sentinelscan <command> --help
```

---

## Example: Security Posture Report

Example output from an assessment against a vulnerable training repository:

```text
==================================================
     SentinelScan Posture & Remediation Report
==================================================

SECURITY POSTURE SUMMARY
  Overall Score     : 82.3 / 100.0
  Security Grade    : B
  Total Findings   : 34

DOMAIN BREAKDOWN
--------------------------------------------------
  [secret]      100.0 / 100  |  0 findings
  [sast]         92.0 / 100  |  1 finding
  [iac]          62.0 / 100  |  6 findings
  [sca]          10.0 / 100  | 24 findings
  [container]     90.0 / 100  |  3 findings
  [kubernetes]  100.0 / 100  |  0 findings
  [cloud]      100.0 / 100  |  0 findings
  [dast]       100.0 / 100  |  0 findings
  [network]    100.0 / 100  |  0 findings

EXECUTION COMPLETED.
```

*Example results from a test assessment. Findings and scores vary depending on the target project and scanner coverage.*

---

## How It Works

SentinelScan analyzes the target project using its supported security scanners.

```text
             Target Project
                   |
                   v
             SentinelScan CLI
                   |
      +------------+------------+
      |            |            |
      v            v            v
    SAST          SCA           IaC
      |            |            |
      v            v            v
  Source Code  Dependencies  Infrastructure
      |            |            |
      +------------+------------+
                   |
                   v
           Security Findings
                   |
                   v
       Posture & Risk Assessment
                   |
                   v
       Prioritized Remediation Report
```

---

## Example Security Issues

SentinelScan is designed to identify issues such as:

- Potentially exposed credentials and secrets
- Unsafe source-code patterns
- Vulnerable software dependencies
- Publicly exposed cloud resources
- Insecure infrastructure configurations
- Container hardening weaknesses
- Kubernetes configuration risks
- Potential attack-path relationships

Detection coverage depends on the implemented rules, supported file formats, target structure, and scanner configuration.

---

## Project Structure

```text
SentinelScan/
├── src/
│   └── sentinelscan/
├── tests/
├── docs/
├── examples/
├── pyproject.toml
├── README.md
├── LICENSE
├── CONTRIBUTING.md
└── IMPLEMENTATION.md
```

---

## Development

Clone the repository:

```bash
git clone https://github.com/Lakxya/SentinelScan.git
cd SentinelScan
```

Create a virtual environment:

```bash
python -m venv .venv
```

Activate it:

**Windows — Git Bash**

```bash
source .venv/Scripts/activate
```

**Linux / macOS**

```bash
source .venv/bin/activate
```

Install the project in editable mode with development dependencies:

```bash
python -m pip install -e ".[dev]"
```

Run tests:

```bash
python -m pytest
```

Run linting:

```bash
ruff check .
```

Run type checking:

```bash
mypy src/sentinelscan
```

---

## Security & Responsible Use

SentinelScan is intended to support authorized security assessment, defensive security engineering, and software security improvement.

- Only scan systems, repositories, infrastructure, and networks you own or have explicit permission to assess.
- Review findings before making remediation changes.
- Automated analysis may produce false positives or miss vulnerabilities.
- A high security score does not guarantee that a project is secure.
- Dynamic and network-related checks may interact with their targets; understand the selected scanner's behavior and options before running it.

SentinelScan is an assessment aid, not a substitute for a comprehensive security review.

---

## Limitations

SentinelScan is currently in Alpha.

- Detection coverage is continuously being tested and improved.
- Not every vulnerability or misconfiguration can be detected automatically.
- Findings should be manually validated.
- Scoring is an assessment indicator, not a certification or guarantee.
- Features and scanner coverage may change between releases.

---

## Contributing

Contributions, bug reports, feature suggestions, test cases, and documentation improvements are welcome.

Please see [CONTRIBUTING.md](CONTRIBUTING.md) for contribution guidelines.

When reporting a detection issue, include the scanner, rule ID (if available), a sanitized example, and the expected behavior.

---

## License

SentinelScan is licensed under the **MIT License**.

See [LICENSE](LICENSE) for details.

---

## Author & Project

**GitHub:** [Lakxya/SentinelScan](https://github.com/Lakxya/SentinelScan)

Built as an open-source security engineering project focused on DevSecOps, cloud security, and automated security assessment.
