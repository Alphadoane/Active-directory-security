# Active Directory Security Audit Engine 🛡️

An elite, automated, and aggressively comprehensive Active Directory security assessment tool. It performs deep, read-only reconnaissance via LDAP to identify critical misconfigurations, scores them mathematically, maps them to the MITRE ATT&CK framework, and generates actionable exploitation and remediation guidance.

## Features

- **Direct Active Directory Connectivity**: Connects securely via LDAP/LDAPS (`ldap3`) with support for automatic Domain Controller (DC) discovery.
- **Elite Vulnerability Scanning**:
  - Kerberoastable & AS-REP Roastable accounts
  - Stale Privileged Accounts and Inactive users
  - GPOs with risky permissions
  - **Kerberos Delegation**: Unconstrained, Constrained, and Resource-Based Constrained Delegation (RBCD).
  - **DCSync ACLs**: Identifies non-standard accounts with `DS-Replication-Get-Changes` rights on the Domain root.
  - **Active Directory Certificate Services (ADCS)**: Detects vulnerable certificate templates (e.g., ESC1 - Enrollee Supplies Subject).
- **Attack Path Modeling**: Analyzes findings to construct high-probability attack paths (e.g., *Unconstrained Delegation → Spooler Abuse → Domain Admin*).
- **Auto-Remediation Generation**: Generates a customized, execution-ready PowerShell script (`remediate_ad.ps1`) to instantly fix identified vulnerabilities using ActiveDirectory PS cmdlets.
- **Executive HTML Reports**: Automatically generates a self-contained, dark-themed HTML report complete with risk gauges, issue details, and copy-paste ready **Exploitation Commands** for red-team operations (e.g., `Rubeus.exe`, `mimikatz.exe`, `Certify.exe`).

## Installation

Ensure you have Python 3.8+ installed.

1. Clone or download this repository.
2. Install the required dependencies:

```bash
pip install -r requirements.txt
```
*(Requires `ldap3` and `dnspython`)*

## Usage

The engine is designed to be run from either a domain-joined machine or an external machine with network line-of-sight to a Domain Controller.

### 1. Auto-Discovery (Easiest)
If running from a domain-joined Windows machine, the engine can automatically locate your DC and domain name:

```bash
python main.py --auto-discover --user <your_username> --auto-remediate
```
*(You will be securely prompted for your password)*

### 2. Manual Connection
To specify the DC and domain explicitly:

```bash
python main.py --server DC01.corp.local --domain corp.local --user auditor --auto-remediate
```

### Command-Line Arguments

- `--auto-discover` : Auto-detect the DC and domain from the local machine environment.
- `--server` : DC hostname or IP address.
- `--domain` : Domain FQDN (e.g., `corp.local`).
- `--user` : AD Username (without domain prefix).
- `--password` : AD Password (omit to be securely prompted).
- `--auto-remediate` : Generates a `remediate_ad.ps1` script to fix vulnerabilities.
- `--output-dir` : Directory to save the reports (default: `reports/`).
- `--verbose` : Enable debug logging.

## Remediation

When you pass the `--auto-remediate` flag, the engine will create a `remediate_ad.ps1` script in the `reports\` folder.

**⚠️ WARNING:** This generated script contains aggressive commands (e.g., `Set-ADUser`, `Disable-ADAccount`) to alter AD attributes. Always review manually before running it on a production Active Directory environment using RSAT Tools.

## Project Structure

- `main.py` - CLI Entry point.
- `ad_connector.py` - LDAP authentication, DNS SRV auto-discovery.
- `enumerator.py` - AD search queries and data extraction.
- `risk_engine.py` - Vulnerability categorization, risk scoring, and evidence collection.
- `attack_path.py` - Threat modeling (MITRE ATT&CK mappings).
- `auto_remediator.py` - PowerShell remediation script generation.
- `report_generator.py` - HTML report generation (using Jinja2 if available, or fallback strings).

## Disclaimer

This tool is intended for **authorized security auditing and defensive purposes only**. Do not use against networks you do not own or have explicit permission to test.
