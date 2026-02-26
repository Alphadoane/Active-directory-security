"""
Automated Remediation Script Generator
======================================
Parses risk engine findings and generates an aggressive, execution-ready
ActiveDirectory PowerShell script to automatically fix misconfigurations.
"""
from __future__ import annotations
import logging
import os
from datetime import datetime
from typing import List

log = logging.getLogger(__name__)

class AutoRemediator:
    """Generates remediation PowerShell scripts based on audit findings."""

    def __init__(self, config):
        self.config = config

    def generate_script(self, result: 'RiskResult') -> str:
        """Evaluate findings and return the full content of a PS1 script."""
        log.info("Generating auto-remediation script...")
        script_lines = [
            "# ===========================================================================",
            "# AD SECURITY AUDIT ENGINE - AUTO-REMEDIATION SCRIPT",
            f"# Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
            f"# Target Domain: {result.domain_name}",
            "#",
            "# WARNING: This script makes DIRECT aggressive changes to Active Directory.",
            "# Review all commands carefully before execution. Requires RSAT-AD-PowerShell.",
            "# ===========================================================================",
            "",
            "Import-Module ActiveDirectory",
            ""
        ]

        commands = []

        for finding in result.findings:
            if getattr(finding, "affected", None):
                for target in finding.affected:
                    cmd = self._get_remediation_command(finding, target)
                    if cmd:
                        commands.append((finding, target, cmd))

        if not commands:
            script_lines.append("# No automated remediations available for current findings.")
            return "\n".join(script_lines)

        # Group by category for readability
        categories = {}
        for finding, target, cmd in commands:
            if cmd not in categories.get(finding.category, []):
                 categories.setdefault(finding.category, []).append((finding.title, target, cmd))

        for category, items in categories.items():
            script_lines.append(f"### Category: {category}")
            seen_cmds = set()
            for f_title, target, cmd in items:
                if cmd not in seen_cmds:
                    script_lines.append(f"# Finding: {f_title} on {target}")
                    script_lines.append(cmd)
                    seen_cmds.add(cmd)
            script_lines.append("")

        script_lines.append("Write-Host 'Remediation completed.' -ForegroundColor Green")
        return "\n".join(script_lines)

    def write_script(self, result: 'RiskResult', filename: str = "remediate_ad.ps1") -> str:
        """Write the generated script to a file and return the path."""
        script_content = self.generate_script(result)
        out_dir = self.config.output_dir
        os.makedirs(out_dir, exist_ok=True)
        path = os.path.join(out_dir, filename)
        with open(path, "w", encoding="utf-8") as f:
            f.write(script_content)
        log.info("Auto-remediation script saved to: %s", path)
        return path

    def _get_remediation_command(self, finding: 'Finding', target: str) -> str | None:
        """Map a specific finding to a PowerShell mitigation command."""
        t = finding.title

        if "Stale Domain Admin" in t or "Stale Privileged" in t:
            return f"Disable-ADAccount -Identity '{target}'"
        
        if "Password Never Expires" in t:
            return f"Set-ADUser -Identity '{target}' -PasswordNeverExpires $false"

        if "Weak Kerberos Encryption" in t or "Kerberoastable SPN" in t:
            # Force AES
            return f"Set-ADUser -Identity '{target}' -KerberosEncryptionType AES128,AES256"

        if "Unconstrained Delegation" in t:
            return f"Set-ADUser -Identity '{target}' -TrustedForDelegation $false"

        if "AS-REP Roastable" in t or "No Preauth" in t:
            return f"Set-ADUser -Identity '{target}' -DoesNotRequirePreAuth $false"
            
        if "Dangerous GPO Permission" in t:
            return (f"# Manual remediation required for GPO ACL. Check GPO: '{target}' "
                    f"and remove excessive write permissions.")

        if "DCSync ACL" in t:
             return f"# Manual remediation required for Domain ACL on '{target}'. Remove DS-Replication-Get-Changes rights."

        if "ADCS Misconfiguration" in t:
            return f"# Manual remediation required on CA: '{target}'. Disable ESC1/8 templates."

        return None
