"""
Attack Path Modeling & Privilege Escalation Probability Scoring.
Models likely attacker paths from initial compromise to Domain Admin.
"""
from __future__ import annotations
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional
import logging

log = logging.getLogger(__name__)


@dataclass
class AttackNode:
    """A node in the attack graph."""
    id:          str
    label:       str
    type:        str       # "user", "group", "computer", "domain"
    privileged:  bool = False
    compromised: bool = False   # Starting point


@dataclass
class AttackEdge:
    """An edge representing a privilege escalation technique."""
    source:      str            # node id
    target:      str            # node id
    technique:   str
    mitre_id:    str
    probability: float          # 0.0–1.0
    description: str


@dataclass
class AttackPath:
    """A complete attack path from entry to goal."""
    path_id:     int
    nodes:       List[str]      # sequence of node ids
    edges:       List[str]      # edge descriptions
    goal:        str
    total_probability: float
    risk_label:  str
    description: str


class AttackPathAnalyzer:
    """Models attack paths based on enumeration findings."""

    def __init__(self, config):
        self.config = config

    def analyze(self, enum_data: Dict[str, Any]) -> List[Dict]:
        """Return a list of discovered attack paths as dictionaries."""
        paths = []
        pid = 1

        # Path 1: Kerberoasting → Privilege Escalation
        spns = enum_data.get("spns", [])
        priv_spns = [s for s in spns if s.get("privileged") and s.get("encryptionType") in ("RC4-HMAC", "DES")]
        if priv_spns:
            paths.append(self._fmt_path(
                pid=pid,
                nodes=["Low-Privilege User", "Request TGS", f"Crack {priv_spns[0]['samAccountName']} Hash", "Domain Admin"],
                technique="Kerberoasting → Privileged Account Compromise",
                mitre_id="T1558.003",
                probability=0.87,
                risk_label="CRITICAL",
                description=f"Attacker requests TGS for SPN '{priv_spns[0]['spn']}' (RC4, privileged). "
                            "Offline cracking yields DA credentials.",
            ))
            pid += 1

        # Path 2: Stale DA + Pass-the-Ticket
        stale = enum_data.get("stale_accounts", [])
        stale_priv = [a for a in stale if a.get("memberOf") and a.get("enabled")]
        if stale_priv:
            paths.append(self._fmt_path(
                pid=pid,
                nodes=["Compromised Workstation", f"Dump {stale_priv[0]['samAccountName']} Credentials", "DA Privilege"],
                technique="Credential Dumping (LSASS) → Stale DA Account",
                mitre_id="T1003.001",
                probability=0.82,
                risk_label="CRITICAL",
                description=f"Attacker dumps LSASS on a workstation to recover cached credentials for "
                            f"'{stale_priv[0]['samAccountName']}' (DA, stale, still enabled).",
            ))
            pid += 1

        # Path 3: GPO Abuse
        gpos = enum_data.get("gpos", [])
        dangerous_gpos = [g for g in gpos for issue in g.get("permissionsIssues", [])]
        if dangerous_gpos:
            g = dangerous_gpos[0]
            issue = g["permissionsIssues"][0]
            paths.append(self._fmt_path(
                pid=pid,
                nodes=["Domain User", f"Modify GPO: {g['name']}", "Code Execution on All Linked OUs", "Domain Compromise"],
                technique="GPO Modification → Malicious Script Deployment",
                mitre_id="T1484.001",
                probability=0.78,
                risk_label="CRITICAL",
                description=f"Account '{issue['account']}' can edit GPO '{g['name']}'. Attacker adds immediate scheduled task or script to all linked OUs.",
            ))
            pid += 1

        # Path 4: Service Account → LAPS Bypass (no LAPS)
        meta = enum_data.get("domain_meta", {})
        svc_accs = enum_data.get("service_accounts", [])
        if not meta.get("lapsDeployed") and svc_accs:
            paths.append(self._fmt_path(
                pid=pid,
                nodes=["Compromised Service Account", "Local Admin (same password everywhere)", "Lateral Movement", "DC"],
                technique="Pass-the-Hash → No LAPS → Lateral Movement",
                mitre_id="T1021.002",
                probability=0.73,
                risk_label="HIGH",
                description="Without LAPS, local admin accounts share the same password. "
                            "Attacker uses Pass-the-Hash to move laterally across all machines.",
            ))
            pid += 1

        # Path 5: AS-REP Roasting (if no lockout)
        pp = enum_data.get("password_policy", {}).get("default", {})
        if pp.get("lockoutThreshold", 1) == 0:
            paths.append(self._fmt_path(
                pid=pid,
                nodes=["Unauthenticated / Low-Priv", "AS-REP Roast (no pre-auth required)", "Offline Hash Crack", "Account Access"],
                technique="AS-REP Roasting + No Lockout Policy",
                mitre_id="T1558.004",
                probability=0.65,
                risk_label="HIGH",
                description="No lockout policy allows unlimited AS-REP Roasting requests. "
                            "Accounts without Kerberos pre-authentication can be targeted.",
            ))
            pid += 1

        # Path 6: DnsAdmins → SYSTEM on DC
        dns_admins = enum_data.get("privileged_groups", {}).get("DnsAdmins", [])
        if dns_admins:
            svc_in_dns = [m for m in dns_admins if "svc" in m["samAccountName"].lower()]
            if svc_in_dns:
                paths.append(self._fmt_path(
                    pid=pid,
                    nodes=["Compromise DnsAdmin SVC Account", "Load Malicious DLL via DNS", "SYSTEM on Domain Controller"],
                    technique="DnsAdmins Abuse → Arbitrary DLL Load on DC",
                    mitre_id="T1574.002",
                    probability=0.69,
                    risk_label="HIGH",
                    description=f"'{svc_in_dns[0]['samAccountName']}' is in DnsAdmins. Attacker uses dnscmd to load a malicious DLL, gaining SYSTEM on the DC.",
                ))
                pid += 1

        # Path 7: Unconstrained Delegation
        delegation = enum_data.get("delegation", [])
        unconstrained = [d for d in delegation if d.get("delegationType") == "Unconstrained"]
        if unconstrained:
            paths.append(self._fmt_path(
                pid=pid,
                nodes=["Compromised Workstation", f"Coerce Auth to {unconstrained[0]['samAccountName']}", "Extract TGT from Memory", "Domain Admin"],
                technique="Unconstrained Delegation → Spooler Abuse → Domain Admin",
                mitre_id="T1558.003",
                probability=0.91,
                risk_label="CRITICAL",
                description=f"Account '{unconstrained[0]['samAccountName']}' has Unconstrained Delegation. Attacker coerces a DC connection (e.g. PrinterBug) and extracts the DC's TGT from memory.",
            ))
            pid += 1

        # Path 8: DCSync ACL
        dcsync_acls = enum_data.get("dcsync_acls", [])
        if dcsync_acls:
            paths.append(self._fmt_path(
                pid=pid,
                nodes=["Compromised Identity", f"Impersonate {dcsync_acls[0]['sid']}", "Replicate AD Data", "Domain Compromise"],
                technique="DCSync ACL → Credential Dumping → Domain Admin",
                mitre_id="T1003.006",
                probability=0.88,
                risk_label="CRITICAL",
                description=f"Identity '{dcsync_acls[0]['sid']}' has DCSync rights. Attacker requests replication of all AD hashes, including krbtgt for a Golden Ticket.",
            ))
            pid += 1

        # Path 9: ADCS ESC1
        adcs = enum_data.get("adcs", {})
        templates = adcs.get("vulnerable_templates", [])
        if templates:
            paths.append(self._fmt_path(
                pid=pid,
                nodes=["Domain User", f"Request Cert via {templates[0]['name']} (SAN=Domain Admin)", "Receive PFX", "Pass-the-Ticket (Domain Admin)"],
                technique="ADCS ESC1 → Certificate Forgery → Domain Admin",
                mitre_id="T1649",
                probability=0.95,
                risk_label="CRITICAL",
                description=f"Template '{templates[0]['name']}' permits Enrollee Supplies Subject. Attacker requests a certificate for a Domain Admin, authenticates with PKINIT, and obtains a high-privileged TGT.",
            ))
            pid += 1

        return paths

    @staticmethod
    def _fmt_path(pid, nodes, technique, mitre_id, probability, risk_label, description) -> Dict:
        return {
            "path_id": pid,
            "nodes": nodes,
            "technique": technique,
            "mitre_id": mitre_id,
            "probability": probability,
            "probability_pct": f"{int(probability * 100)}%",
            "risk_label": risk_label,
            "description": description,
        }
