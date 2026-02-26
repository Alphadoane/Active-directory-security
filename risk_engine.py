"""
Risk Engine – calculates per-finding risk scores and an overall domain risk score.

Risk levels: CRITICAL (90-100), HIGH (70-89), MEDIUM (40-69), LOW (10-39), INFO (0-9)
"""
from __future__ import annotations
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional
import logging

log = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------

RISK_CRITICAL = "CRITICAL"
RISK_HIGH     = "HIGH"
RISK_MEDIUM   = "MEDIUM"
RISK_LOW      = "LOW"
RISK_INFO     = "INFO"

RISK_COLORS = {
    RISK_CRITICAL: "#e74c3c",
    RISK_HIGH:     "#e67e22",
    RISK_MEDIUM:   "#f1c40f",
    RISK_LOW:      "#2ecc71",
    RISK_INFO:     "#95a5a6",
}

RISK_SCORE_MAP = {
    RISK_CRITICAL: 95,
    RISK_HIGH:     75,
    RISK_MEDIUM:   50,
    RISK_LOW:      20,
    RISK_INFO:     5,
}


def score_to_level(score: int) -> str:
    if score >= 90: return RISK_CRITICAL
    if score >= 70: return RISK_HIGH
    if score >= 40: return RISK_MEDIUM
    if score >= 10: return RISK_LOW
    return RISK_INFO


@dataclass
class Finding:
    """A single security finding."""
    category:    str
    title:       str
    description: str
    risk_level:  str
    score:       int
    evidence:    List[str] = field(default_factory=list)
    remediation: str = ""
    cve:         Optional[str] = None
    mitre_id:    Optional[str] = None
    affected:    List[str] = field(default_factory=list)

    @property
    def color(self) -> str:
        return RISK_COLORS.get(self.risk_level, "#95a5a6")


@dataclass
class AuditResult:
    """Complete audit result set."""
    findings:       List[Finding] = field(default_factory=list)
    overall_score:  int = 0
    overall_level:  str = RISK_INFO
    category_scores: Dict[str, int] = field(default_factory=dict)
    timestamp:      str = ""
    domain_name:    str = ""
    enumeration:    Dict[str, Any] = field(default_factory=dict)
    attack_paths:   List[Dict] = field(default_factory=list)

    def summary_counts(self) -> Dict[str, int]:
        counts = {RISK_CRITICAL: 0, RISK_HIGH: 0, RISK_MEDIUM: 0, RISK_LOW: 0, RISK_INFO: 0}
        for f in self.findings:
            counts[f.risk_level] = counts.get(f.risk_level, 0) + 1
        return counts


# ---------------------------------------------------------------------------
# Risk Engine
# ---------------------------------------------------------------------------

class RiskEngine:
    """Evaluates enumeration data and produces an AuditResult."""

    def __init__(self, config):
        self.config = config
        self.t = config.thresholds

    def evaluate(self, enum_data: Dict[str, Any]) -> AuditResult:
        result = AuditResult(
            timestamp=enum_data.get("timestamp", datetime.utcnow().isoformat() + "Z"),
            domain_name=enum_data.get("domain_meta", {}).get("name", "Unknown"),
            enumeration=enum_data,
        )

        checks = [
            self._check_privileged_groups,
            self._check_service_accounts,
            self._check_spns,
            self._check_password_policy,
            self._check_gpos,
            self._check_stale_accounts,
            self._check_domain_meta,
            self._check_delegation,
            self._check_dcsync,
            self._check_adcs,
        ]

        for check in checks:
            findings = check(enum_data)
            result.findings.extend(findings)

        result.overall_score = self._compute_overall_score(result.findings)
        result.overall_level = score_to_level(result.overall_score)
        result.category_scores = self._compute_category_scores(result.findings)
        return result

    # ------------------------------------------------------------------
    # Individual checks
    # ------------------------------------------------------------------

    def _check_privileged_groups(self, data: Dict) -> List[Finding]:
        findings = []
        groups: Dict = data.get("privileged_groups", {})
        now = datetime.utcnow()

        tier0_groups = ["Domain Admins", "Enterprise Admins", "Schema Admins"]
        tier0_members = set()
        for g in tier0_groups:
            for m in groups.get(g, []):
                tier0_members.add(m["samAccountName"])

        # 1. Too many DA/EA/SA members
        if len(tier0_members) > self.t.max_privileged_users:
            findings.append(Finding(
                category="Privileged Access",
                title="Excessive Tier-0 Privileged Users",
                description=f"{len(tier0_members)} accounts hold Domain/Enterprise/Schema Admin rights. "
                            f"Best practice is ≤{self.t.max_privileged_users}.",
                risk_level=RISK_HIGH,
                score=76,
                evidence=[f"Tier-0 members: {', '.join(tier0_members)}"],
                remediation="Review and remove unnecessary Tier-0 memberships. Implement PAM/PIM.",
                mitre_id="T1078.002",
                affected=list(tier0_members),
            ))

        # 2. Stale DA accounts (no logon > threshold)
        stale_das = []
        stale_days = self.t.stale_account_days
        for g in tier0_groups:
            for m in groups.get(g, []):
                ll = m.get("lastLogon")
                if ll and (now - ll).days > stale_days:
                    stale_das.append(m["samAccountName"])

        if stale_das:
            findings.append(Finding(
                category="Privileged Access",
                title="Stale Privileged Accounts Still Active",
                description=f"{len(stale_das)} Tier-0 account(s) have not logged in for >{stale_days} days but remain active.",
                risk_level=RISK_CRITICAL,
                score=95,
                evidence=[f"Stale privileged accounts: {', '.join(stale_das)}"],
                remediation="Disable or remove stale privileged accounts immediately. Conduct regular access reviews.",
                mitre_id="T1078",
                affected=stale_das,
            ))

        # 3. Service accounts in DA
        svc_das = [m["samAccountName"] for m in groups.get("Domain Admins", [])
                   if m["samAccountName"].lower().startswith("svc")]
        if svc_das:
            findings.append(Finding(
                category="Privileged Access",
                title="Service Accounts in Domain Admins",
                description=f"{len(svc_das)} service account(s) are members of Domain Admins. "
                             "Service accounts should follow least-privilege.",
                risk_level=RISK_CRITICAL,
                score=93,
                evidence=[f"Offending accounts: {', '.join(svc_das)}"],
                remediation="Move service accounts to dedicated OUs with minimal permissions. Use gMSAs.",
                mitre_id="T1078.002",
                affected=svc_das,
            ))

        # 4. Disabled accounts in privileged groups
        disabled_privileged = []
        for g, members in groups.items():
            for m in members:
                if not m.get("enabled", True):
                    disabled_privileged.append(f"{m['samAccountName']} ({g})")
        if disabled_privileged:
            findings.append(Finding(
                category="Privileged Access",
                title="Disabled Accounts Retaining Privileged Group Membership",
                description=f"{len(disabled_privileged)} disabled account(s) still hold privileged group memberships.",
                risk_level=RISK_MEDIUM,
                score=55,
                evidence=disabled_privileged[:10],
                remediation="Remove group memberships from disabled accounts and purge after 30 days.",
                affected=[x.split(" (")[0] for x in disabled_privileged],
            ))

        # 5. Old password on privileged accounts
        old_pwd_priv = []
        for g in tier0_groups:
            for m in groups.get(g, []):
                pls = m.get("passwordLastSet")
                if pls and (now - pls).days > self.t.password_max_age_days:
                    old_pwd_priv.append(f"{m['samAccountName']} ({(now - pls).days}d)")
        if old_pwd_priv:
            findings.append(Finding(
                category="Privileged Access",
                title="Privileged Accounts with Aged Passwords",
                description=f"{len(old_pwd_priv)} Tier-0 account(s) have passwords older than "
                            f"{self.t.password_max_age_days} days.",
                risk_level=RISK_HIGH,
                score=78,
                evidence=old_pwd_priv[:10],
                remediation="Force password reset for Tier-0 accounts. Consider PAM rotation.",
                mitre_id="T1110",
                affected=[x.split(" (")[0] for x in old_pwd_priv],
            ))

        return findings

    def _check_service_accounts(self, data: Dict) -> List[Finding]:
        findings = []
        accounts = data.get("service_accounts", [])
        now = datetime.utcnow()

        # Never-expire passwords
        never_expire = [a for a in accounts if a.get("passwordNeverExpires")]
        if never_expire:
            findings.append(Finding(
                category="Service Accounts",
                title="Service Accounts with Non-Expiring Passwords",
                description=f"{len(never_expire)} service account(s) have passwords set to never expire. "
                             "This is a significant attack surface.",
                risk_level=RISK_HIGH if len(never_expire) > 3 else RISK_MEDIUM,
                score=72 if len(never_expire) > 3 else 55,
                evidence=[a["samAccountName"] for a in never_expire],
                remediation="Transition to Group Managed Service Accounts (gMSA) wherever possible.",
                mitre_id="T1078.003",
                affected=[a["samAccountName"] for a in never_expire],
            ))

        # Very old passwords
        ancient_pwd = [a for a in accounts
                       if a.get("passwordLastSet") and (now - a["passwordLastSet"]).days > 365]
        if ancient_pwd:
            findings.append(Finding(
                category="Service Accounts",
                title="Service Accounts with Passwords Older Than 1 Year",
                description=f"{len(ancient_pwd)} service account(s) have not had passwords changed in over a year.",
                risk_level=RISK_HIGH,
                score=74,
                evidence=[f"{a['samAccountName']} ({(now - a['passwordLastSet']).days}d)" for a in ancient_pwd],
                remediation="Rotate service account passwords and migrate to gMSA.",
                mitre_id="T1110",
                affected=[a["samAccountName"] for a in ancient_pwd],
            ))

        # Stale but enabled service accounts
        stale_svc = [a for a in accounts
                     if a.get("lastLogon") and (now - a["lastLogon"]).days > self.t.stale_account_days and a.get("enabled")]
        if stale_svc:
            findings.append(Finding(
                category="Service Accounts",
                title="Stale Service Accounts Still Enabled",
                description=f"{len(stale_svc)} enabled service account(s) have not been used in >{self.t.stale_account_days} days.",
                risk_level=RISK_MEDIUM,
                score=48,
                evidence=[a["samAccountName"] for a in stale_svc],
                remediation="Disable and review stale service accounts. Remove if decommissioned.",
                affected=[a["samAccountName"] for a in stale_svc],
            ))

        return findings

    def _check_spns(self, data: Dict) -> List[Finding]:
        findings = []
        spns = data.get("spns", [])

        # RC4-HMAC or DES SPNs (Kerberoastable)
        weak_enc = [s for s in spns if s.get("encryptionType") in ("RC4-HMAC", "DES")]
        if weak_enc:
            findings.append(Finding(
                category="Kerberos / SPNs",
                title="Kerberoastable Accounts Using Weak Encryption",
                description=f"{len(weak_enc)} SPN(s) use RC4-HMAC or DES encryption, making them trivially Kerberoastable offline.",
                risk_level=RISK_CRITICAL if any(s.get("privileged") for s in weak_enc) else RISK_HIGH,
                score=92 if any(s.get("privileged") for s in weak_enc) else 80,
                evidence=[f"{s['samAccountName']} → {s['spn']} ({s['encryptionType']})" for s in weak_enc],
                remediation="Set AES256 encryption on all service accounts. Disable RC4/DES in Kerberos policy.",
                cve="CVE-2022-33679",
                mitre_id="T1558.003",
                affected=[s["samAccountName"] for s in weak_enc],
            ))

        # Privileged accounts with SPNs
        priv_spns = [s for s in spns if s.get("privileged")]
        if priv_spns:
            findings.append(Finding(
                category="Kerberos / SPNs",
                title="Privileged Accounts Registered with SPNs",
                description=f"{len(priv_spns)} privileged account(s) have SPNs registered, enabling Kerberoasting attacks against high-value targets.",
                risk_level=RISK_CRITICAL,
                score=97,
                evidence=[f"{s['samAccountName']} → {s['spn']}" for s in priv_spns],
                remediation="Remove SPNs from privileged accounts. Use dedicated, low-privilege service accounts.",
                mitre_id="T1558.003",
                affected=[s["samAccountName"] for s in priv_spns],
            ))

        # Total SPN count warning
        if len(spns) > self.t.spn_kerberoastable_limit:
            findings.append(Finding(
                category="Kerberos / SPNs",
                title=f"Large Kerberoastable Attack Surface ({len(spns)} SPNs)",
                description=f"A total of {len(spns)} accounts have SPNs, creating a broad Kerberoasting attack surface.",
                risk_level=RISK_MEDIUM,
                score=52,
                evidence=[f"{s['samAccountName']} → {s['spn']}" for s in spns],
                remediation="Audit all SPNs. Remove unnecessary ones. Use gMSAs.",
                mitre_id="T1558.003",
                affected=[s["samAccountName"] for s in spns],
            ))

        return findings

    def _check_password_policy(self, data: Dict) -> List[Finding]:
        findings = []
        policy = data.get("password_policy", {}).get("default", {})

        # Account lockout disabled
        if policy.get("lockoutThreshold", 1) == 0:
            findings.append(Finding(
                category="Password Policy",
                title="Account Lockout Policy Disabled",
                description="No account lockout threshold is configured. This allows unlimited brute-force attempts.",
                risk_level=RISK_CRITICAL,
                score=96,
                evidence=["lockoutThreshold = 0 (disabled)"],
                remediation="Set lockout threshold to 5 or fewer attempts. Configure lockout duration ≥30 min.",
                mitre_id="T1110.001",
            ))

        # Weak minimum password length
        min_len = policy.get("minPasswordLength", 0)
        if min_len < self.t.password_min_length:
            findings.append(Finding(
                category="Password Policy",
                title=f"Weak Minimum Password Length ({min_len} characters)",
                description=f"Domain password policy requires only {min_len} characters. Minimum recommended is {self.t.password_min_length}.",
                risk_level=RISK_HIGH if min_len < 10 else RISK_MEDIUM,
                score=75 if min_len < 10 else 45,
                evidence=[f"minPasswordLength = {min_len}"],
                remediation=f"Increase minimum password length to {self.t.password_min_length}+ characters.",
                mitre_id="T1110",
            ))

        # Max password age too long
        max_age = policy.get("maxPasswordAge")
        if max_age:
            days = max_age.days if hasattr(max_age, "days") else 0
            if days > self.t.password_max_age_days:
                findings.append(Finding(
                    category="Password Policy",
                    title=f"Password Maximum Age Too Long ({days} days)",
                    description=f"Passwords may not be changed for up to {days} days. Recommended ≤{self.t.password_max_age_days} days.",
                    risk_level=RISK_MEDIUM,
                    score=45,
                    evidence=[f"maxPasswordAge = {days} days"],
                    remediation=f"Reduce maxPasswordAge to {self.t.password_max_age_days} days or less.",
                ))

        # Short password history
        history = policy.get("passwordHistoryCount", 0)
        if history < 10:
            findings.append(Finding(
                category="Password Policy",
                title=f"Low Password History Count ({history})",
                description=f"Password history is only {history}. Users can recycle passwords frequently.",
                risk_level=RISK_LOW,
                score=25,
                evidence=[f"passwordHistoryCount = {history}"],
                remediation="Set password history count to 24 (Microsoft best practice).",
            ))

        return findings

    def _check_gpos(self, data: Dict) -> List[Finding]:
        findings = []
        gpos = data.get("gpos", [])

        # Unlinked GPOs
        unlinked = [g for g in gpos if not g.get("linked")]
        if unlinked:
            sev = RISK_HIGH if len(unlinked) >= self.t.gpo_unlinked_limit else RISK_LOW
            findings.append(Finding(
                category="Group Policy",
                title=f"{len(unlinked)} Unlinked GPO(s) Found",
                description="Unlinked GPOs are orphaned objects that may contain sensitive configurations "
                            "and create clutter/confusion.",
                risk_level=sev,
                score=70 if sev == RISK_HIGH else 22,
                evidence=[g["name"] for g in unlinked],
                remediation="Delete or archive unused GPOs. Audit all GPOs quarterly.",
            ))

        # GPOs with dangerous permissions
        for gpo in gpos:
            for issue in gpo.get("permissionsIssues", []):
                risk = RISK_CRITICAL if "Everyone" in issue.get("account", "") else RISK_HIGH
                findings.append(Finding(
                    category="Group Policy",
                    title=f"Dangerous GPO Permission: {gpo['name']}",
                    description=f"GPO '{gpo['name']}' grants {issue['account']} the rights: {issue['rights']}. "
                                 "Attackers can modify GPO to execute code domain-wide.",
                    risk_level=risk,
                    score=97 if risk == RISK_CRITICAL else 82,
                    evidence=[f"GPO: {gpo['name']}", f"Account: {issue['account']}", f"Rights: {issue['rights']}"],
                    remediation="Remove all non-administrative edit permissions from GPOs. Audit with Get-GPOReport.",
                    mitre_id="T1484.001",
                    affected=[gpo["name"]],
                ))

        return findings

    def _check_stale_accounts(self, data: Dict) -> List[Finding]:
        findings = []
        stale = data.get("stale_accounts", [])
        privileged_stale = [a for a in stale if a.get("memberOf")]

        if privileged_stale:
            findings.append(Finding(
                category="Account Hygiene",
                title="Stale Privileged Accounts – Immediate Risk",
                description=f"{len(privileged_stale)} stale account(s) hold privileged group memberships and have not logged in recently.",
                risk_level=RISK_CRITICAL,
                score=94,
                evidence=[f"{a['samAccountName']} – groups: {', '.join(a.get('memberOf', []))}" for a in privileged_stale],
                remediation="Disable immediately. Conduct formal access review and remove group memberships.",
                mitre_id="T1078",
                affected=[a["samAccountName"] for a in privileged_stale],
            ))

        if stale:
            findings.append(Finding(
                category="Account Hygiene",
                title=f"{len(stale)} Stale User/Service Accounts Detected",
                description=f"{len(stale)} accounts have not logged in for >{self.config.thresholds.stale_account_days} days.",
                risk_level=RISK_MEDIUM,
                score=42,
                evidence=[a["samAccountName"] for a in stale],
                remediation="Implement automated stale account detection and quarterly access reviews.",
                affected=[a["samAccountName"] for a in stale],
            ))

        # Guest account
        guest = next((a for a in stale if a["samAccountName"].lower() == "guest"), None)
        if guest and guest.get("enabled"):
            findings.append(Finding(
                category="Account Hygiene",
                title="Guest Account Is Enabled",
                description="The built-in Guest account is enabled. This is a well-known attack vector.",
                risk_level=RISK_HIGH,
                score=77,
                evidence=["Guest account enabled"],
                remediation="Disable and rename the Guest account.",
                mitre_id="T1078.001",
                affected=["guest"],
            ))

        return findings

    def _check_domain_meta(self, data: Dict) -> List[Finding]:
        findings = []
        meta = data.get("domain_meta", {})

        # LAPS
        if not meta.get("lapsDeployed", True):
            findings.append(Finding(
                category="Infrastructure",
                title="LAPS (Local Admin Password Solution) Not Deployed",
                description="LAPS is not deployed. Local Administrator accounts likely share a common password across machines, enabling lateral movement.",
                risk_level=RISK_HIGH,
                score=81,
                evidence=["lapsDeployed = False"],
                remediation="Deploy Microsoft LAPS or Windows LAPS to manage local admin passwords.",
                mitre_id="T1021.002",
            ))

        # AD Recycle Bin
        if not meta.get("recyleBinEnabled", True):
            findings.append(Finding(
                category="Infrastructure",
                title="Active Directory Recycle Bin Disabled",
                description="The AD Recycle Bin is disabled. Deleting AD objects is irreversible without backups.",
                risk_level=RISK_LOW,
                score=18,
                evidence=["recyleBinEnabled = False"],
                remediation="Enable the AD Recycle Bin via Enable-ADOptionalFeature.",
            ))

        # Older functional level
        fl = meta.get("functionalLevel", "")
        if "2012" in fl or "2008" in fl or "2003" in fl:
            findings.append(Finding(
                category="Infrastructure",
                title=f"Outdated Domain Functional Level ({fl})",
                description=f"The domain runs at a functional level of {fl}. Older levels miss security features (Protected Users group, claims-based auth).",
                risk_level=RISK_MEDIUM,
                score=47,
                evidence=[f"functionalLevel = {fl}"],
                remediation="Upgrade domain functional level to Windows Server 2016 or higher.",
            ))

        return findings

    def _check_delegation(self, data: Dict) -> List[Finding]:
        findings = []
        accounts = data.get("delegation", [])
        for acc in accounts:
            sam = acc["samAccountName"]
            del_type = acc["delegationType"]
            findings.append(Finding(
                category="Kerberos Delegation",
                title=f"{del_type} Delegation Enabled",
                description=f"Account has {del_type} delegation enabled.",
                risk_level=RISK_CRITICAL if del_type == "Unconstrained" else RISK_HIGH,
                score=97 if del_type == "Unconstrained" else 82,
                evidence=[f"{sam} → {del_type}"],
                remediation="Disable delegation if not strictly required, or enforce Resource-Based Constrained Delegation (RBCD).",
                mitre_id="T1558",
                affected=[sam],
            ))
        return findings

    def _check_dcsync(self, data: Dict) -> List[Finding]:
        findings = []
        acls = data.get("dcsync_acls", [])
        for acl in acls:
            findings.append(Finding(
                category="Active Directory ACLs",
                title="DCSync ACL Vulnerability",
                description=f"Non-default identity {acl['sid']} has DS-Replication-Get-Changes rights on the domain.",
                risk_level=RISK_CRITICAL,
                score=100,
                evidence=[f"SID with DCSync rights: {acl['sid']}"],
                remediation="Remove DCSync rights from this identity immediately.",
                mitre_id="T1003.006",
                affected=[acl["sid"]],
            ))
        return findings

    def _check_adcs(self, data: Dict) -> List[Finding]:
        findings = []
        adcs = data.get("adcs", {})
        cas = adcs.get("enterprise_cas", [])
        if cas:
            findings.append(Finding(
                category="AD CS Infrastructure",
                title="Enterprise CA Deployed",
                description=f"Found {len(cas)} Enterprise Certificate Authority(s).",
                risk_level=RISK_INFO,
                score=0,
                evidence=[c["name"] for c in cas],
                remediation="Ensure PKI infrastructure is tightly secured and Tier-0 restricted.",
                mitre_id="T1649",
            ))

        for vuln in adcs.get("vulnerable_templates", []):
            findings.append(Finding(
                category="AD CS Certificates",
                title="ADCS Misconfiguration (ESC1)",
                description=f"Template '{vuln['name']}' is vulnerable to {vuln['vulnerability']}.",
                risk_level=RISK_CRITICAL,
                score=98,
                evidence=[f"Template: {vuln['name']}"],
                remediation="Unpublish template or disable ENROLLEE_SUPPLIES_SUBJECT flag immediately.",
                mitre_id="T1649",
                affected=[vuln["name"]],
            ))
        return findings

    # ------------------------------------------------------------------
    # Score aggregation
    # ------------------------------------------------------------------

    def _compute_overall_score(self, findings: List[Finding]) -> int:
        if not findings:
            return 0
        # Weight by count and max score; critical findings dominate
        weights = {RISK_CRITICAL: 4, RISK_HIGH: 2, RISK_MEDIUM: 1, RISK_LOW: 0.5, RISK_INFO: 0.1}
        total_weight = 0.0
        weighted_sum = 0.0
        for f in findings:
            w = weights.get(f.risk_level, 1)
            weighted_sum += f.score * w
            total_weight += w
        raw = int(weighted_sum / total_weight) if total_weight else 0
        # Any CRITICAL finding floors the score at 70
        if any(f.risk_level == RISK_CRITICAL for f in findings):
            return max(raw, 70)
        return min(raw, 100)

    def _compute_category_scores(self, findings: List[Finding]) -> Dict[str, int]:
        cats: Dict[str, List[int]] = {}
        for f in findings:
            cats.setdefault(f.category, []).append(f.score)
        return {cat: int(sum(scores) / len(scores)) for cat, scores in cats.items()}
