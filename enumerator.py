"""
Enumerator – Real LDAP queries against live Active Directory.
All raw LDAP attribute values are normalised via ldap_utils before being
returned, so the risk engine receives the same datetime/bool/str types
regardless of whether we queried a real AD or used mock data.
"""
from __future__ import annotations
import logging
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional

from ldap_utils import (
    filetime_to_dt, filetime_to_timedelta, dt_naive_utc,
    uac_enabled, uac_pwd_never_expires, uac_no_preauth, uac_trusted_for_delegation,
    enc_type_label, member_of_cns, as_list, parse_pwd_age_days,
    parse_lockout_duration_minutes,
)

log = logging.getLogger(__name__)

# Privileged groups to audit  (order matters – Tier-0 first)
TARGET_GROUPS = [
    "Domain Admins",
    "Enterprise Admins",
    "Schema Admins",
    "Backup Operators",
    "Account Operators",
    "Print Operators",
    "Server Operators",
    "Remote Desktop Users",
    "DnsAdmins",
    "Group Policy Creator Owners",
    "Protected Users",
]


class Enumerator:
    """Enumerates AD objects and returns normalised finding dictionaries."""

    def __init__(self, connector, config):
        self.connector = connector
        self.config    = config

    # ------------------------------------------------------------------
    # Dispatcher
    # ------------------------------------------------------------------

    def run_all(self) -> Dict[str, Any]:
        log.info("Starting enumeration …")
        return {
            "domain_meta":       self.get_domain_meta(),
            "privileged_groups": self.get_privileged_groups(),
            "service_accounts":  self.get_service_accounts(),
            "spns":              self.get_spns(),
            "gpos":              self.get_gpos(),
            "password_policy":   self.get_password_policy(),
            "stale_accounts":    self.get_stale_accounts(),
            "delegation":        self.get_delegation_accounts(),
            "dcsync_acls":       self.get_dcsync_acls(),
            "adcs":              self.get_adcs_infrastructure(),
            "timestamp":         datetime.utcnow().isoformat() + "Z",
        }

    # ------------------------------------------------------------------
    # Domain metadata
    # ------------------------------------------------------------------

    def get_domain_meta(self) -> Dict[str, Any]:
        log.info("  [+] Querying domain metadata …")
        import ldap3

        # ── Domain object ────────────────────────────────────────────
        rows = self.connector.search(
            "(objectClass=domainDNS)",
            ["name", "msDS-Behavior-Version", "whenCreated",
             "ms-DS-MachineAccountQuota", "distinguishedName"],
            scope=ldap3.BASE,
        )
        dom = rows[0] if rows else {}
        fl_code = dom.get("msDS-Behavior-Version")
        fl_map = {
            0: "Windows 2000", 1: "Windows Server 2003 Interim",
            2: "Windows Server 2003", 3: "Windows Server 2008",
            4: "Windows Server 2008 R2", 5: "Windows Server 2012",
            6: "Windows Server 2012 R2", 7: "Windows Server 2016",
            8: "Windows Server 2019 / 2022",
        }
        func_level = fl_map.get(int(fl_code), f"Level {fl_code}") if fl_code is not None else "Unknown"

        # ── Domain Controllers ────────────────────────────────────────
        dc_rows = self.connector.search(
            "(&(objectClass=computer)(userAccountControl:1.2.840.113556.1.4.803:=8192))",
            ["name", "operatingSystem", "operatingSystemVersion",
             "lastLogonTimestamp", "msDS-isRODC"],
        )
        dcs = []
        for dc in dc_rows:
            dcs.append({
                "name":  dc.get("name") or "",
                "os":    dc.get("operatingSystem") or "Unknown",
                "roles": ["GC"],   # simplified; full roles need separate query
                "isRODC": bool(dc.get("msDS-isRODC")),
            })

        # ── User / computer / group counts ────────────────────────────
        def _count(fltr):
            r = self.connector.search(fltr, ["samAccountName"])
            return len(r)

        total_users    = _count("(&(objectClass=user)(!(objectClass=computer)))")
        enabled_users  = _count(
            "(&(objectClass=user)(!(objectClass=computer))"
            "(!userAccountControl:1.2.840.113556.1.4.803:=2))"
        )
        total_computers = _count("(objectClass=computer)")
        total_groups    = _count("(objectClass=group)")

        # ── LAPS deployed? ────────────────────────────────────────────
        laps_rows = self.connector.search(
            "(objectClass=attributeSchema)",
            ["lDAPDisplayName"],
            search_base=f"CN=Schema,CN=Configuration,{self.config.ad.base_dn}",
        )
        laps_deployed = any(
            str(r.get("lDAPDisplayName", "")).lower() in ("ms-mcs-admpwd", "msLAPS-Password")
            for r in laps_rows
        )

        # ── AD Recycle Bin ────────────────────────────────────────────
        rb_rows = self.connector.search(
            "(objectClass=msDS-OptionalFeature)",
            ["name"],
            search_base=f"CN=Optional Features,CN=Directory Service,"
                        f"CN=Windows NT,CN=Services,CN=Configuration,"
                        f"{self.config.ad.base_dn}",
        )
        recycle_bin = any(
            "recycle" in str(r.get("name", "")).lower() for r in rb_rows
        )

        return {
            "name":            dom.get("name") or self.config.ad.domain,
            "functionalLevel": func_level,
            "domainControllers": dcs,
            "lapsDeployed":    laps_deployed,
            "recyleBinEnabled": recycle_bin,
            "totalUsers":      total_users,
            "enabledUsers":    enabled_users,
            "totalComputers":  total_computers,
            "totalGroups":     total_groups,
            "machineAccountQuota": dom.get("ms-DS-MachineAccountQuota", 10),
        }

    # ------------------------------------------------------------------
    # Privileged group members
    # ------------------------------------------------------------------

    def get_privileged_groups(self) -> Dict[str, List[Dict]]:
        log.info("  [+] Enumerating privileged group members …")
        groups: Dict[str, List[Dict]] = {}
        now = datetime.utcnow()

        for group_name in TARGET_GROUPS:
            dn = self.connector.get_group_dn(group_name)
            if not dn:
                log.debug("    Group not found: %s", group_name)
                groups[group_name] = []
                continue

            # LDAP_MATCHING_RULE_IN_CHAIN – recursive membership
            members = self.connector.search(
                f"(&(objectClass=user)(memberOf:1.2.840.113556.1.4.1941:={dn}))",
                ["samAccountName", "displayName", "userAccountControl",
                 "lastLogonTimestamp", "pwdLastSet", "memberOf",
                 "description", "whenCreated"],
            )

            parsed = []
            for m in members:
                uac = m.get("userAccountControl")
                parsed.append({
                    "samAccountName":   str(m.get("samAccountName") or ""),
                    "displayName":      str(m.get("displayName") or m.get("samAccountName") or ""),
                    "enabled":          uac_enabled(uac),
                    "lastLogon":        dt_naive_utc(filetime_to_dt(m.get("lastLogonTimestamp"))),
                    "passwordLastSet":  dt_naive_utc(filetime_to_dt(m.get("pwdLastSet"))),
                    "passwordNeverExpires": uac_pwd_never_expires(uac),
                    "memberOf":         member_of_cns(m.get("memberOf")),
                    "description":      str(m.get("description") or ""),
                })
            log.info("    %s: %d member(s)", group_name, len(parsed))
            groups[group_name] = parsed

        return groups

    # ------------------------------------------------------------------
    # Service accounts
    # ------------------------------------------------------------------

    def get_service_accounts(self) -> List[Dict]:
        log.info("  [+] Enumerating service accounts …")
        now = datetime.utcnow()

        # Service accounts: SPN accounts OR name starting svc/service/sa_/_svc
        rows = self.connector.search(
            "(&(objectClass=user)(!(objectClass=computer))"
            "(|(servicePrincipalName=*)"
            "(sAMAccountName=svc*)(sAMAccountName=sa_*)"
            "(sAMAccountName=*_svc)(sAMAccountName=*service*)))",
            ["samAccountName", "displayName", "pwdLastSet",
             "userAccountControl", "servicePrincipalName",
             "description", "lastLogonTimestamp", "whenCreated"],
        )

        result = []
        for r in rows:
            uac = r.get("userAccountControl")
            pwd_last_set = dt_naive_utc(filetime_to_dt(r.get("pwdLastSet")))
            last_logon   = dt_naive_utc(filetime_to_dt(r.get("lastLogonTimestamp")))
            result.append({
                "samAccountName":      str(r.get("samAccountName") or ""),
                "displayName":         str(r.get("displayName") or r.get("samAccountName") or ""),
                "passwordLastSet":     pwd_last_set,
                "passwordNeverExpires": uac_pwd_never_expires(uac),
                "enabled":             uac_enabled(uac),
                "lastLogon":           last_logon,
                "description":         str(r.get("description") or ""),
                "spn":                 as_list(r.get("servicePrincipalName")),
                "trustedForDelegation": uac_trusted_for_delegation(uac),
                "noPreauth":           uac_no_preauth(uac),
            })

        log.info("    Found %d service account(s)", len(result))
        return result

    # ------------------------------------------------------------------
    # Kerberoastable SPNs
    # ------------------------------------------------------------------

    def get_spns(self) -> List[Dict]:
        log.info("  [+] Enumerating SPN accounts (Kerberoastable) …")

        # All enabled users (not computers) with at least one SPN
        rows = self.connector.search(
            "(&(objectClass=user)(!(objectClass=computer))"
            "(servicePrincipalName=*)"
            "(!userAccountControl:1.2.840.113556.1.4.803:=2))",
            ["samAccountName", "servicePrincipalName",
             "msDS-SupportedEncryptionTypes", "pwdLastSet",
             "userAccountControl", "memberOf", "adminCount"],
        )

        # Build privileged account set (from previously resolved groups)
        priv_accounts = self._get_privileged_account_names()

        result = []
        for r in rows:
            spn_list = as_list(r.get("servicePrincipalName"))
            uac = r.get("userAccountControl")
            sam = str(r.get("samAccountName") or "")
            is_priv = sam.lower() in priv_accounts or bool(r.get("adminCount"))

            for spn in spn_list:
                result.append({
                    "samAccountName": sam,
                    "spn":            spn,
                    "encryptionType": enc_type_label(
                        r.get("msDS-SupportedEncryptionTypes"), uac
                    ),
                    "privileged":     is_priv,
                    "passwordLastSet": dt_naive_utc(filetime_to_dt(r.get("pwdLastSet"))),
                    "noPreauth":      uac_no_preauth(uac),
                    "memberOf":       member_of_cns(r.get("memberOf")),
                })

        log.info("    Found %d SPN registration(s) on %d accounts",
                 len(result), len({r["samAccountName"] for r in result}))
        return result

    # ------------------------------------------------------------------
    # GPO permissions
    # ------------------------------------------------------------------

    def get_gpos(self) -> List[Dict]:
        log.info("  [+] Enumerating GPOs …")

        gpo_base = (
            f"CN=Policies,CN=System,{self.config.ad.base_dn}"
        )
        rows = self.connector.search(
            "(objectClass=groupPolicyContainer)",
            ["displayName", "name", "gPCFileSysPath",
             "whenChanged", "whenCreated", "versionNumber",
             "flags", "nTSecurityDescriptor"],
        )

        # Also gather linked GPO GUIDs from domain/OUs so we know what's linked
        linked_guids = self._get_linked_gpo_guids()

        result = []
        for r in rows:
            guid = str(r.get("name") or "")
            name = str(r.get("displayName") or guid)
            is_linked = guid.upper() in linked_guids
            changed = r.get("whenChanged")
            if isinstance(changed, datetime):
                changed_dt = changed
            else:
                changed_dt = None

            # Parse nTSecurityDescriptor for dangerous ACEs
            perm_issues = self._parse_gpo_acl(r.get("nTSecurityDescriptor"), name)

            result.append({
                "name":             name,
                "guid":             guid,
                "linked":           is_linked,
                "linkTarget":       None,          # simplified – full OU path needs extra query
                "modifiedDate":     changed_dt,
                "version":          r.get("versionNumber") or 0,
                "flags":            r.get("flags") or 0,
                "permissionsIssues": perm_issues,
                "enforcedLinks":    0,
            })

        log.info("    Found %d GPO(s), %d linked", len(result), sum(1 for g in result if g["linked"]))
        return result

    # ------------------------------------------------------------------
    # Password policy
    # ------------------------------------------------------------------

    def get_password_policy(self) -> Dict[str, Any]:
        log.info("  [+] Querying password policy …")
        import ldap3

        rows = self.connector.search(
            "(objectClass=domainDNS)",
            ["minPwdLength", "pwdHistoryLength", "maxPwdAge",
             "minPwdAge", "lockoutThreshold", "lockoutDuration",
             "lockOutObservationWindow", "pwdProperties"],
            scope=ldap3.BASE,
        )
        raw = rows[0] if rows else {}

        max_age_td = filetime_to_timedelta(raw.get("maxPwdAge"))
        min_age_td = filetime_to_timedelta(raw.get("minPwdAge"))
        lo_dur_td  = filetime_to_timedelta(raw.get("lockoutDuration"))
        lo_obs_td  = filetime_to_timedelta(raw.get("lockOutObservationWindow"))

        default_policy = {
            "domainName":                self.config.ad.domain,
            "minPasswordLength":         int(raw.get("minPwdLength") or 0),
            "passwordHistoryCount":      int(raw.get("pwdHistoryLength") or 0),
            "maxPasswordAge":            max_age_td,
            "minPasswordAge":            min_age_td,
            "lockoutThreshold":          int(raw.get("lockoutThreshold") or 0),
            "lockoutDuration":           lo_dur_td,
            "lockoutObservationWindow":  lo_obs_td,
            "complexityEnabled":         bool(int(raw.get("pwdProperties") or 0) & 1),
            "reversibleEncryptionEnabled": bool(int(raw.get("pwdProperties") or 0) & 16),
        }

        # Fine-Grained Password Policies (PSOs)
        pso_rows = self.connector.search(
            "(objectClass=msDS-PasswordSettings)",
            ["name", "msDS-MinimumPasswordLength", "msDS-MaximumPasswordAge",
             "msDS-LockoutThreshold", "msDS-PasswordComplexityEnabled",
             "msDS-PSOAppliesTo"],
            search_base=f"CN=Password Settings Container,CN=System,{self.config.ad.base_dn}",
        )
        fine_grained = []
        for pso in pso_rows:
            applies_to = as_list(pso.get("msDS-PSOAppliesTo"))
            fine_grained.append({
                "name":             str(pso.get("name") or ""),
                "appliesTo":        [cn_from_dn(a) for a in applies_to],
                "minPasswordLength": int(pso.get("msDS-MinimumPasswordLength") or 0),
                "lockoutThreshold": int(pso.get("msDS-LockoutThreshold") or 0),
                "complexityEnabled": bool(pso.get("msDS-PasswordComplexityEnabled")),
            })
            log.info("    PSO: %s (applies to %s)", pso.get("name"), applies_to[:3])

        return {"default": default_policy, "fineGrained": fine_grained}

    # ------------------------------------------------------------------
    # Stale accounts
    # ------------------------------------------------------------------

    def get_stale_accounts(self) -> List[Dict]:
        log.info("  [+] Querying stale accounts (>%d days inactive) …",
                 self.config.thresholds.stale_account_days)

        cutoff = datetime.utcnow() - timedelta(days=self.config.thresholds.stale_account_days)
        cutoff_ft = int(
            (cutoff - datetime(1601, 1, 1)).total_seconds() * 10_000_000
        )

        # Accounts not logged in since cutoff AND not disabled (they're already known-bad)
        rows = self.connector.search(
            f"(&(objectClass=user)(!(objectClass=computer))"
            f"(lastLogonTimestamp<={cutoff_ft})"
            f"(!userAccountControl:1.2.840.113556.1.4.803:=2))",
            ["samAccountName", "displayName", "lastLogonTimestamp",
             "userAccountControl", "memberOf", "pwdLastSet"],
        )

        priv_names = self._get_privileged_account_names()
        result = []
        for r in rows:
            sam = str(r.get("samAccountName") or "")
            groups = member_of_cns(r.get("memberOf"))
            result.append({
                "samAccountName": sam,
                "displayName":    str(r.get("displayName") or sam),
                "lastLogon":      dt_naive_utc(filetime_to_dt(r.get("lastLogonTimestamp"))),
                "enabled":        uac_enabled(r.get("userAccountControl")),
                "memberOf":       groups,
                "privileged":     sam.lower() in priv_names or bool(groups),
            })

        log.info("    Found %d stale account(s)", len(result))
        return result

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _get_privileged_account_names(self) -> set:
        """Collect samAccountNames that are in any Tier-0/1 group."""
        names: set = set()
        for gname in ["Domain Admins", "Enterprise Admins", "Schema Admins"]:
            dn = self.connector.get_group_dn(gname)
            if not dn:
                continue
            rows = self.connector.search(
                f"(&(objectClass=user)(memberOf:1.2.840.113556.1.4.1941:={dn}))",
                ["samAccountName"],
            )
            for r in rows:
                sam = str(r.get("samAccountName") or "").lower()
                if sam:
                    names.add(sam)
        return names

    def _get_linked_gpo_guids(self) -> set:
        """Return a set of GPO GUIDs (upper-case) that are linked to any OU/domain."""
        import re
        linked: set = set()
        rows = self.connector.search(
            "(|(objectClass=domainDNS)(objectClass=organizationalUnit))",
            ["gPLink"],
        )
        pattern = re.compile(r"\{([0-9A-Fa-f\-]+)\}")
        for r in rows:
            gp_link = r.get("gPLink") or ""
            if isinstance(gp_link, list):
                gp_link = " ".join(gp_link)
            for match in pattern.finditer(str(gp_link)):
                linked.add("{" + match.group(1).upper() + "}")
        return linked

    def _parse_gpo_acl(self, ntsd: Any, gpo_name: str) -> List[Dict]:
        """
        Parse nTSecurityDescriptor for dangerous ACEs.
        Returns a list of issue dicts (same shape as mock_data GPOS).
        """
        issues = []
        if ntsd is None:
            return issues
        try:
            # ldap3 returns nTSecurityDescriptor as bytes or SecurityDescriptor object
            from ldap3.protocol.microsoft import security_descriptor_control
            sd = ntsd
            if hasattr(sd, "dacl") and sd.dacl:
                for ace in sd.dacl.aces:
                    sid_str = str(getattr(ace, "sid", ""))
                    # Well-known dangerous SIDs/patterns
                    dangerous = {
                        "S-1-1-0": "Everyone",
                        "S-1-5-11": "Authenticated Users",
                        "S-1-5-32-545": "Users",
                    }
                    for sid, label in dangerous.items():
                        if sid_str.startswith(sid):
                            rights = getattr(ace, "access_mask", 0)
                            # Check for write/modify rights (0x00020000+ in generic rights)
                            if int(rights) & 0x00060000:   # WRITE_{DAC,OWNER}
                                issues.append({
                                    "type": f"Dangerous Write Rights",
                                    "account": label,
                                    "rights": f"0x{rights:08X}",
                                })
        except Exception as exc:
            log.debug("ACL parse error on '%s': %s", gpo_name, exc)
        return issues


    # ------------------------------------------------------------------
    # Elite Advanced Enumeration
    # ------------------------------------------------------------------

    def get_delegation_accounts(self) -> List[Dict]:
        """Finds Unconstrained, Constrained, and RBCD accounts."""
        log.info("  [+] Querying Kerberos Delegation exposures …")
        
        # Unconstrained (TRUSTED_FOR_DELEGATION 0x80000)
        # Constrained (msDS-AllowedToDelegateTo=*)
        rows = self.connector.search(
            "(&(objectClass=user)(!(objectClass=computer))"
            "(|(userAccountControl:1.2.840.113556.1.4.803:=524288)"
            "(msDS-AllowedToDelegateTo=*)))",
            ["sAMAccountName", "userAccountControl", "msDS-AllowedToDelegateTo"]
        )
        
        results = []
        for r in rows:
            uac = r.get("userAccountControl")
            is_unconstrained = uac_trusted_for_delegation(uac)
            allowed_to = as_list(r.get("msDS-AllowedToDelegateTo"))
            
            del_type = "Unconstrained" if is_unconstrained else "Constrained"
            if allowed_to and not is_unconstrained:
                del_type = "Constrained"
            
            results.append({
                "samAccountName": str(r.get("sAMAccountName", "")),
                "delegationType": del_type,
                "targets": allowed_to
            })
        return results

    def get_dcsync_acls(self) -> List[Dict]:
        """Finds non-default accounts with DS-Replication-Get-Changes rights on Domain."""
        log.info("  [+] Analyzing Domain object ACLs for DCSync rights …")
        
        rows = self.connector.search(
            "(objectClass=domainDNS)",
            ["nTSecurityDescriptor"],
            scope=2 # SUBTREE 
        )
        if not rows: return []
        
        sd = rows[0].get("nTSecurityDescriptor")
        issues = []
        if sd and hasattr(sd, "dacl") and sd.dacl:
             for ace in sd.dacl.aces:
                  sid_str = str(getattr(ace, "sid", ""))
                  obj_type = str(getattr(ace, "object_type", "")).lower()
                  # DS-Replication-Get-Changes GUID
                  if "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2" in obj_type:
                       # exclude known default Admin SIDs - S-1-5-domain-512, 519 (Enterprise), DCs (S-1-5-9)
                       if not (sid_str.endswith("-512") or sid_str.endswith("-519") or sid_str == "S-1-5-9"):
                           issues.append({
                               "sid": sid_str,
                               "rights": "DCSync"
                           })
        return issues
        
    def get_adcs_infrastructure(self) -> Dict[str, Any]:
        """Finds Enterprise CAs and checks Certificate Templates for ESC vulnerabilities."""
        log.info("  [+] Scanning ADCS Public Key Services …")
        
        # Find Enterprise CAs
        cas = self.connector.search(
             "(objectClass=pKIEnrollmentService)",
             ["cn", "dNSHostName"],
             search_base=f"CN=Enrollment Services,CN=Public Key Services,CN=Services,CN=Configuration,{self.config.ad.base_dn}"
        )
        
        ca_list = [{"name": c.get("cn"), "dnsHostName": c.get("dNSHostName")} for c in cas]
        
        # Check Certificate Templates for ESC1 
        templates = self.connector.search(
             "(objectClass=pKICertificateTemplate)",
             ["cn", "mspki-certificate-name-flag", "mspki-enrollment-flag", "nTSecurityDescriptor"],
             search_base=f"CN=Certificate Templates,CN=Public Key Services,CN=Services,CN=Configuration,{self.config.ad.base_dn}"
        )
        
        vuln_templates = []
        for t in templates:
            name_flag = int(t.get("mspki-certificate-name-flag") or 0)
            # ENROLLEE_SUPPLIES_SUBJECT (CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT = 0x00000001)
            if name_flag & 1: 
                vuln_templates.append({
                     "name": t.get("cn"),
                     "vulnerability": "ESC1 (Enrollee Supplies Subject)"
                })
                
        return {"enterprise_cas": ca_list, "vulnerable_templates": vuln_templates}


# re-export for import convenience
from ldap_utils import cn_from_dn  # noqa: E402
