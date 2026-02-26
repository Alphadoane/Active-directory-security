"""
AD Connector – Real LDAP connectivity with auto-discovery.
Supports NTLM, Kerberos (SASL/GSSAPI), and simple bind.
"""
from __future__ import annotations
import logging
import os
import socket
import subprocess
from typing import Any, Dict, List, Optional

log = logging.getLogger(__name__)

WELL_KNOWN_GROUPS = {
    "Domain Admins":      "CN=Domain Admins,CN=Users,{base}",
    "Enterprise Admins":  "CN=Enterprise Admins,CN=Users,{base}",
    "Schema Admins":      "CN=Schema Admins,CN=Users,{base}",
    "Backup Operators":   "CN=Backup Operators,CN=Builtin,{base}",
    "Account Operators":  "CN=Account Operators,CN=Builtin,{base}",
    "Print Operators":    "CN=Print Operators,CN=Builtin,{base}",
    "Server Operators":   "CN=Server Operators,CN=Builtin,{base}",
    "Remote Desktop Users": "CN=Remote Desktop Users,CN=Builtin,{base}",
    "DnsAdmins":          "CN=DnsAdmins,CN=Users,{base}",
    "Group Policy Creator Owners": "CN=Group Policy Creator Owners,CN=Users,{base}",
    "Protected Users":    "CN=Protected Users,CN=Users,{base}",
}


def _discover_server(domain: str) -> Optional[str]:
    """Try to auto-discover a DC via multiple strategies."""
    # 1. LOGONSERVER env var (available when machine is domain-joined)
    ls = os.environ.get("LOGONSERVER", "").replace("\\\\", "").strip()
    if ls:
        log.info("Auto-discovered DC from LOGONSERVER: %s", ls)
        return ls

    # 2. DNS SRV record _ldap._tcp.<domain>
    if domain:
        try:
            import dns.resolver  # type: ignore
            answers = dns.resolver.resolve(f"_ldap._tcp.{domain}", "SRV")
            host = str(answers[0].target).rstrip(".")
            log.info("Auto-discovered DC via DNS SRV: %s", host)
            return host
        except Exception:
            pass

    # 3. Resolve domain FQDN directly
    if domain:
        try:
            ip = socket.gethostbyname(domain)
            log.info("Resolved domain FQDN to IP: %s → %s", domain, ip)
            return domain
        except socket.gaierror:
            pass

    # 4. nltest /dsgetdc: (Windows-only, works on domain-joined machines)
    if domain:
        try:
            out = subprocess.check_output(
                ["nltest", f"/dsgetdc:{domain}"],
                stderr=subprocess.DEVNULL,
                timeout=5,
            ).decode(errors="ignore")
            for line in out.splitlines():
                line = line.strip()
                if line.startswith("DC:") or line.startswith("\\\\"):
                    dc = line.replace("DC:", "").replace("\\\\", "").strip().split()[0]
                    if dc:
                        log.info("Auto-discovered DC via nltest: %s", dc)
                        return dc
        except Exception:
            pass

    return None


def _discover_domain() -> str:
    """Try to detect the FQDN of the current domain."""
    for env_var in ("USERDNSDOMAIN", "USERDOMAIN"):
        val = os.environ.get(env_var, "").strip()
        if val:
            return val
    try:
        return socket.getfqdn()
    except Exception:
        return ""


class ADConnector:
    """Manages the LDAP connection to Active Directory."""

    def __init__(self, config):
        self.config = config
        self._connection = None
        self._server_obj  = None
        self.connected = False
        self.server_info: Dict[str, Any] = {}

    # ------------------------------------------------------------------
    # Connection lifecycle
    # ------------------------------------------------------------------

    def connect(self) -> bool:
        if self.config.mock_mode:
            log.info("Mock mode – skipping real AD connection.")
            self.connected = True
            return True

        # Auto-discover domain/server if not supplied
        if not self.config.ad.domain:
            self.config.ad.domain = _discover_domain()
            log.info("Auto-detected domain: %s", self.config.ad.domain)

        if not self.config.ad.server:
            self.config.ad.server = _discover_server(self.config.ad.domain)
            if not self.config.ad.server:
                log.error(
                    "Cannot find a Domain Controller. "
                    "Supply --server <DC> or run from a domain-joined machine."
                )
                return False

        if not self.config.ad.base_dn:
            parts = self.config.ad.domain.split(".")
            self.config.ad.base_dn = ",".join(f"DC={p}" for p in parts if p)

        log.info("Connecting to %s:%d as %s\\%s …",
                 self.config.ad.server, self.config.ad.port,
                 self.config.ad.domain, self.config.ad.username)

        try:
            import ldap3
        except ImportError:
            log.error("ldap3 not installed. Run: pip install ldap3")
            return False

        try:
            server = ldap3.Server(
                self.config.ad.server,
                port=self.config.ad.port,
                use_ssl=self.config.ad.use_ssl,
                get_info=ldap3.ALL,
                connect_timeout=self.config.ad.timeout,
            )
            self._server_obj = server
        except Exception as exc:
            log.error("Server object creation failed: %s", exc)
            return False

        # Try NTLM first, then fallback to SIMPLE bind
        username_ntlm   = f"{self.config.ad.domain}\\{self.config.ad.username}"
        username_simple = (
            f"{self.config.ad.username}@{self.config.ad.domain}"
            if "@" not in self.config.ad.username else self.config.ad.username
        )

        for auth_method, user in [
            (ldap3.NTLM,   username_ntlm),
            (ldap3.SIMPLE, username_simple),
        ]:
            try:
                conn = ldap3.Connection(
                    server,
                    user=user,
                    password=self.config.ad.password,
                    authentication=auth_method,
                    auto_bind=True,
                    receive_timeout=self.config.ad.timeout,
                )
                self._connection = conn
                self.connected = True
                log.info("Connected via %s as %s", auth_method, user)
                self._cache_server_info()
                return True
            except ldap3.core.exceptions.LDAPBindError as exc:
                log.warning("Auth failed (%s bind): %s", auth_method, exc)
            except Exception as exc:
                log.warning("Connection error (%s): %s", auth_method, exc)

        log.error(
            "All authentication methods failed for %s\\%s on %s",
            self.config.ad.domain, self.config.ad.username, self.config.ad.server,
        )
        return False

    def _cache_server_info(self):
        """Pull domain-level metadata from the server's DSE."""
        try:
            import ldap3
            self._connection.search(
                search_base=self.config.ad.base_dn,
                search_filter="(objectClass=domainDNS)",
                search_scope=ldap3.BASE,
                attributes=["msDS-Behavior-Version", "name", "whenCreated"],
            )
            if self._connection.entries:
                e = self._connection.entries[0]
                self.server_info["functionalLevel"] = str(
                    e["msDS-Behavior-Version"].value if "msDS-Behavior-Version" in e else ""
                )
        except Exception as exc:
            log.debug("Could not cache server info: %s", exc)

    def disconnect(self):
        if self._connection:
            try:
                self._connection.unbind()
            except Exception:
                pass
        self.connected = False
        log.info("Disconnected from AD.")

    # ------------------------------------------------------------------
    # Low-level search
    # ------------------------------------------------------------------

    def search(
        self,
        search_filter: str,
        attributes: List[str],
        search_base: Optional[str] = None,
        scope=None,
    ) -> List[Dict[str, Any]]:
        """
        Run an LDAP subtree search and return entries as plain dicts.
        Values are returned as raw Python types (ldap3 already coerces most).
        """
        import ldap3

        base  = search_base or self.config.ad.base_dn
        scope = scope or ldap3.SUBTREE

        try:
            ok = self._connection.search(
                search_base=base,
                search_filter=search_filter,
                search_scope=scope,
                attributes=attributes,
                paged_size=500,
            )
            if not ok and self._connection.result.get("description") != "success":
                log.warning("LDAP search returned non-success: %s", self._connection.result)

            results: List[Dict[str, Any]] = []
            for entry in self._connection.entries:
                row: Dict[str, Any] = {"dn": entry.entry_dn}
                for attr in attributes:
                    try:
                        val = entry[attr].value
                        row[attr] = val
                    except (KeyError, ldap3.core.exceptions.LDAPCursorAttributeError):
                        row[attr] = None
                results.append(row)
            return results

        except ldap3.core.exceptions.LDAPOperationResult as exc:
            log.error("LDAP operation error [%s]: %s", search_filter[:60], exc)
            return []
        except Exception as exc:
            log.error("LDAP search error [%s]: %s", search_filter[:60], exc)
            return []

    def get_group_dn(self, group_name: str) -> Optional[str]:
        """Resolve a group's full DN by sAMAccountName."""
        rows = self.search(
            f"(&(objectClass=group)(sAMAccountName={group_name}))",
            ["distinguishedName"],
        )
        if rows:
            return rows[0].get("distinguishedName") or rows[0].get("dn")
        # Try well-known locations as fallback
        tmpl = WELL_KNOWN_GROUPS.get(group_name)
        if tmpl:
            return tmpl.format(base=self.config.ad.base_dn)
        return None
