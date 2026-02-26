"""
Configuration management for AD Security Audit Engine.
Loads from environment variables, config file, or CLI overrides.
"""
import os
from dataclasses import dataclass, field
from typing import Optional


@dataclass
class ADConfig:
    """Active Directory connection configuration."""
    server: str = ""
    domain: str = ""
    username: str = ""
    password: str = ""
    use_ssl: bool = False
    port: int = 389
    base_dn: str = ""          # Auto-computed from domain if empty
    timeout: int = 30

    def __post_init__(self):
        if self.domain and not self.base_dn:
            # Convert "corp.example.com" -> "DC=corp,DC=example,DC=com"
            parts = self.domain.split(".")
            self.base_dn = ",".join(f"DC={p}" for p in parts)


@dataclass
class RiskThresholds:
    """Configurable thresholds for risk scoring."""
    max_privileged_users: int = 10       # DA/EA count before HIGH risk
    stale_account_days: int = 90         # Days inactive = stale
    password_min_length: int = 12
    password_max_age_days: int = 90
    lockout_threshold: int = 5
    spn_kerberoastable_limit: int = 5    # SPNs before HIGH risk
    gpo_unlinked_limit: int = 10


@dataclass
class AuditConfig:
    """Master audit configuration."""
    ad: ADConfig = field(default_factory=ADConfig)
    thresholds: RiskThresholds = field(default_factory=RiskThresholds)
    output_dir: str = "reports"
    mock_mode: bool = False
    verbose: bool = False
    report_title: str = "Active Directory Security Audit Report"
    company_name: str = "Organisation"

    @classmethod
    def from_env(cls) -> "AuditConfig":
        """Build config from environment variables."""
        cfg = cls()
        cfg.ad.server   = os.getenv("AD_SERVER", "")
        cfg.ad.domain   = os.getenv("AD_DOMAIN", "")
        cfg.ad.username = os.getenv("AD_USERNAME", "")
        cfg.ad.password = os.getenv("AD_PASSWORD", "")
        cfg.ad.use_ssl  = os.getenv("AD_USE_SSL", "false").lower() == "true"
        cfg.ad.port     = int(os.getenv("AD_PORT", "389"))
        cfg.mock_mode   = os.getenv("AD_MOCK", "false").lower() == "true"
        cfg.company_name = os.getenv("AD_COMPANY", "Organisation")
        return cfg
