"""
LDAP Attribute Conversion Utilities
====================================
Translates raw Active Directory LDAP values into Python-native types
that the rest of the audit engine (risk_engine, attack_path, etc.) consumes.

All functions are pure and side-effect-free.
"""
from __future__ import annotations
from datetime import datetime, timedelta, timezone
from typing import Any, List, Optional


# Windows FILETIME epoch: 1601-01-01 00:00:00 UTC
_FILETIME_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)
_100NS = 10_000_000   # 100-nanosecond ticks per second


# ---------------------------------------------------------------------------
# Timestamp conversions
# ---------------------------------------------------------------------------

def filetime_to_dt(value: Any) -> Optional[datetime]:
    """
    Convert a Windows FILETIME (100-ns intervals since 1601-01-01) to a
    timezone-aware UTC datetime.  Returns None for 0, None, or 'never' values.
    """
    if value is None:
        return None
    # ldap3 may return a datetime directly, an int, or a string
    if isinstance(value, datetime):
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)
    try:
        ft = int(value)
    except (TypeError, ValueError):
        return None
    # 0 and 9223372036854775807 (0x7FFFFFFFFFFFFFFF) mean "never"
    if ft <= 0 or ft == 0x7FFFFFFFFFFFFFFF:
        return None
    return _FILETIME_EPOCH + timedelta(seconds=ft / _100NS)


def filetime_to_timedelta(value: Any) -> Optional[timedelta]:
    """
    Convert a FILETIME-encoded *interval* (always negative in AD, e.g. maxPwdAge)
    to a positive timedelta.  Returns None if value is 0 or invalid.
    """
    if value is None:
        return None
    if isinstance(value, timedelta):
        return abs(value)
    try:
        ft = int(value)
    except (TypeError, ValueError):
        return None
    if ft == 0:
        return None
    return timedelta(seconds=abs(ft) / _100NS)


def dt_naive_utc(dt: Optional[datetime]) -> Optional[datetime]:
    """Strip timezone info (risk_engine uses naive UTC datetimes)."""
    if dt is None:
        return None
    return dt.replace(tzinfo=None) if dt.tzinfo else dt


# ---------------------------------------------------------------------------
# userAccountControl bitmask helpers
# ---------------------------------------------------------------------------

UAC_DISABLED           = 0x00000002
UAC_HOMEDIR_REQUIRED   = 0x00000008
UAC_LOCKOUT            = 0x00000010
UAC_PASSWD_NOTREQD     = 0x00000020
UAC_PASSWD_CANT_CHANGE = 0x00000040
UAC_ENCRYPTED_TEXT_PWD = 0x00000080
UAC_NORMAL_ACCOUNT     = 0x00000200
UAC_PWD_NEVER_EXPIRES  = 0x00010000
UAC_SMARTCARD_REQUIRED = 0x00040000
UAC_TRUSTED_FOR_DELEG  = 0x00080000
UAC_NOT_DELEGATED      = 0x00100000
UAC_USE_DES_KEY_ONLY   = 0x00200000
UAC_DONT_REQ_PREAUTH   = 0x00400000  # AS-REP Roastable!
UAC_SERVER_TRUST_ACCT  = 0x00002000  # DC account


def uac_enabled(uac: Any) -> bool:
    """True if account is NOT disabled."""
    if uac is None:
        return True
    try:
        return not bool(int(uac) & UAC_DISABLED)
    except (TypeError, ValueError):
        return True


def uac_pwd_never_expires(uac: Any) -> bool:
    try:
        return bool(int(uac) & UAC_PWD_NEVER_EXPIRES)
    except (TypeError, ValueError):
        return False


def uac_no_preauth(uac: Any) -> bool:
    """True if account does NOT require Kerberos pre-authentication (AS-REP Roastable)."""
    try:
        return bool(int(uac) & UAC_DONT_REQ_PREAUTH)
    except (TypeError, ValueError):
        return False


def uac_des_only(uac: Any) -> bool:
    """True if account only supports DES encryption."""
    try:
        return bool(int(uac) & UAC_USE_DES_KEY_ONLY)
    except (TypeError, ValueError):
        return False


def uac_trusted_for_delegation(uac: Any) -> bool:
    try:
        return bool(int(uac) & UAC_TRUSTED_FOR_DELEG)
    except (TypeError, ValueError):
        return False


# ---------------------------------------------------------------------------
# Encryption type bitmask  (msDS-SupportedEncryptionTypes)
# ---------------------------------------------------------------------------

ENC_DES_CBC_CRC  = 0x01
ENC_DES_CBC_MD5  = 0x02
ENC_RC4_HMAC     = 0x04
ENC_AES128_CTS   = 0x08
ENC_AES256_CTS   = 0x10


def enc_type_label(value: Any, uac: Any = None) -> str:
    """
    Return a human-readable encryption label from msDS-SupportedEncryptionTypes.
    Falls back to UAC DES-only flag if the attribute is absent.
    Precedence: DES > RC4 > AES128 > AES256 (worst wins for risk scoring).
    """
    if value is None:
        # No explicit encryption types set; RC4 is the Windows default
        if uac and uac_des_only(uac):
            return "DES"
        return "RC4-HMAC"
    try:
        et = int(value)
    except (TypeError, ValueError):
        return "RC4-HMAC"

    if et == 0:
        return "RC4-HMAC"  # 0 = default (RC4)
    if et & (ENC_DES_CBC_CRC | ENC_DES_CBC_MD5):
        return "DES"
    if et & ENC_RC4_HMAC:
        return "RC4-HMAC"
    if et & ENC_AES128_CTS:
        return "AES128"
    if et & ENC_AES256_CTS:
        return "AES256"
    return "RC4-HMAC"


# ---------------------------------------------------------------------------
# DN / memberOf helpers
# ---------------------------------------------------------------------------

def cn_from_dn(dn: str) -> str:
    """Extract the CN value from a Distinguished Name string.
    'CN=Domain Admins,CN=Users,DC=corp,DC=local' → 'Domain Admins'
    """
    if not dn:
        return ""
    for part in dn.split(","):
        part = part.strip()
        if part.upper().startswith("CN="):
            return part[3:]
    return dn


def member_of_cns(member_of: Any) -> List[str]:
    """
    Convert ldap3 memberOf value (string or list of DNs) to a list of CN strings.
    """
    if member_of is None:
        return []
    if isinstance(member_of, str):
        return [cn_from_dn(member_of)]
    try:
        return [cn_from_dn(dn) for dn in member_of if dn]
    except TypeError:
        return []


def as_list(value: Any) -> List[str]:
    """Ensure a value (str, list, None) is always returned as a list of strings."""
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        return [str(v) for v in value if v]
    return [str(value)]


# ---------------------------------------------------------------------------
# Password policy helpers
# ---------------------------------------------------------------------------
# AD stores maxPwdAge as a *negative* large integer (100-ns intervals).
# lockoutThreshold = 0 means lockout is DISABLED.

def parse_pwd_age_days(value: Any) -> Optional[int]:
    """Return max password age in days, or None if 'never expires'."""
    td = filetime_to_timedelta(value)
    if td is None:
        return None
    return td.days


def parse_lockout_duration_minutes(value: Any) -> Optional[int]:
    """Return lockout duration in minutes."""
    td = filetime_to_timedelta(value)
    if td is None:
        return None
    return int(td.total_seconds() // 60)
