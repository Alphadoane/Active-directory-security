"""
AD Security Audit Engine – Main CLI Entry Point
================================================
Usage examples:

  # Auto-discover DC (domain-joined machine):
  python main.py --auto-discover --user Administrator

  # Explicit connection:
  python main.py --server DC01.corp.local --domain corp.local --user auditor

  # Offline demo with synthetic data:
  # (Removed - system is now strictly real-time)

  # Full run with auto remediation
  python main.py --auto-discover --auto-remediate
"""
import sys, io
# Force UTF-8 output on Windows to avoid cp1252 UnicodeEncodeError
if hasattr(sys.stdout, 'reconfigure'):
    sys.stdout.reconfigure(encoding='utf-8', errors='replace')
else:
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', errors='replace')

import argparse
import getpass
import logging
import os
import webbrowser
from pathlib import Path


def setup_logging(verbose: bool):
    level = logging.DEBUG if verbose else logging.INFO
    fmt = "%(asctime)s  %(levelname)-8s  %(message)s"
    logging.basicConfig(level=level, format=fmt, datefmt="%H:%M:%S")


def parse_args():
    parser = argparse.ArgumentParser(
        description="Active Directory Security Audit Engine",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )

    # ── Connection ────────────────────────────────────────────────────
    conn = parser.add_argument_group("AD Connection")
    conn.add_argument("--server",        help="DC hostname or IP")
    conn.add_argument("--domain",        help="Domain FQDN (e.g. corp.local)")
    conn.add_argument("--user",          help="Username (without domain prefix)")
    conn.add_argument("--password",      help="Password (omit to be prompted securely)")
    conn.add_argument("--ssl",           action="store_true", help="Use LDAPS (port 636)")
    conn.add_argument("--port",          type=int, default=389, help="LDAP port (default 389)")
    conn.add_argument("--auto-discover", action="store_true",
                      help="Auto-detect DC and domain from the local machine environment")

    # ── Mode ──────────────────────────────────────────────────────────
    mode = parser.add_argument_group("Operation Mode")
    mode.add_argument("--auto-remediate", action="store_true",
                      help="Generate an execution-ready PowerShell script to fix findings")
    mode.add_argument("--verbose",  action="store_true", help="Verbose/debug output")

    # ── Output ────────────────────────────────────────────────────────
    out = parser.add_argument_group("Report Options")
    out.add_argument("--output-dir", default="reports", help="Output directory for HTML report")
    out.add_argument("--company",    default="Organisation",
                     help="Company / org name shown in the report header")
    out.add_argument("--title",
                     default="Active Directory Security Audit Report",
                     help="Report title")
    out.add_argument("--no-open",    action="store_true",
                     help="Do not auto-open the report in a browser")

    return parser.parse_args()


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _require_field(label: str, current: str, secret: bool = False) -> str:
    """Prompt the user for a required field if it is empty."""
    if current:
        return current
    if secret:
        return getpass.getpass(f"  {label}: ")
    return input(f"  {label}: ").strip()


def _print_banner():
    print("""
+--------------------------------------------------------------+
|          AD Security Audit Engine  v1.0                      |
|     Automated Risk Scoring  |  Attack Path Modeling          |
+--------------------------------------------------------------+
""")


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    args = parse_args()
    setup_logging(args.verbose)
    log = logging.getLogger("main")

    _print_banner()

    # ── Build config ──────────────────────────────────────────────────
    from config import AuditConfig

    cfg = AuditConfig.from_env()

    # Apply CLI overrides
    if args.server:   cfg.ad.server   = args.server
    if args.domain:   cfg.ad.domain   = args.domain
    if args.user:     cfg.ad.username = args.user
    if args.password: cfg.ad.password = args.password
    if args.ssl:      cfg.ad.use_ssl  = True
    if args.port != 389: cfg.ad.port  = args.port

    cfg.verbose      = args.verbose
    cfg.output_dir   = args.output_dir
    cfg.company_name = args.company
    cfg.report_title = args.title

    # ── Credential handling ───────────────────────────────────────────
    if args.auto_discover:
        # Domain/server will be resolved inside ADConnector.connect()
        log.info("Auto-discover mode – will detect DC and domain automatically.")
    else:
        # Prompt for any missing required fields
        print("  AD Connection Details")
        print("  " + "-" * 40)
        cfg.ad.server   = _require_field("DC hostname / IP", cfg.ad.server)
        cfg.ad.domain   = _require_field("Domain FQDN (e.g. corp.local)", cfg.ad.domain)
        cfg.ad.username = _require_field("Username", cfg.ad.username)
        cfg.ad.password = _require_field("Password", cfg.ad.password, secret=True)
        print()

    # ── Connect ───────────────────────────────────────────────────────
    from ad_connector import ADConnector
    connector = ADConnector(cfg)

    log.info("Connecting to Active Directory …")

    if not connector.connect():
        log.error(
            "Could not establish AD connection. "
            "Check credentials, network, and DC reachability."
        )
        sys.exit(1)

    log.info("Connected  domain=%s  base_dn=%s",
             cfg.ad.domain, cfg.ad.base_dn)

    # ── Enumerate ─────────────────────────────────────────────────────
    from enumerator import Enumerator
    enumerator = Enumerator(connector, cfg)

    log.info("Enumerating AD objects …")
    enum_data = enumerator.run_all()

    # ── Risk Analysis ─────────────────────────────────────────────────
    log.info("Running risk analysis …")
    from risk_engine import RiskEngine
    engine = RiskEngine(cfg)
    result = engine.evaluate(enum_data)

    # ── Console summary ───────────────────────────────────────────────
    print(f"\n{'─'*60}")
    print(f"  Domain             : {result.domain_name}")
    print(f"  Overall Risk Score : {result.overall_score}/100  [{result.overall_level}]")
    counts = result.summary_counts()
    for lvl, cnt in counts.items():
        if cnt:
            print(f"  {lvl:<12}: {cnt} finding(s)")
    print(f"{'─'*60}\n")

    # ── Attack Path Modeling ──────────────────────────────────────────
    log.info("Modeling attack paths …")
    from attack_path import AttackPathAnalyzer
    paths = AttackPathAnalyzer(cfg).analyze(enum_data)
    result.attack_paths = paths
    log.info("Identified %d attack path(s)", len(paths))
    for p in paths:
        print(f"  [!] Path #{p['path_id']} [{p['risk_label']}] "
              f"{p['technique']}  ({p['probability_pct']})")
    print()



    # ── Auto-Remediator (optional) ────────────────────────────────────
    if args.auto_remediate:
        log.info("Generating Auto-Remediation script …")
        from auto_remediator import AutoRemediator
        remediator = AutoRemediator(cfg)
        script_path = remediator.write_script(result)
        print(f"  Remediation Script: {script_path}\n")

    # ── Report ────────────────────────────────────────────────────────
    log.info("Generating HTML report …")
    from report_generator import ReportGenerator
    reporter = ReportGenerator(cfg)
    report_path = reporter.generate(result)
    print(f"  Report saved: {report_path}\n")

    if not args.no_open:
        try:
            webbrowser.open(f"file:///{Path(report_path).resolve()}")
        except Exception:
            pass

    connector.disconnect()
    return 0


if __name__ == "__main__":
    sys.exit(main())
