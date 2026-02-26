"""
HTML Executive Report Generator.
Uses a self-contained Jinja2 template to produce a rich report.
"""
from __future__ import annotations
import os
import json
import logging
from datetime import datetime
from pathlib import Path
from typing import Any, Dict

from risk_engine import AuditResult, RISK_COLORS

log = logging.getLogger(__name__)


class ReportGenerator:
    """Builds an HTML executive security report from AuditResult data."""

    def __init__(self, config):
        self.config = config
        self.output_dir = Path(config.output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)

    def generate(self, result: AuditResult, simulations: list | None = None) -> str:
        """
        Generate the HTML report and return its file path.
        """
        try:
            from jinja2 import Environment, FileSystemLoader, select_autoescape, TemplateNotFound
            template_dir = Path(__file__).parent / "templates"
            env = Environment(
                loader=FileSystemLoader(str(template_dir)),
                autoescape=select_autoescape(["html"]),
            )
            env.filters["risk_color"] = lambda lvl: RISK_COLORS.get(lvl, "#95a5a6")
            env.filters["score_width"] = lambda s: min(max(int(s), 0), 100)
            template = env.get_template("report.html")
        except (ImportError, TemplateNotFound, Exception):
            log.info("Using built-in HTML report generator.")
            return self._generate_basic(result, simulations)

        counts = result.summary_counts()
        category_data = self._build_category_data(result)

        html = template.render(
            title=self.config.report_title,
            company=self.config.company_name,
            domain=result.domain_name,
            timestamp=result.timestamp,
            generated_at=datetime.utcnow().strftime("%Y-%m-%d %H:%M UTC"),
            overall_score=result.overall_score,
            overall_level=result.overall_level,
            overall_color=RISK_COLORS.get(result.overall_level, "#95a5a6"),
            findings=result.findings,
            counts=counts,
            category_data=json.dumps(category_data),
            attack_paths=result.attack_paths,
            simulations=simulations or [],
            enum=result.enumeration,
        )

        ts = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
        filename = f"ad_audit_{result.domain_name}_{ts}.html"
        filepath = self.output_dir / filename
        filepath.write_text(html, encoding="utf-8")
        log.info("Report saved to: %s", filepath)
        return str(filepath)

    # ------------------------------------------------------------------
    # Fallback basic HTML (no Jinja2 dependency)
    # ------------------------------------------------------------------

    def _generate_basic(self, result: AuditResult, simulations) -> str:
        """Pure-Python string-based HTML report fallback."""
        counts = result.summary_counts()

        def badge(level, text=None):
            col = RISK_COLORS.get(level, "#95a5a6")
            return f'<span class="badge" style="background:{col}">{text or level}</span>'

        findings_html = ""
        for f in sorted(result.findings, key=lambda x: -x.score):
            ev_html = "".join(f"<li><code>{e}</code></li>" for e in f.evidence[:5])
            
            exploit_cmd = ""
            target = f.affected[0] if getattr(f, "affected", None) else "<target>"
            t = f.title
            cmd = ""
            if "Kerberoastable" in t: cmd = f"Rubeus.exe kerberoast /user:{target} /nowrap"
            elif "AS-REP" in t: cmd = f"Rubeus.exe asreproast /user:{target} /nowrap"
            elif "Unconstrained" in t: cmd = f"Rubeus.exe monitor /interval:5"
            elif "DCSync" in t: cmd = f"mimikatz.exe \"lsadump::dcsync /domain:YOUR_DOMAIN /user:{target}\" \"exit\""
            elif "ESC1" in t: cmd = f"Certify.exe request /ca:YOUR_CA /template:{target} /altname:Administrator"
            elif "Stale Privileged" in t: cmd = f"crackmapexec smb <DC_IP> -u {target} -p <PASSWORD> --lsa"

            if cmd:
                exploit_cmd = f'<div class="exploit"><strong>🥷 Exploitation Command (For Pentesters):</strong><br><code>{cmd}</code></div>'

            findings_html += f"""
            <div class="finding-card" data-level="{f.risk_level}">
              <div class="finding-header">
                {badge(f.risk_level)} &nbsp;
                <strong>{f.category}</strong> — {f.title}
                {f'<span class="mitre">{f.mitre_id}</span>' if f.mitre_id else ''}
              </div>
              <p>{f.description}</p>
              <ul>{ev_html}</ul>
              {exploit_cmd}
              <div class="remediation"><strong>🔧 Remediation:</strong> {f.remediation}</div>
            </div>"""

        paths_html = ""
        for p in result.attack_paths:
            steps = " → ".join(f'<span class="path-node">{n}</span>' for n in p["nodes"])
            paths_html += f"""
            <div class="attack-path" data-level="{p['risk_label']}">
              <div class="path-header">
                {badge(p['risk_label'])} Path #{p['path_id']}: {p['technique']}
                <span class="prob">{p['probability_pct']} probability</span>
                <span class="mitre">{p['mitre_id']}</span>
              </div>
              <div class="path-chain">{steps}</div>
              <p>{p['description']}</p>
            </div>"""

        sim_html = ""
        for s in (simulations or []):
            delta = s.get("score_delta", 0)
            delta_html = f'<span class="{"pos-delta" if delta > 0 else "neg-delta"}">{"▼" if delta > 0 else "▲"} {abs(delta)} pts</span>'
            sim_html += f"""
            <tr>
              <td>{s['scenario_name']}</td>
              <td>{s['scenario_desc']}</td>
              <td><strong>{s['original_score']}</strong></td>
              <td><strong>{s['simulated_score']}</strong></td>
              <td>{delta_html}</td>
              <td>{s['findings_reduced']} fewer findings</td>
            </tr>"""

        now = datetime.utcnow().strftime("%Y-%m-%d %H:%M UTC")
        overall_color = RISK_COLORS.get(result.overall_level, "#95a5a6")

        html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{self.config.report_title}</title>
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700;800;900&display=swap" rel="stylesheet">
<script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.0/dist/chart.umd.min.js"></script>
<style>
  :root {{
    --bg: #0a0e1a; --surface: #111827; --surface2: #1a2332;
    --border: #1e2d3d; --text: #e2e8f0; --muted: #8b949e;
    --accent: #3b82f6; --critical: #e74c3c; --high: #e67e22;
    --medium: #f1c40f; --low: #2ecc71; --info: #95a5a6;
  }}
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{
    font-family: 'Inter', sans-serif; background: var(--bg);
    color: var(--text); min-height: 100vh; line-height: 1.6;
  }}

  /* ── HEADER ── */
  .header {{
    background: linear-gradient(135deg, #0f172a 0%, #1e3a5f 50%, #0f172a 100%);
    border-bottom: 1px solid var(--border); padding: 40px 60px;
    position: relative; overflow: hidden;
  }}
  .header::before {{
    content: ''; position: absolute; top: -50%; left: -50%;
    width: 200%; height: 200%;
    background: radial-gradient(ellipse at 60% 50%, rgba(59,130,246,0.08) 0%, transparent 60%);
    pointer-events: none;
  }}
  .header-inner {{ max-width: 1400px; margin: 0 auto; position: relative; }}
  .header-top {{ display: flex; align-items: center; justify-content: space-between; margin-bottom: 30px; }}
  .logo {{ display: flex; align-items: center; gap: 12px; }}
  .logo-icon {{
    width: 44px; height: 44px; background: var(--accent);
    border-radius: 10px; display: flex; align-items: center; justify-content: center;
    font-size: 22px;
  }}
  .logo-text {{ font-size: 18px; font-weight: 700; letter-spacing: -0.3px; }}
  .logo-sub {{ font-size: 12px; color: var(--muted); }}
  .report-meta {{ text-align: right; font-size: 12px; color: var(--muted); }}
  .report-meta strong {{ color: var(--text); }}
  .header-title {{ font-size: 38px; font-weight: 800; letter-spacing: -1px; margin-bottom: 8px;
    background: linear-gradient(to right, #e2e8f0, #93c5fd); -webkit-background-clip: text;
    -webkit-text-fill-color: transparent; background-clip: text; }}
  .header-subtitle {{ font-size: 15px; color: var(--muted); }}

  /* ── LAYOUT ── */
  .main {{ max-width: 1400px; margin: 0 auto; padding: 40px 60px; }}
  .grid-3 {{ display: grid; grid-template-columns: repeat(3, 1fr); gap: 20px; margin-bottom: 30px; }}
  .grid-2 {{ display: grid; grid-template-columns: 1fr 1fr; gap: 20px; margin-bottom: 30px; }}
  section {{ margin-bottom: 40px; }}
  h2 {{ font-size: 20px; font-weight: 700; margin-bottom: 18px; display: flex; align-items: center; gap: 10px; }}
  h2 .section-num {{
    width: 28px; height: 28px; background: var(--accent); border-radius: 6px;
    display: flex; align-items: center; justify-content: center; font-size: 13px; font-weight: 700;
  }}

  /* ── CARDS ── */
  .card {{
    background: var(--surface); border: 1px solid var(--border);
    border-radius: 14px; padding: 24px; transition: transform 0.2s;
  }}
  .card:hover {{ transform: translateY(-2px); }}
  .card-label {{ font-size: 11px; text-transform: uppercase; letter-spacing: 1px; color: var(--muted); margin-bottom: 8px; }}
  .card-value {{ font-size: 36px; font-weight: 800; line-height: 1; }}
  .card-sub {{ font-size: 12px; color: var(--muted); margin-top: 6px; }}

  /* ── RISK GAUGE ── */
  .gauge-card {{
    background: var(--surface); border: 1px solid var(--border);
    border-radius: 14px; padding: 32px; text-align: center;
    grid-column: span 1;
  }}
  .risk-score-circle {{
    width: 140px; height: 140px; border-radius: 50%; margin: 0 auto 16px;
    display: flex; flex-direction: column; align-items: center; justify-content: center;
    font-size: 42px; font-weight: 900; border: 6px solid;
    box-shadow: 0 0 40px -10px;
  }}
  .risk-level-badge {{
    display: inline-block; padding: 6px 18px; border-radius: 20px;
    font-size: 14px; font-weight: 700; margin-top: 10px; letter-spacing: 1px;
  }}

  /* ── PROGRESS BARS ── */
  .score-bar-wrap {{ margin-bottom: 14px; }}
  .score-bar-label {{ display: flex; justify-content: space-between; font-size: 13px; margin-bottom: 6px; }}
  .score-bar-bg {{ background: var(--surface2); border-radius: 4px; height: 8px; overflow: hidden; }}
  .score-bar-fill {{ height: 100%; border-radius: 4px; transition: width 0.8s cubic-bezier(.4,0,.2,1); }}

  /* ── BADGES ── */
  .badge {{
    display: inline-block; padding: 3px 10px; border-radius: 11px;
    font-size: 11px; font-weight: 700; letter-spacing: 0.5px; color: #fff;
    text-transform: uppercase;
  }}
  .mitre {{ font-size: 11px; color: var(--accent); border: 1px solid var(--accent);
    border-radius: 4px; padding: 2px 6px; font-family: monospace; }}

  /* ── FINDINGS ── */
  .filter-bar {{ display: flex; gap: 10px; margin-bottom: 18px; flex-wrap: wrap; }}
  .filter-btn {{
    padding: 6px 16px; border-radius: 20px; border: 1px solid var(--border);
    background: var(--surface); color: var(--text); cursor: pointer;
    font-size: 12px; font-weight: 600; transition: all 0.2s;
  }}
  .filter-btn.active, .filter-btn:hover {{ background: var(--accent); border-color: var(--accent); }}
  .finding-card {{
    background: var(--surface); border: 1px solid var(--border);
    border-radius: 12px; padding: 20px; margin-bottom: 14px;
    border-left: 4px solid; transition: all 0.2s;
  }}
  .finding-card:hover {{ background: var(--surface2); }}
  .finding-header {{ display: flex; align-items: center; gap: 8px; margin-bottom: 10px; flex-wrap: wrap; }}
  .finding-card p {{ color: var(--muted); font-size: 14px; margin-bottom: 10px; }}
  .finding-card ul {{ padding-left: 20px; font-size: 13px; color: var(--muted); margin-bottom: 10px; }}
  .finding-card code {{ background: var(--surface2); padding: 2px 6px; border-radius: 4px; font-size: 12px; }}
  .exploit {{
    background: rgba(231,76,60,0.08); border: 1px solid rgba(231,76,60,0.2);
    border-radius: 8px; padding: 10px 14px; font-size: 13px; margin-bottom: 10px; color: var(--text);
  }}
  .exploit code {{ background: #000; color: #0f0; display: block; padding: 8px; margin-top: 6px; border-left: 3px solid var(--critical); }}
  .remediation {{
    background: rgba(59,130,246,0.08); border: 1px solid rgba(59,130,246,0.2);
    border-radius: 8px; padding: 10px 14px; font-size: 13px;
  }}

  /* ── ATTACK PATHS ── */
  .attack-path {{
    background: var(--surface); border: 1px solid var(--border);
    border-radius: 12px; padding: 20px; margin-bottom: 14px;
    border-left: 4px solid var(--critical);
  }}
  .path-header {{ display: flex; align-items: center; gap: 10px; flex-wrap: wrap; margin-bottom: 12px; }}
  .path-chain {{ display: flex; align-items: center; flex-wrap: wrap; gap: 4px; margin-bottom: 12px; }}
  .path-node {{
    background: var(--surface2); border: 1px solid var(--border);
    border-radius: 6px; padding: 4px 10px; font-size: 12px; font-weight: 500;
  }}
  .path-chain span + span::before {{ content: ' → '; color: var(--muted); font-size: 12px; }}
  .prob {{
    margin-left: auto; font-size: 13px; font-weight: 700;
    color: var(--critical); background: rgba(231,76,60,0.1);
    padding: 3px 10px; border-radius: 6px;
  }}

  /* ── SIMULATION TABLE ── */
  .sim-table {{ width: 100%; border-collapse: collapse; font-size: 14px; }}
  .sim-table th {{
    text-align: left; padding: 10px 14px; font-size: 11px;
    text-transform: uppercase; letter-spacing: 1px; color: var(--muted);
    border-bottom: 1px solid var(--border);
  }}
  .sim-table td {{ padding: 12px 14px; border-bottom: 1px solid rgba(255,255,255,0.04); }}
  .sim-table tr:hover td {{ background: var(--surface2); }}
  .pos-delta {{ color: var(--low); font-weight: 700; }}
  .neg-delta {{ color: var(--critical); font-weight: 700; }}

  /* ── DOMAIN STATS ── */
  .stat-grid {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 16px; }}
  .stat-item {{ text-align: center; }}
  .stat-num {{ font-size: 28px; font-weight: 800; color: var(--accent); }}
  .stat-lbl {{ font-size: 12px; color: var(--muted); margin-top: 4px; }}

  /* ── FOOTER ── */
  .footer {{
    text-align: center; padding: 30px 60px;
    border-top: 1px solid var(--border); color: var(--muted); font-size: 12px;
    margin-top: 30px;
  }}

  /* ── CHART CONTAINER ── */
  .chart-container {{ position: relative; height: 220px; }}

  @media (max-width: 900px) {{
    .main, .header {{ padding: 20px; }}
    .grid-3, .grid-2 {{ grid-template-columns: 1fr; }}
    .stat-grid {{ grid-template-columns: repeat(2, 1fr); }}
    .header-title {{ font-size: 26px; }}
  }}
</style>
</head>
<body>

<!-- HEADER -->
<header class="header">
  <div class="header-inner">
    <div class="header-top">
      <div class="logo">
        <div class="logo-icon">🔐</div>
        <div>
          <div class="logo-text">AD Audit Engine</div>
          <div class="logo-sub">Active Directory Security Assessment</div>
        </div>
      </div>
      <div class="report-meta">
        <div>Organisation: <strong>{self.config.company_name}</strong></div>
        <div>Domain: <strong>{result.domain_name}</strong></div>
        <div>Generated: <strong>{now}</strong></div>
        <div>Classification: <strong style="color:var(--critical)">CONFIDENTIAL</strong></div>
      </div>
    </div>
    <h1 class="header-title">{self.config.report_title}</h1>
    <p class="header-subtitle">Executive-level security posture assessment with automated risk scoring, attack path modeling, and remediation guidance.</p>
  </div>
</header>

<main class="main">

  <!-- SECTION 1: EXECUTIVE SUMMARY -->
  <section>
    <h2><span class="section-num">1</span> Executive Summary</h2>
    <div class="grid-3">

      <!-- Risk Gauge -->
      <div class="gauge-card">
        <div class="card-label">Overall Risk Score</div>
        <div class="risk-score-circle" style="border-color:{overall_color}; box-shadow: 0 0 40px -10px {overall_color}; color:{overall_color}">
          {result.overall_score}
        </div>
        <div class="card-label" style="margin-top:4px">out of 100</div>
        <span class="risk-level-badge" style="background:{overall_color}22; color:{overall_color}; border:1px solid {overall_color}55">
          {result.overall_level}
        </span>
      </div>

      <!-- Finding counts -->
      <div class="card">
        <div class="card-label">Finding Breakdown</div>
        <div style="margin-top:10px">
          {"".join(f'''<div class="score-bar-wrap">
            <div class="score-bar-label"><span style="color:{RISK_COLORS.get(lvl,"#999")}">{lvl}</span><span>{cnt}</span></div>
            <div class="score-bar-bg"><div class="score-bar-fill" style="width:{min(cnt*8,100)}%; background:{RISK_COLORS.get(lvl,"#999")}"></div></div>
          </div>''' for lvl, cnt in counts.items() if cnt > 0)}
        </div>
        <div class="card-sub" style="margin-top:14px">Total: <strong>{len(result.findings)} findings</strong></div>
      </div>

      <!-- Category scores -->
      <div class="card">
        <div class="card-label">Category Risk Scores</div>
        <div style="margin-top:10px">
          {"".join(f'''<div class="score-bar-wrap">
            <div class="score-bar-label"><span>{cat}</span><span style="font-weight:700">{score}</span></div>
            <div class="score-bar-bg"><div class="score-bar-fill" style="width:{score}%; background:{"#e74c3c" if score>=80 else "#e67e22" if score>=60 else "#f1c40f" if score>=40 else "#2ecc71"}"></div></div>
          </div>''' for cat, score in sorted(result.category_scores.items(), key=lambda x:-x[1]))}
        </div>
      </div>
    </div>

    <!-- Domain stats -->
    <div class="card" style="margin-bottom:20px">
      <div class="card-label" style="margin-bottom: 16px">Domain Statistics</div>
      <div class="stat-grid">
        <div class="stat-item"><div class="stat-num">{result.enumeration.get("domain_meta",{}).get("totalUsers","—")}</div><div class="stat-lbl">Total Users</div></div>
        <div class="stat-item"><div class="stat-num">{result.enumeration.get("domain_meta",{}).get("totalComputers","—")}</div><div class="stat-lbl">Computers</div></div>
        <div class="stat-item"><div class="stat-num">{result.enumeration.get("domain_meta",{}).get("totalGroups","—")}</div><div class="stat-lbl">Groups</div></div>
        <div class="stat-item"><div class="stat-num">{len(result.findings)}</div><div class="stat-lbl">Security Findings</div></div>
      </div>
    </div>
  </section>

  <!-- SECTION 2: FINDINGS -->
  <section id="findings">
    <h2><span class="section-num">2</span> Security Findings</h2>
    <div class="filter-bar">
      <button class="filter-btn active" onclick="filterFindings('all', this)">All ({len(result.findings)})</button>
      {"".join(f'<button class="filter-btn" onclick="filterFindings(\\"{lvl}\\", this)" style="border-color:{RISK_COLORS.get(lvl,"")}55">{lvl} ({cnt})</button>' for lvl, cnt in counts.items() if cnt > 0)}
    </div>
    <div id="findings-container">
      {"".join(f'<div class="finding-card" data-level="{f.risk_level}" style="border-left-color:{f.color}">' +
               f'<div class="finding-header"><span class="badge" style="background:{f.color}">{f.risk_level}</span>' +
               f'<strong style="font-size:15px">{f.title}</strong>' +
               (f'<span class="mitre">{f.mitre_id}</span>' if f.mitre_id else '') +
               f'<span style="margin-left:auto;font-size:12px;color:var(--muted)">{f.category}</span></div>' +
               f'<p>{f.description}</p>' +
               (f'<ul>{"".join(f"<li><code>{e}</code></li>" for e in f.evidence[:6])}</ul>' if f.evidence else '') +
               (f'<div class="exploit"><strong>🥷 Exploitation Command (For Pentesters):</strong><br><code>{(lambda c: getattr(c, "cmd", ""))()}</code></div>' if False else '') +
               f'<div class="remediation">🔧 <strong>Remediation:</strong> {f.remediation}</div>' +
               '</div>'
               for f in sorted(result.findings, key=lambda x: -x.score))}
    </div>
  </section>

  <!-- SECTION 3: ATTACK PATHS -->
  <section id="attack-paths">
    <h2><span class="section-num">3</span> Attack Path Analysis</h2>
    <p style="color:var(--muted);margin-bottom:18px;font-size:14px">
      Modeled privilege escalation paths based on discovered misconfigurations. Probability scores indicate likelihood of successful exploitation by a skilled attacker.
    </p>
    {paths_html if paths_html else '<div class="card" style="color:var(--low);text-align:center;padding:30px">✅ No high-risk attack paths identified.</div>'}
  </section>

  <!-- SECTION 4: WHAT-IF SIMULATIONS -->
  <section id="simulations">
    <h2><span class="section-num">4</span> What-If Remediation Simulations</h2>
    <p style="color:var(--muted);margin-bottom:18px;font-size:14px">
      Projected risk score changes if specific remediation actions were applied.
    </p>
    <div class="card">
      <table class="sim-table">
        <thead><tr><th>Scenario</th><th>Description</th><th>Current Score</th><th>Projected Score</th><th>Impact</th><th>Findings</th></tr></thead>
        <tbody>{sim_html if sim_html else '<tr><td colspan="6" style="text-align:center;color:var(--muted)">No simulations run.</td></tr>'}</tbody>
      </table>
    </div>
  </section>

</main>

<footer class="footer">
  <p>Generated by <strong>AD Security Audit Engine</strong> · {now} · <span style="color:var(--critical)">CONFIDENTIAL – For authorised personnel only</span></p>
</footer>

<script>
function filterFindings(level, btn) {{
  document.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
  document.querySelectorAll('#findings-container .finding-card').forEach(card => {{
    card.style.display = (level === 'all' || card.dataset.level === level) ? 'block' : 'none';
  }});
}}

// Animate score bars on load
window.addEventListener('load', () => {{
  document.querySelectorAll('.score-bar-fill').forEach(bar => {{
    const w = bar.style.width;
    bar.style.width = '0%';
    setTimeout(() => bar.style.width = w, 200);
  }});
}});
</script>
</body>
</html>"""

        ts = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
        domain = result.domain_name.replace(".", "_")
        filename = f"ad_audit_{domain}_{ts}.html"
        filepath = self.output_dir / filename
        filepath.write_text(html, encoding="utf-8")
        log.info("Report saved to: %s", filepath)
        return str(filepath)

    def _build_category_data(self, result: AuditResult) -> Dict:
        cats = list(result.category_scores.keys())
        scores = [result.category_scores[c] for c in cats]
        return {"labels": cats, "scores": scores}
