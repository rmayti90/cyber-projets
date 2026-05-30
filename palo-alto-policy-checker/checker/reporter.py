"""
Génère des rapports qualité en format HTML, JSON et texte.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import List

from .models import AnalysisReport, CheckResult, Finding, Severity, SEVERITY_COLOR

_SEV_BADGE = {
    Severity.CRITICAL: "🔴 CRITICAL",
    Severity.HIGH: "🟠 HIGH",
    Severity.MEDIUM: "🟡 MEDIUM",
    Severity.LOW: "🔵 LOW",
    Severity.INFO: "⚪ INFO",
}


# ---------------------------------------------------------------------------
# Text report
# ---------------------------------------------------------------------------

def _text_report(report: AnalysisReport) -> str:
    lines: List[str] = []
    sep = "=" * 72

    lines.append(sep)
    lines.append("  PALO ALTO FIREWALL — RAPPORT QUALITÉ DES POLICIES")
    lines.append(sep)
    lines.append(f"  Équipement : {report.device_name}  |  vSys : {report.vsys}")
    lines.append(f"  Analyse    : {report.timestamp}")
    lines.append(f"  Règles     : {report.rule_count}")
    lines.append(f"  Score      : {report.score}/100")
    lines.append(sep)

    by_sev = report.findings_by_severity
    lines.append("\nRÉSUMÉ PAR SÉVÉRITÉ")
    lines.append("-" * 40)
    for sev in Severity:
        count = len(by_sev[sev])
        lines.append(f"  {_SEV_BADGE[sev]:<20} : {count:>3} finding(s)")

    lines.append("\nDÉTAIL DES FINDINGS")
    for result in report.check_results:
        if not result.findings:
            continue
        lines.append(f"\n[{result.check_id}] {result.check_name}")
        lines.append(f"  Sévérité : {result.severity.value}")
        lines.append(f"  Catégorie: {result.category}")
        for finding in result.findings:
            lines.append(f"  → Règle : {finding.rule_name}")
            if finding.details:
                lines.append(f"    Détails: {finding.details}")
        lines.append(f"  Recommandation : {result.findings[0].recommendation}")

    lines.append(f"\n{sep}")
    lines.append(
        f"  {sum(1 for r in report.check_results if r.passed)}/{len(report.check_results)} "
        f"contrôles passés | Score global : {report.score}/100"
    )
    lines.append(sep)
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# JSON report
# ---------------------------------------------------------------------------

def _json_report(report: AnalysisReport) -> str:
    def finding_dict(f: Finding) -> dict:
        return {
            "rule": f.rule_name,
            "check_id": f.check_id,
            "check_name": f.check_name,
            "severity": f.severity.value,
            "description": f.description,
            "recommendation": f.recommendation,
            "details": f.details,
        }

    def check_dict(r: CheckResult) -> dict:
        return {
            "check_id": r.check_id,
            "check_name": r.check_name,
            "category": r.category,
            "severity": r.severity.value,
            "passed": r.passed,
            "finding_count": r.finding_count,
            "findings": [finding_dict(f) for f in r.findings],
        }

    summary = {
        "total_rules": report.rule_count,
        "total_findings": len(report.all_findings),
        "score": report.score,
        "by_severity": {
            s.value: len(findings)
            for s, findings in report.findings_by_severity.items()
        },
    }

    data = {
        "metadata": {
            "device": report.device_name,
            "vsys": report.vsys,
            "timestamp": report.timestamp,
            "tool": "palo-alto-policy-checker",
        },
        "summary": summary,
        "checks": [check_dict(r) for r in report.check_results],
    }
    return json.dumps(data, indent=2, ensure_ascii=False)


# ---------------------------------------------------------------------------
# HTML report
# ---------------------------------------------------------------------------

_SCORE_COLOR_FUNC = """
function scoreColor(score) {
    if (score >= 80) return '#16a34a';
    if (score >= 60) return '#d97706';
    if (score >= 40) return '#ea580c';
    return '#dc2626';
}
"""

def _html_report(report: AnalysisReport) -> str:
    score = report.score
    by_sev = report.findings_by_severity

    sev_bars = "\n".join(
        f"""<div class="sev-row">
            <span class="sev-label" style="color:{SEVERITY_COLOR[sev]}">{sev.value}</span>
            <div class="bar-wrap">
              <div class="bar" style="width:{min(len(by_sev[sev])*8, 100)}%;
                   background:{SEVERITY_COLOR[sev]}"></div>
            </div>
            <span class="sev-count">{len(by_sev[sev])}</span>
          </div>"""
        for sev in Severity
    )

    # Table des findings
    rows = []
    for result in report.check_results:
        for finding in result.findings:
            color = SEVERITY_COLOR[finding.severity]
            rows.append(
                f"<tr>"
                f"<td><code>{finding.check_id}</code></td>"
                f"<td style='color:{color};font-weight:bold'>{finding.severity.value}</td>"
                f"<td>{result.category}</td>"
                f"<td><strong>{finding.rule_name}</strong></td>"
                f"<td>{finding.check_name}</td>"
                f"<td class='details'>{finding.details or '—'}</td>"
                f"<td class='reco'>{finding.recommendation}</td>"
                f"</tr>"
            )

    table_body = "\n".join(rows) if rows else (
        "<tr><td colspan='7' style='text-align:center;color:#16a34a'>"
        "✓ Aucun finding — configuration conforme !</td></tr>"
    )

    checks_passed = sum(1 for r in report.check_results if r.passed)
    checks_total = len(report.check_results)

    score_color = (
        "#16a34a" if score >= 80
        else "#d97706" if score >= 60
        else "#ea580c" if score >= 40
        else "#dc2626"
    )

    html = f"""<!DOCTYPE html>
<html lang="fr">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Rapport Qualité Policies — {report.device_name}</title>
<style>
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{ font-family: 'Segoe UI', system-ui, sans-serif; background: #f1f5f9; color: #1e293b; }}
  header {{
    background: linear-gradient(135deg, #1e3a5f 0%, #0f6fa8 100%);
    color: white; padding: 2rem 3rem;
  }}
  header h1 {{ font-size: 1.8rem; }}
  header .meta {{ margin-top: .5rem; opacity: .8; font-size: .9rem; }}
  .container {{ max-width: 1400px; margin: 2rem auto; padding: 0 1.5rem; }}
  .cards {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 1rem; margin-bottom: 2rem; }}
  .card {{
    background: white; border-radius: 12px; padding: 1.5rem;
    box-shadow: 0 1px 3px rgba(0,0,0,.1);
  }}
  .card .label {{ font-size: .8rem; text-transform: uppercase; color: #64748b; letter-spacing: .05em; }}
  .card .value {{ font-size: 2.2rem; font-weight: 700; margin-top: .25rem; }}
  .score-card .value {{ color: {score_color}; }}
  .severity-summary {{
    background: white; border-radius: 12px; padding: 1.5rem;
    box-shadow: 0 1px 3px rgba(0,0,0,.1); margin-bottom: 2rem;
  }}
  .severity-summary h2 {{ margin-bottom: 1rem; font-size: 1rem; color: #475569; }}
  .sev-row {{ display: flex; align-items: center; gap: 1rem; margin-bottom: .5rem; }}
  .sev-label {{ width: 80px; font-weight: 600; font-size: .85rem; }}
  .bar-wrap {{ flex: 1; background: #e2e8f0; border-radius: 4px; height: 12px; overflow: hidden; }}
  .bar {{ height: 100%; border-radius: 4px; min-width: 4px; transition: width .3s; }}
  .sev-count {{ width: 30px; text-align: right; font-weight: 700; font-size: .9rem; }}
  .findings-table-wrap {{
    background: white; border-radius: 12px;
    box-shadow: 0 1px 3px rgba(0,0,0,.1); overflow: auto;
  }}
  .findings-table-wrap h2 {{
    padding: 1.25rem 1.5rem; border-bottom: 1px solid #e2e8f0;
    font-size: 1rem; color: #475569;
  }}
  table {{ width: 100%; border-collapse: collapse; font-size: .85rem; }}
  th {{
    background: #f8fafc; padding: .75rem 1rem;
    text-align: left; border-bottom: 2px solid #e2e8f0;
    font-size: .75rem; text-transform: uppercase; letter-spacing: .05em; color: #64748b;
    position: sticky; top: 0;
  }}
  td {{ padding: .65rem 1rem; border-bottom: 1px solid #f1f5f9; vertical-align: top; }}
  tr:hover td {{ background: #f8fafc; }}
  td.details {{ color: #64748b; font-size: .8rem; max-width: 200px; }}
  td.reco {{ font-size: .8rem; max-width: 250px; color: #334155; }}
  code {{ background: #f1f5f9; padding: .15em .4em; border-radius: 4px; font-size: .8rem; }}
  footer {{
    text-align: center; padding: 2rem; color: #94a3b8; font-size: .8rem; margin-top: 2rem;
  }}
  .badge {{
    display: inline-block; padding: .15em .5em; border-radius: 999px;
    font-size: .7rem; font-weight: 700; color: white; background: #64748b;
  }}
  @media print {{ .container {{ padding: 0; }} }}
</style>
</head>
<body>
<header>
  <h1>Rapport Qualité des Policies — Palo Alto</h1>
  <div class="meta">
    Équipement : <strong>{report.device_name}</strong> &nbsp;|&nbsp;
    vSys : <strong>{report.vsys}</strong> &nbsp;|&nbsp;
    Analyse : <strong>{report.timestamp}</strong>
  </div>
</header>

<div class="container">
  <div class="cards">
    <div class="card score-card">
      <div class="label">Score Qualité</div>
      <div class="value">{score}<span style="font-size:1.2rem;color:#94a3b8">/100</span></div>
    </div>
    <div class="card">
      <div class="label">Règles analysées</div>
      <div class="value">{report.rule_count}</div>
    </div>
    <div class="card">
      <div class="label">Total findings</div>
      <div class="value" style="color:#dc2626">{len(report.all_findings)}</div>
    </div>
    <div class="card">
      <div class="label">Contrôles réussis</div>
      <div class="value" style="color:#16a34a">{checks_passed}/{checks_total}</div>
    </div>
    <div class="card">
      <div class="label">Critiques</div>
      <div class="value" style="color:{SEVERITY_COLOR[Severity.CRITICAL]}">{len(by_sev[Severity.CRITICAL])}</div>
    </div>
    <div class="card">
      <div class="label">High</div>
      <div class="value" style="color:{SEVERITY_COLOR[Severity.HIGH]}">{len(by_sev[Severity.HIGH])}</div>
    </div>
  </div>

  <div class="severity-summary">
    <h2>Répartition par sévérité</h2>
    {sev_bars}
  </div>

  <div class="findings-table-wrap">
    <h2>Détail des Findings ({len(report.all_findings)})</h2>
    <table>
      <thead>
        <tr>
          <th>Check ID</th>
          <th>Sévérité</th>
          <th>Catégorie</th>
          <th>Règle</th>
          <th>Problème</th>
          <th>Détails</th>
          <th>Recommandation</th>
        </tr>
      </thead>
      <tbody>
        {table_body}
      </tbody>
    </table>
  </div>
</div>

<footer>
  Généré par <strong>palo-alto-policy-checker</strong> — outil d'audit BPA/CIS
</footer>
</body>
</html>"""
    return html


# ---------------------------------------------------------------------------
# Report generator
# ---------------------------------------------------------------------------

class ReportGenerator:
    def __init__(self, report: AnalysisReport):
        self._report = report

    def generate(self, output_path: str, fmt: str = "all") -> None:
        base = Path(output_path)
        base.parent.mkdir(parents=True, exist_ok=True)

        if fmt in ("text", "all"):
            path = base.with_suffix(".txt")
            path.write_text(_text_report(self._report), encoding="utf-8")
            print(f"[+] Rapport texte    : {path}")

        if fmt in ("json", "all"):
            path = base.with_suffix(".json")
            path.write_text(_json_report(self._report), encoding="utf-8")
            print(f"[+] Rapport JSON     : {path}")

        if fmt in ("html", "all"):
            path = base.with_suffix(".html")
            path.write_text(_html_report(self._report), encoding="utf-8")
            print(f"[+] Rapport HTML     : {path}")

    def print_summary(self) -> None:
        print(_text_report(self._report))
