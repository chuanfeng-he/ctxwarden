"""Self-contained offline dark-mode interactive HTML Lighthouse report generator."""

from __future__ import annotations

import html

from ctxwarden.models import ScanReport


def _score_color(score: int) -> str:
    if score >= 90:
        return "#10b981"
    if score >= 75:
        return "#f59e0b"
    return "#ef4444"


def render_html_report(report: ScanReport) -> str:
    """Render a zero-CDN, 100% offline interactive HTML dashboard."""
    sc = report.scorecard
    ecosystems = ", ".join(report.detected_ecosystems) if report.detected_ecosystems else "None detected"

    finding_rows: list[str] = []
    for f in report.findings:
        sev = html.escape(f.severity.value)
        dir_val = html.escape(f.direction.value)
        finding_rows.append(
            f"""
            <div class="finding-card" data-direction="{dir_val}" data-severity="{sev}">
              <div class="finding-header">
                <span class="sev-pill sev-{sev}">{sev.upper()}</span>
                <span class="rule-id">{html.escape(f.rule_id)}</span>
                <span class="finding-title">{html.escape(f.title)}</span>
                <span class="dir-tag">{dir_val}</span>
              </div>
              <div class="finding-loc">{html.escape(f.file_path)}:{f.line}</div>
              <p class="finding-msg">{html.escape(f.message)}</p>
              {f'<pre class="snippet">{html.escape(f.snippet)}</pre>' if f.snippet else ''}
              {f'<div class="remediation"><strong>Fix:</strong> {html.escape(f.remediation)}</div>' if f.remediation else ''}
            </div>
            """
        )

    findings_html = (
        "\n".join(finding_rows)
        if finding_rows
        else '<div class="clean-banner">Zero security, privacy, or context-rot findings detected.</div>'
    )

    token_rows: list[str] = []
    max_tok = max((b.estimated_tokens for b in report.token_breakdowns), default=1)
    for b in report.token_breakdowns:
        pct = min(100.0, (b.estimated_tokens / max(1, max_tok)) * 100.0)
        mode = "Always-On" if b.always_loaded else "On-Demand"
        token_rows.append(
            f"""
            <div class="tok-row">
              <div class="tok-path">{html.escape(b.file_path)} <span class="tok-eco">({html.escape(b.agent_ecosystem)} · {mode})</span></div>
              <div class="tok-bar-wrap"><div class="tok-bar" style="width:{pct:.1f}%"></div></div>
              <div class="tok-val">{b.estimated_tokens:,} tok</div>
            </div>
            """
        )

    tokens_html = "\n".join(token_rows) if token_rows else '<p class="muted">No agent instruction or MCP artifacts detected.</p>'

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>ctxwarden Audit Report — {html.escape(report.target_name)}</title>
  <style>
    :root {{
      --bg: #0b1120;
      --panel: #111827;
      --border: #1f2937;
      --text: #f3f4f6;
      --muted: #9ca3af;
      --accent: #38bdf8;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      padding: 32px 20px;
      font-family: ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.5;
    }}
    .container {{ max-width: 1020px; margin: 0 auto; }}
    header {{
      display: flex;
      justify-content: space-between;
      align-items: center;
      flex-wrap: wrap;
      gap: 16px;
      padding-bottom: 20px;
      border-bottom: 1px solid var(--border);
    }}
    .brand {{ font-size: 1.45rem; font-weight: 800; letter-spacing: -0.02em; color: var(--accent); }}
    .meta {{ color: var(--muted); font-size: 0.9rem; }}
    .grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
      gap: 16px;
      margin: 24px 0;
    }}
    .card {{
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 18px;
    }}
    .score-num {{ font-size: 2.1rem; font-weight: 800; }}
    .card-label {{ color: var(--muted); font-size: 0.85rem; text-transform: uppercase; letter-spacing: 0.05em; }}
    h2 {{ font-size: 1.15rem; margin: 28px 0 12px; }}
    .tok-row {{
      display: grid;
      grid-template-columns: 2fr 3fr 95px;
      align-items: center;
      gap: 12px;
      padding: 8px 0;
      border-bottom: 1px solid var(--border);
      font-size: 0.9rem;
    }}
    .tok-eco {{ color: var(--muted); font-size: 0.8rem; }}
    .tok-bar-wrap {{ background: #1e293b; height: 8px; border-radius: 4px; overflow: hidden; }}
    .tok-bar {{ background: var(--accent); height: 100%; }}
    .tok-val {{ text-align: right; font-variant-numeric: tabular-nums; }}
    .filters {{ display: flex; gap: 8px; margin-bottom: 14px; flex-wrap: wrap; }}
    .filter-btn {{
      background: var(--panel);
      color: var(--text);
      border: 1px solid var(--border);
      border-radius: 6px;
      padding: 6px 12px;
      cursor: pointer;
      font-size: 0.85rem;
    }}
    .filter-btn.active {{ border-color: var(--accent); color: var(--accent); }}
    .finding-card {{
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 16px;
      margin-bottom: 12px;
    }}
    .finding-header {{ display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }}
    .sev-pill {{ font-size: 0.72rem; font-weight: 700; padding: 2px 8px; border-radius: 4px; }}
    .sev-critical {{ background: #7f1d1d; color: #fecaca; }}
    .sev-high {{ background: #991b1b; color: #fee2e2; }}
    .sev-medium {{ background: #78350f; color: #fde68a; }}
    .sev-low {{ background: #1e3a8a; color: #bfdbfe; }}
    .sev-info {{ background: #374151; color: #e5e7eb; }}
    .rule-id {{ font-family: ui-monospace, monospace; color: var(--accent); font-weight: 700; }}
    .finding-title {{ font-weight: 600; }}
    .dir-tag {{ margin-left: auto; font-size: 0.75rem; color: var(--muted); border: 1px solid var(--border); padding: 1px 8px; border-radius: 99px; }}
    .finding-loc {{ font-family: ui-monospace, monospace; font-size: 0.82rem; color: var(--muted); margin-top: 6px; }}
    .finding-msg {{ margin: 8px 0; font-size: 0.92rem; }}
    .snippet {{ background: #030712; padding: 10px; border-radius: 6px; overflow-x: auto; font-size: 0.82rem; color: #cbd5e1; }}
    .remediation {{ font-size: 0.88rem; color: #6ee7b7; margin-top: 8px; }}
    .clean-banner {{ background: #064e3b; border: 1px solid #059669; color: #d1fae5; padding: 16px; border-radius: 10px; font-weight: 600; }}
    .muted {{ color: var(--muted); }}
  </style>
</head>
<body>
  <div class="container">
    <header>
      <div>
        <div class="brand">ctxwarden · Workspace Audit</div>
        <div class="meta">Target: <strong>{html.escape(report.target_name)}</strong> · Ecosystems: {html.escape(ecosystems)}</div>
      </div>
      <div class="meta">Scanned {report.scanned_files_count} files in {report.duration_ms:.1f} ms</div>
    </header>

    <div class="grid">
      <div class="card">
        <div class="card-label">Overall Score</div>
        <div class="score-num" style="color:{_score_color(sc.overall)}">{sc.overall}/100 ({html.escape(sc.grade)})</div>
      </div>
      <div class="card">
        <div class="card-label">Inbound Security</div>
        <div class="score-num" style="color:{_score_color(sc.inbound_security)}">{sc.inbound_security}/100</div>
      </div>
      <div class="card">
        <div class="card-label">Outbound Privacy</div>
        <div class="score-num" style="color:{_score_color(sc.outbound_privacy)}">{sc.outbound_privacy}/100</div>
      </div>
      <div class="card">
        <div class="card-label">Context Health</div>
        <div class="score-num" style="color:{_score_color(sc.context_health)}">{sc.context_health}/100</div>
      </div>
    </div>

    <h2>Startup Context Token Waterfall (~{report.startup_tokens_total:,} tok/turn · ~${report.estimated_monthly_cost_usd:.2f}/mo)</h2>
    <div class="card">
      {tokens_html}
    </div>

    <h2>Diagnostic Findings ({len(report.findings)})</h2>
    <div class="filters">
      <button class="filter-btn active" onclick="filterCards('all', this)">All ({len(report.findings)})</button>
      <button class="filter-btn" onclick="filterCards('inbound', this)">Inbound Security</button>
      <button class="filter-btn" onclick="filterCards('outbound', this)">Outbound Privacy</button>
      <button class="filter-btn" onclick="filterCards('context', this)">Context Health</button>
    </div>
    <div id="findings-list">
      {findings_html}
    </div>
  </div>
  <script>
    function filterCards(dir, btn) {{
      document.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
      btn.classList.add('active');
      document.querySelectorAll('.finding-card').forEach(card => {{
        card.style.display = (dir === 'all' || card.dataset.direction === dir) ? 'block' : 'none';
      }});
    }}
  </script>
</body>
</html>
"""
