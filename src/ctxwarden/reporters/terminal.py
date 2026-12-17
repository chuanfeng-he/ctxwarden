"""Zero-dependency Rich-grade ANSI/Unicode terminal reporter."""

from __future__ import annotations

import os
import sys

from ctxwarden.models import ScanReport, Severity


class _Palette:
    def __init__(self, enabled: bool) -> None:
        self.enabled = enabled

    def _wrap(self, code: str, text: str) -> str:
        return f"\033[{code}m{text}\033[0m" if self.enabled else text

    def bold(self, text: str) -> str:
        return self._wrap("1", text)

    def dim(self, text: str) -> str:
        return self._wrap("2", text)

    def cyan(self, text: str) -> str:
        return self._wrap("36", text)

    def green(self, text: str) -> str:
        return self._wrap("32", text)

    def yellow(self, text: str) -> str:
        return self._wrap("33", text)

    def red(self, text: str) -> str:
        return self._wrap("31", text)

    def bold_red(self, text: str) -> str:
        return self._wrap("1;31", text)

    def bold_green(self, text: str) -> str:
        return self._wrap("1;32", text)

    def bold_yellow(self, text: str) -> str:
        return self._wrap("1;33", text)

    def bold_cyan(self, text: str) -> str:
        return self._wrap("1;36", text)

    def magenta(self, text: str) -> str:
        return self._wrap("35", text)


def _should_use_color(force_no_color: bool = False) -> bool:
    if force_no_color or os.environ.get("NO_COLOR") is not None:
        return False
    if os.environ.get("FORCE_COLOR") is not None:
        return True
    return hasattr(sys.stdout, "isatty") and sys.stdout.isatty()


def _render_bar(score: int, width: int, pal: _Palette) -> str:
    filled = int(round((max(0, min(100, score)) / 100.0) * width))
    empty = width - filled
    bar_str = ("█" * filled) + ("░" * empty)
    if score >= 90:
        return pal.green(bar_str)
    if score >= 75:
        return pal.yellow(bar_str)
    return pal.red(bar_str)


def _severity_badge(sev: Severity, pal: _Palette) -> str:
    if sev == Severity.CRITICAL:
        return pal.bold_red("[CRITICAL]")
    if sev == Severity.HIGH:
        return pal.red("[HIGH]    ")
    if sev == Severity.MEDIUM:
        return pal.yellow("[MEDIUM]  ")
    if sev == Severity.LOW:
        return pal.cyan("[LOW]     ")
    return pal.dim("[INFO]    ")


def render_terminal_report(
    report: ScanReport,
    no_color: bool = False,
    show_budget_table: bool = True,
) -> str:
    """Format a ScanReport into a clean, high-signal terminal dashboard."""
    pal = _Palette(_should_use_color(force_no_color=no_color))
    lines: list[str] = []

    ecosystems = ", ".join(report.detected_ecosystems) if report.detected_ecosystems else "None detected (run `ctxwarden init`)"
    sc = report.scorecard

    if sc.overall >= 90:
        grade_colored = pal.bold_green(f"{sc.overall}/100 ({sc.grade})")
    elif sc.overall >= 70:
        grade_colored = pal.bold_yellow(f"{sc.overall}/100 ({sc.grade})")
    else:
        grade_colored = pal.bold_red(f"{sc.overall}/100 ({sc.grade})")

    lines.append(
        pal.bold_cyan("╭──────────────────────────────────────────────────────────────────────────╮")
    )
    lines.append(
        pal.bold_cyan("│")
        + f"  {pal.bold('ctxwarden')}  ·  AI Coding Agent Security, Privacy & Context Firewall      "
        + pal.bold_cyan("│")
    )
    lines.append(
        pal.bold_cyan("╰──────────────────────────────────────────────────────────────────────────╯")
    )
    lines.append(f"  {pal.dim('Workspace:')}   {pal.bold(report.target_name)}")
    lines.append(f"  {pal.dim('Ecosystems:')}  {ecosystems}")
    lines.append(
        f"  {pal.dim('Scanned:')}     {report.scanned_files_count} files "
        f"({report.agent_artifacts_count} agent artifacts) in {report.duration_ms:.1f} ms"
    )
    lines.append("")

    # Lighthouse 3-Pillar Scorecard
    lines.append(f"  {pal.bold('Agent Safety & Readiness Score:')}  {grade_colored}")
    lines.append(
        f"    Inbound Security   {_render_bar(sc.inbound_security, 22, pal)}  {sc.inbound_security:>3}/100"
    )
    lines.append(
        f"    Outbound Privacy   {_render_bar(sc.outbound_privacy, 22, pal)}  {sc.outbound_privacy:>3}/100"
    )
    lines.append(
        f"    Context Health     {_render_bar(sc.context_health, 22, pal)}  {sc.context_health:>3}/100"
    )
    lines.append("")

    # Startup Context Token Waterfall
    if show_budget_table and report.token_breakdowns:
        lines.append(
            f"  {pal.bold('Context Token Tax:')}  "
            f"~{report.startup_tokens_total:,} startup tokens/turn  "
            + pal.dim(
                f"(+${report.estimated_monthly_cost_usd:.2f}/mo baseline · "
                f"~{report.on_demand_tokens_total:,} on-demand skill tokens)"
            )
        )
        max_tok = max((b.estimated_tokens for b in report.token_breakdowns), default=1)
        for item in report.token_breakdowns[:6]:
            bar_w = max(1, int(round((item.estimated_tokens / max(1, max_tok)) * 16)))
            bar = pal.cyan("▪" * bar_w)
            mode_tag = "always-on" if item.always_loaded else "on-demand"
            lines.append(
                f"    {item.file_path:<34} {item.estimated_tokens:>6,} tok  {bar:<16}  {pal.dim(mode_tag)}"
            )
        if len(report.token_breakdowns) > 6:
            lines.append(pal.dim(f"    ... +{len(report.token_breakdowns) - 6} more agent artifacts"))
        lines.append("")

    # Lethal Trifecta Capability Chains
    if report.trifecta_paths:
        lines.append(pal.bold_red("  Lethal Trifecta Attack Paths Detected:"))
        for tp in report.trifecta_paths[:3]:
            chain = (
                f"    {pal.yellow(tp.untrusted_source)} (untrusted input) "
                f"──▶ {pal.magenta(tp.sensitive_reader)} (private data) "
                f"──▶ {pal.bold_red(tp.external_sink)} (exfil sink)"
            )
            lines.append(chain)
        lines.append("")

    # Findings list
    if not report.findings:
        lines.append(
            f"  {pal.bold_green('✔ Zero security, privacy, or context-rot findings detected.')}"
        )
        return "\n".join(lines)

    counts = report.count_by_severity()
    summary_parts = [
        f"{counts['critical']} critical",
        f"{counts['high']} high",
        f"{counts['medium']} medium",
        f"{counts['low']} low",
    ]
    lines.append(f"  {pal.bold('Findings')} ({', '.join(summary_parts)}):")
    lines.append("")

    for finding in report.findings:
        badge = _severity_badge(finding.severity, pal)
        cwe_suffix = f" ({finding.cwe})" if finding.cwe else ""
        loc = f"{finding.file_path}:{finding.line}"
        lines.append(
            f"  {badge} {pal.bold(finding.rule_id)} · {pal.bold(finding.title)}{pal.dim(cwe_suffix)}"
        )
        lines.append(f"             {pal.cyan(loc)} — {finding.message}")
        if finding.snippet:
            lines.append(f"             {pal.dim('Snippet:')} {finding.snippet}")
        if finding.remediation:
            lines.append(f"             {pal.green('Fix:')}     {finding.remediation}")
        lines.append("")

    return "\n".join(lines).rstrip()
