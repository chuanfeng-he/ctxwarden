"""Crisp Shields.io-style SVG badge generator for repository READMEs."""

from __future__ import annotations

import html

from ctxwarden.models import ScoreCard


def render_svg_badge(scorecard: ScoreCard, label: str = "ctxwarden") -> str:
    """Generate a standalone vector SVG badge displaying the Agent Safety & Readiness score."""
    value_text = f"{scorecard.overall}/100 {scorecard.grade}"
    if scorecard.overall >= 90:
        color = "#10b981"  # emerald-500
    elif scorecard.overall >= 80:
        color = "#0ea5e9"  # sky-500
    elif scorecard.overall >= 70:
        color = "#f59e0b"  # amber-500
    else:
        color = "#ef4444"  # red-500

    safe_label = html.escape(label)
    safe_val = html.escape(value_text)

    left_w = max(68, len(label) * 7 + 16)
    right_w = max(72, len(value_text) * 7 + 16)
    total_w = left_w + right_w
    left_x = left_w / 2.0
    right_x = left_w + (right_w / 2.0)

    return f"""<svg xmlns="http://www.w3.org/2000/svg" width="{total_w}" height="20" role="img" aria-label="{safe_label}: {safe_val}">
  <title>{safe_label}: {safe_val}</title>
  <linearGradient id="s" x2="0" y2="100%">
    <stop offset="0" stop-color="#bbb" stop-opacity=".1"/>
    <stop offset="1" stop-opacity=".1"/>
  </linearGradient>
  <clipPath id="r">
    <rect width="{total_w}" height="20" rx="3" fill="#fff"/>
  </clipPath>
  <g clip-path="url(#r)">
    <rect width="{left_w}" height="20" fill="#1e293b"/>
    <rect x="{left_w}" width="{right_w}" height="20" fill="{color}"/>
    <rect width="{total_w}" height="20" fill="url(#s)"/>
  </g>
  <g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" text-rendering="geometricPrecision" font-size="11">
    <text aria-hidden="true" x="{left_x:.1f}" y="15" fill="#010101" fill-opacity=".3">{safe_label}</text>
    <text x="{left_x:.1f}" y="14" fill="#fff">{safe_label}</text>
    <text aria-hidden="true" x="{right_x:.1f}" y="15" fill="#010101" fill-opacity=".3" font-weight="bold">{safe_val}</text>
    <text x="{right_x:.1f}" y="14" fill="#fff" font-weight="bold">{safe_val}</text>
  </g>
</svg>
"""
