"""Machine-readable JSON report exporter."""

from __future__ import annotations

import json

from ctxwarden.models import ScanReport


def render_json_report(report: ScanReport) -> str:
    """Serialize ScanReport into formatted UTF-8 JSON."""
    return json.dumps(report.to_dict(), indent=2, ensure_ascii=False)
