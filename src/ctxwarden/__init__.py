"""ctxwarden — Bidirectional security, privacy-leak, and context-rot firewall for AI coding agents."""

from __future__ import annotations

from ctxwarden.engine import ScanConfig, scan_workspace
from ctxwarden.models import (
    CapabilityKind,
    Category,
    Direction,
    Finding,
    ScanReport,
    ScoreCard,
    Severity,
    TokenBreakdown,
    TrifectaPath,
)

__version__ = "0.1.0"

__all__ = [
    "__version__",
    "CapabilityKind",
    "Category",
    "Direction",
    "Finding",
    "ScanConfig",
    "ScanReport",
    "ScoreCard",
    "Severity",
    "TokenBreakdown",
    "TrifectaPath",
    "scan_workspace",
]
