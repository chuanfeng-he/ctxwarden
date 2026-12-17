"""Core strongly-typed domain models for ctxwarden."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    """Severity levels ordered from highest to lowest risk."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        ranks = {
            Severity.CRITICAL: 5,
            Severity.HIGH: 4,
            Severity.MEDIUM: 3,
            Severity.LOW: 2,
            Severity.INFO: 1,
        }
        return ranks[self]

    @property
    def sarif_level(self) -> str:
        mapping = {
            Severity.CRITICAL: "error",
            Severity.HIGH: "error",
            Severity.MEDIUM: "warning",
            Severity.LOW: "note",
            Severity.INFO: "note",
        }
        return mapping[self]


class Direction(str, Enum):
    """Audit boundary direction."""

    INBOUND = "inbound"    # Untrusted repo / skill / hook / MCP server -> Developer & Agent
    OUTBOUND = "outbound"  # Developer & Agent -> Git commit / Public repo (PII, paths, secrets)
    CONTEXT = "context"    # Agent grounding, cross-agent drift, and startup token budget


class Category(str, Enum):
    """Finding category taxonomy."""

    PROMPT_INJECTION = "prompt_injection"
    AUTO_EXEC_HOOK = "auto_exec_hook"
    MCP_CAPABILITY = "mcp_capability"
    SUPPLY_CHAIN = "supply_chain"
    PRIVACY_LEAK = "privacy_leak"
    SECRET_LEAK = "secret_leak"
    CONTEXT_ROT = "context_rot"
    CONTEXT_DRIFT = "context_drift"
    TOKEN_BUDGET = "token_budget"


class CapabilityKind(str, Enum):
    """Lethal Trifecta capability vertex classifications."""

    UNTRUSTED_INPUT = "untrusted_input"
    SENSITIVE_ACCESS = "sensitive_access"
    EXTERNAL_EXFIL = "external_exfil"
    CODE_EXECUTION = "code_execution"


@dataclass(frozen=True)
class Finding:
    """A single actionable diagnostic finding."""

    rule_id: str
    title: str
    severity: Severity
    direction: Direction
    category: Category
    message: str
    file_path: str
    line: int = 1
    column: int = 1
    snippet: str = ""
    remediation: str = ""
    cwe: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity.value,
            "direction": self.direction.value,
            "category": self.category.value,
            "message": self.message,
            "file_path": self.file_path,
            "line": self.line,
            "column": self.column,
            "snippet": self.snippet,
            "remediation": self.remediation,
            "cwe": self.cwe,
        }


@dataclass(frozen=True)
class ServerCapabilityNode:
    """Capability profile for an individual MCP server or agent tool integration."""

    name: str
    source_file: str
    transport: str
    command_or_url: str
    capabilities: tuple[CapabilityKind, ...]
    evidence: tuple[str, ...] = ()
    pinned: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "source_file": self.source_file,
            "transport": self.transport,
            "command_or_url": self.command_or_url,
            "capabilities": [c.value for c in self.capabilities],
            "evidence": list(self.evidence),
            "pinned": self.pinned,
        }


@dataclass(frozen=True)
class TrifectaPath:
    """Minimal toxic capability combination enabling untrusted-to-exfiltration dataflow."""

    untrusted_source: str
    sensitive_reader: str
    external_sink: str
    source_files: tuple[str, ...]
    attack_narrative: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "untrusted_source": self.untrusted_source,
            "sensitive_reader": self.sensitive_reader,
            "external_sink": self.external_sink,
            "source_files": list(self.source_files),
            "attack_narrative": self.attack_narrative,
        }


@dataclass(frozen=True)
class TokenBreakdown:
    """Token footprint of an individual agent context artifact or MCP schema."""

    file_path: str
    agent_ecosystem: str
    artifact_kind: str
    always_loaded: bool
    char_count: int
    estimated_tokens: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "file_path": self.file_path,
            "agent_ecosystem": self.agent_ecosystem,
            "artifact_kind": self.artifact_kind,
            "always_loaded": self.always_loaded,
            "char_count": self.char_count,
            "estimated_tokens": self.estimated_tokens,
        }


@dataclass(frozen=True)
class ScoreCard:
    """Lighthouse-style 0-100 multi-pillar readiness and safety scorecard."""

    overall: int
    grade: str
    inbound_security: int
    outbound_privacy: int
    context_health: int

    @staticmethod
    def grade_for(score: int) -> str:
        if score >= 97:
            return "A+"
        if score >= 90:
            return "A"
        if score >= 80:
            return "B"
        if score >= 70:
            return "C"
        if score >= 55:
            return "D"
        return "F"

    def to_dict(self) -> dict[str, Any]:
        return {
            "overall": self.overall,
            "grade": self.grade,
            "inbound_security": self.inbound_security,
            "outbound_privacy": self.outbound_privacy,
            "context_health": self.context_health,
        }


@dataclass
class ScanReport:
    """Complete aggregated result of scanning a repository or workspace."""

    target_name: str
    detected_ecosystems: list[str] = field(default_factory=list)
    scanned_files_count: int = 0
    agent_artifacts_count: int = 0
    duration_ms: float = 0.0
    findings: list[Finding] = field(default_factory=list)
    capability_nodes: list[ServerCapabilityNode] = field(default_factory=list)
    trifecta_paths: list[TrifectaPath] = field(default_factory=list)
    token_breakdowns: list[TokenBreakdown] = field(default_factory=list)
    startup_tokens_total: int = 0
    on_demand_tokens_total: int = 0
    estimated_monthly_cost_usd: float = 0.0
    scorecard: ScoreCard = field(
        default_factory=lambda: ScoreCard(
            overall=100,
            grade="A+",
            inbound_security=100,
            outbound_privacy=100,
            context_health=100,
        )
    )

    def count_by_severity(self) -> dict[str, int]:
        counts = {sev.value: 0 for sev in Severity}
        for finding in self.findings:
            counts[finding.severity.value] += 1
        return counts

    def should_fail(self, fail_on: str) -> bool:
        if fail_on == "none":
            return False
        threshold = Severity(fail_on)
        return any(f.severity.rank >= threshold.rank for f in self.findings)

    def to_dict(self) -> dict[str, Any]:
        return {
            "target_name": self.target_name,
            "detected_ecosystems": self.detected_ecosystems,
            "scanned_files_count": self.scanned_files_count,
            "agent_artifacts_count": self.agent_artifacts_count,
            "duration_ms": round(self.duration_ms, 2),
            "startup_tokens_total": self.startup_tokens_total,
            "on_demand_tokens_total": self.on_demand_tokens_total,
            "estimated_monthly_cost_usd": round(self.estimated_monthly_cost_usd, 2),
            "severity_counts": self.count_by_severity(),
            "scorecard": self.scorecard.to_dict(),
            "findings": [f.to_dict() for f in self.findings],
            "capability_nodes": [n.to_dict() for n in self.capability_nodes],
            "trifecta_paths": [p.to_dict() for p in self.trifecta_paths],
            "token_breakdowns": [t.to_dict() for t in self.token_breakdowns],
        }
