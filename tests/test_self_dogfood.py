"""Self-dogfooding meta-test: ensures the ctxwarden repository itself scores 100/100 (A+) with zero leaks."""

from __future__ import annotations

from pathlib import Path

from ctxwarden.engine import ScanConfig, scan_workspace


def test_ctxwarden_repository_scores_perfect_100_with_zero_findings() -> None:
    repo_root = Path(__file__).resolve().parents[1]
    report = scan_workspace(
        repo_root,
        ScanConfig(
            mode="check",
            scan_git_history=True,
            self_env_check=True,
        ),
    )
    assert report.findings == [], f"Unexpected findings in ctxwarden repo: {report.findings}"
    assert report.scorecard.overall == 100
    assert report.scorecard.grade == "A+"
