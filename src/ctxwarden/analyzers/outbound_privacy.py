"""Outbound privacy, workstation-fingerprint, git-history, and credential leak firewall."""

from __future__ import annotations

import getpass
import re
import socket
import subprocess
from pathlib import Path

from ctxwarden.discovery import WorkspaceIndex
from ctxwarden.models import Category, Direction, Finding, Severity

# Safe/generic home directory account names commonly used in CI, Docker, or documentation examples
_SAFE_HOME_USERS: frozenset[str] = frozenset(
    {
        "runner",
        "ubuntu",
        "debian",
        "alpine",
        "vscode",
        "codespace",
        "gitpod",
        "node",
        "python",
        "app",
        "appuser",
        "user",
        "username",
        "your-username",
        "your_username",
        "yourname",
        "alice",
        "bob",
        "example",
        "demo",
        "docker",
        "root",
        "public",
        "default",
        "shared",
        "runneradmin",
        "containeradministrator",
    }
)

_COMMON_WORDS_SKIP_SELF_MATCH: frozenset[str] = frozenset(
    {
        "root",
        "user",
        "admin",
        "runner",
        "runneradmin",
        "codespace",
        "gitpod",
        "vscode",
        "builder",
        "test",
        "dev",
        "app",
        "code",
        "main",
        "work",
        "home",
        "git",
        "ubuntu",
        "linux",
        "macos",
        "host",
        "node",
        "data",
        "info",
    }
)

_HOME_PATH_PATTERNS: tuple[re.Pattern[str], ...] = (
    # Unix / Linux / macOS absolute home paths: /home/<user>/... or /Users/<user>/...
    re.compile(r"(?<![A-Za-z0-9_])/(?:home|Users)/([A-Za-z0-9._-]{2,32})(?:/|(?=['\"\s`)\]}]|$))"),
    # Windows home paths: C:\Users\<user>\... or C:/Users/<user>/...
    re.compile(r"\b[A-Za-z]:[\\/]Users[\\/]([A-Za-z0-9._-]{2,32})(?:[\\/]|(?=['\"\s`)\]}]|$))"),
)

_SECRET_SIGNATURES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("OpenAI API Key", re.compile(r"\bsk-(?:proj|svcacct)-[A-Za-z0-9_-]{24,}\b")),
    ("OpenAI Legacy Key", re.compile(r"\bsk-[A-Za-z0-9]{40,}\b")),
    ("Anthropic API Key", re.compile(r"\bsk-ant-api\d{2}-[A-Za-z0-9_-]{24,}\b")),
    ("GitHub Personal Access Token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{35,})\b")),
    ("AWS Access Key ID", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("HuggingFace Access Token", re.compile(r"\bhf_[A-Za-z0-9]{28,}\b")),
    ("Slack Token", re.compile(r"\bxox[baprs]-[0-9]{10,}-[A-Za-z0-9-]{16,}\b")),
    ("Stripe Live Secret Key", re.compile(r"\b(?:sk|rk)_live_[0-9a-zA-Z]{24,}\b")),
    ("Google API Key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("PEM Private Key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |PGP |DSA )?PRIVATE KEY-----")),
    (
        "Database URI With Embedded Password",
        re.compile(r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[^:\s/\"'@]+:[^@\s\"']{4,}@[^/\s\"']+"),
    ),
)

# Private RFC1918 & Tailscale CGNAT IPv4 addresses (excluding CIDR masks like /8, /16, /24)
_PRIVATE_IP_RE = re.compile(
    r"\b("
    r"192\.168\.\d{1,3}\.\d{1,3}"
    r"|10\.(?:[1-9]\d*|0)\.\d{1,3}\.(?:[1-9]\d*)"
    r"|172\.(?:1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3}"
    r"|100\.(?:6[4-9]|[7-9]\d|1[0-1]\d|12[0-7])\.\d{1,3}\.\d{1,3}"
    r")\b(?!/\d{1,2})"
)

_INTERNAL_HOST_RE = re.compile(
    r"\b[a-z0-9](?:[a-z0-9-]{0,38}[a-z0-9])?\.(?:corp\.internal|internal|localdomain|tail[a-z0-9]{3,}\.ts\.net)\b",
    re.IGNORECASE,
)

_EPHEMERAL_AGENT_LEAK_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"^(?:.*/)?\.env(?:\.local|\.production|\.development)?$"), "dotenv secret file"),
    (re.compile(r"^\.claude/settings\.local\.json$"), "Claude Code local machine settings"),
    (re.compile(r"^\.claude/.*\.jsonl$"), "Claude Code conversation transcript"),
    (re.compile(r"^\.codex/(?:sessions/.*|history\.jsonl|auth\.json)$"), "OpenAI Codex session/auth state"),
    (re.compile(r"^\.aider\.(?:chat\.history\.md|input\.history)$"), "Aider local chat transcript"),
    (re.compile(r"^(?:.*/)?id_(?:rsa|ed25519|ecdsa)$"), "SSH private key file"),
    (re.compile(r"^(?:.*/)?\.pypirc$"), "PyPI publishing credentials file"),
)

_SAFE_EMAIL_DOMAINS: frozenset[str] = frozenset(
    {
        "users.noreply.github.com",
        "noreply.github.com",
        "example.com",
        "example.org",
        "localhost",
    }
)


def _mask_identifier(token: str) -> str:
    """Mask middle characters of a sensitive identifier so audit outputs never leak PII."""
    if len(token) <= 2:
        return "**"
    if len(token) <= 4:
        return token[0] + ("*" * (len(token) - 1))
    return f"{token[0]}{'*' * min(6, len(token) - 2)}{token[-1]}"


def _mask_secret(token: str) -> str:
    if len(token) <= 10:
        return "***REDACTED***"
    return f"{token[:5]}...{'*' * 8}"


def analyze_outbound_privacy(
    index: WorkspaceIndex,
    scan_git_history: bool = True,
    self_env_check: bool = True,
) -> list[Finding]:
    """Scan workspace files and optional git history for workstation PII, usernames, IPs, and secrets."""
    findings: list[Finding] = []

    # 1. Check for unignored ephemeral agent transcripts, .env files, or SSH keys in workspace
    for rel_path in sorted(index.all_rel_paths):
        for pat, desc in _EPHEMERAL_AGENT_LEAK_PATTERNS:
            if pat.match(rel_path):
                findings.append(
                    Finding(
                        rule_id="PRV004",
                        title="Local Secret or AI Agent Session Artifact Present in Workspace",
                        severity=Severity.CRITICAL if "key" in desc or "auth" in desc or "dotenv" in desc else Severity.HIGH,
                        direction=Direction.OUTBOUND,
                        category=Category.PRIVACY_LEAK,
                        message=(
                            f"Workspace contains `{rel_path}` ({desc}), which risks exposing private "
                            "prompts, workstation paths, or credentials if staged by an AI coding agent."
                        ),
                        file_path=rel_path,
                        line=1,
                        snippet=rel_path,
                        remediation=f"Remove `{rel_path}` from version control and add its pattern to `.gitignore`.",
                        cwe="CWE-200",
                    )
                )

    # Prepare volatile in-memory local OS identity tokens (never persisted or printed raw)
    local_user = ""
    local_host = ""
    if self_env_check:
        try:
            u = getpass.getuser().strip()
            if len(u) >= 3 and u.lower() not in _COMMON_WORDS_SKIP_SELF_MATCH:
                local_user = u
        except Exception:
            local_user = ""
        try:
            h = socket.gethostname().strip()
            if len(h) >= 4 and h.lower() not in {"localhost", "ubuntu", "debian", "archlinux"}:
                local_host = h
        except Exception:
            local_host = ""

    user_re = (
        re.compile(rf"(?<![A-Za-z0-9]){re.escape(local_user)}(?![A-Za-z0-9])", re.IGNORECASE)
        if local_user
        else None
    )
    host_re = (
        re.compile(rf"(?<![A-Za-z0-9]){re.escape(local_host)}(?![A-Za-z0-9])", re.IGNORECASE)
        if local_host
        else None
    )

    # 2. Scan text files for hardcoded paths, credentials, internal IPs, and live machine identifiers
    for rel_path, abs_path in index.text_files:
        try:
            raw = abs_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue

        for line_no, line in enumerate(raw.splitlines(), start=1):
            if "ctxwarden:ignore" in line:
                continue

            # PRV001: Hardcoded workstation home directory paths (/home/<user>, /Users/<user>, C:\Users\<user>)
            home_matched_on_line = False
            for h_pat in _HOME_PATH_PATTERNS:
                for m in h_pat.finditer(line):
                    account = m.group(1)
                    if account.lower() in _SAFE_HOME_USERS:
                        continue
                    home_matched_on_line = True
                    masked = _mask_identifier(account)
                    redacted_path = m.group(0).replace(account, masked)
                    findings.append(
                        Finding(
                            rule_id="PRV001",
                            title="Hardcoded Developer Workstation Home Path",
                            severity=Severity.HIGH,
                            direction=Direction.OUTBOUND,
                            category=Category.PRIVACY_LEAK,
                            message=(
                                f"Detected hardcoded personal workstation path (`{redacted_path}`), "
                                "exposing local OS account names in public commits."
                            ),
                            file_path=rel_path,
                            line=line_no,
                            column=m.start() + 1,
                            snippet=redacted_path,
                            remediation="Replace absolute machine paths with repo-relative paths or `Path(__file__)`.",
                            cwe="CWE-200",
                        )
                    )

            # PRV006: Direct match against current machine's OS username or hostname (even outside /home/ paths!)
            if not home_matched_on_line and user_re is not None:
                m_user = user_re.search(line)
                if m_user:
                    findings.append(
                        Finding(
                            rule_id="PRV006",
                            title="Current Local Machine Account Identifier Leaked",
                            severity=Severity.CRITICAL,
                            direction=Direction.OUTBOUND,
                            category=Category.PRIVACY_LEAK,
                            message=(
                                "Detected current machine's OS account username (`[REDACTED_LOCAL_USER]`) "
                                "inside repository text."
                            ),
                            file_path=rel_path,
                            line=line_no,
                            column=m_user.start() + 1,
                            snippet=user_re.sub("[REDACTED_LOCAL_USER]", line.strip())[:110],
                            remediation="Scrub local OS account identifiers before committing or publishing.",
                            cwe="CWE-200",
                        )
                    )

            if host_re is not None:
                m_host = host_re.search(line)
                if m_host:
                    findings.append(
                        Finding(
                            rule_id="PRV006",
                            title="Current Local Machine Hostname Leaked",
                            severity=Severity.HIGH,
                            direction=Direction.OUTBOUND,
                            category=Category.PRIVACY_LEAK,
                            message="Detected current machine's hostname (`[REDACTED_LOCAL_HOST]`) inside repository text.",
                            file_path=rel_path,
                            line=line_no,
                            column=m_host.start() + 1,
                            snippet=host_re.sub("[REDACTED_LOCAL_HOST]", line.strip())[:110],
                            remediation="Replace local hostnames with `localhost` or configurable environment variables.",
                            cwe="CWE-200",
                        )
                    )

            # PRV002: High-precision API key, token, and private key leak scanner
            for secret_label, sec_pat in _SECRET_SIGNATURES:
                m_sec = sec_pat.search(line)
                if m_sec:
                    raw_tok = m_sec.group(0)
                    low_tok = raw_tok.lower()
                    if any(ph in low_tok for ph in ("example", "dummy", "your_", "xxxx", "00000000", "test_key")):
                        continue
                    masked_tok = _mask_secret(raw_tok)
                    findings.append(
                        Finding(
                            rule_id="PRV002",
                            title=f"Exposed {secret_label} in Repository",
                            severity=Severity.CRITICAL,
                            direction=Direction.OUTBOUND,
                            category=Category.SECRET_LEAK,
                            message=f"Detected plaintext {secret_label} (`{masked_tok}`).",
                            file_path=rel_path,
                            line=line_no,
                            column=m_sec.start() + 1,
                            snippet=masked_tok,
                            remediation="Revoke/rotate the credential immediately and load secrets from environment variables.",
                            cwe="CWE-798",
                        )
                    )
                    break

            # PRV003: Private LAN / Tailscale IPv4 or corporate internal hostname
            m_ip = _PRIVATE_IP_RE.search(line)
            if m_ip:
                ip_val = m_ip.group(1)
                if ip_val not in {"10.0.0.1", "192.168.0.1", "192.168.1.1"}:
                    octets = ip_val.split(".")
                    masked_ip = f"{octets[0]}.{octets[1]}.x.x"
                    findings.append(
                        Finding(
                            rule_id="PRV003",
                            title="Hardcoded Private LAN or Tailscale IP Address",
                            severity=Severity.MEDIUM,
                            direction=Direction.OUTBOUND,
                            category=Category.PRIVACY_LEAK,
                            message=f"Detected internal network IPv4 address (`{masked_ip}`), exposing private network topology.",
                            file_path=rel_path,
                            line=line_no,
                            column=m_ip.start() + 1,
                            snippet=masked_ip,
                            remediation="Use `127.0.0.1`, `localhost`, or environment-configured endpoints.",
                            cwe="CWE-200",
                        )
                    )

            m_int = _INTERNAL_HOST_RE.search(line)
            if m_int:
                host_tok = m_int.group(0)
                low_host = host_tok.lower()
                if not low_host.startswith(("example.", "host.docker.")) and low_host not in {
                    "corp.internal",
                    "docker.internal",
                }:
                    findings.append(
                        Finding(
                            rule_id="PRV003",
                            title="Internal Corporate or Tailnet Hostname Exposed",
                            severity=Severity.MEDIUM,
                            direction=Direction.OUTBOUND,
                            category=Category.PRIVACY_LEAK,
                            message=f"Detected internal domain/tailnet hostname (`{_mask_identifier(host_tok.split('.')[0])}.{'.'.join(host_tok.split('.')[1:])}`).",
                            file_path=rel_path,
                            line=line_no,
                            column=m_int.start() + 1,
                            snippet="[REDACTED_INTERNAL_FQDN]",
                            remediation="Replace internal hostnames with public or configurable domain placeholders.",
                            cwe="CWE-200",
                        )
                    )

    # 3. PRV005: Optional Git commit history author/email & local identity audit
    if scan_git_history and (index.root / ".git").exists():
        findings.extend(_audit_git_history(index.root, user_re, host_re))

    return findings


def _is_safe_git_email(local_part: str, domain: str) -> bool:
    if domain in _SAFE_EMAIL_DOMAINS:
        return True
    if domain.endswith((".noreply.github.com", ".noreply.gitlab.com")):
        return True
    if local_part in {"noreply", "no-reply", "actions"} and domain in {"github.com", "gitlab.com"}:
        return True
    return "[bot]" in local_part


def _audit_git_history(
    repo_root: Path,
    user_re: re.Pattern[str] | None,
    host_re: re.Pattern[str] | None,
) -> list[Finding]:
    findings: list[Finding] = []
    try:
        proc = subprocess.run(
            ["git", "-C", str(repo_root), "log", "-n", "50", "--format=%h|%an|%ae|%cn|%ce"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except Exception:
        return findings

    if proc.returncode != 0 or not proc.stdout.strip():
        return findings

    remote_commits: set[str] = set()
    try:
        rem_proc = subprocess.run(
            ["git", "-C", str(repo_root), "log", "--remotes", "-n", "200", "--format=%h"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if rem_proc.returncode == 0 and rem_proc.stdout.strip():
            remote_commits = {h.strip() for h in rem_proc.stdout.splitlines() if h.strip()}
    except Exception:
        remote_commits = set()

    local_configured_email = ""
    try:
        cfg_proc = subprocess.run(
            ["git", "-C", str(repo_root), "config", "--get", "user.email"],
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
        if cfg_proc.returncode == 0:
            local_configured_email = cfg_proc.stdout.strip().lower()
    except Exception:
        local_configured_email = ""

    flagged_emails: set[str] = set()
    flagged_user_in_git = False

    for row in proc.stdout.strip().splitlines():
        parts = row.split("|")
        if len(parts) != 5:
            continue
        short_hash, an, ae, cn, ce = parts

        for email in (ae.strip(), ce.strip()):
            if "@" not in email:
                continue
            email_low = email.lower()
            local_part, _, domain = email_low.partition("@")
            if _is_safe_git_email(local_part, domain):
                continue
            is_unpushed_or_own = (short_hash not in remote_commits) or (
                bool(local_configured_email) and email_low == local_configured_email
            )
            if not is_unpushed_or_own:
                continue
            if email_low not in flagged_emails:
                flagged_emails.add(email_low)
                masked_email = f"{_mask_identifier(local_part)}@{_mask_identifier(domain.split('.')[0])}.{domain.split('.')[-1]}"
                findings.append(
                    Finding(
                        rule_id="PRV005",
                        title="Non-Noreply Email Address Exposed in Git Commit Metadata",
                        severity=Severity.MEDIUM,
                        direction=Direction.OUTBOUND,
                        category=Category.PRIVACY_LEAK,
                        message=(
                            f"Commit `{short_hash}` metadata contains non-noreply email `{masked_email}`, "
                            "permanently exposing personal or corporate contact details once pushed."
                        ),
                        file_path=".git/COMMIT_METADATA",
                        line=1,
                        snippet=f"commit {short_hash} <{masked_email}>",
                        remediation=(
                            'Set `git config user.email "<id>+<handle>@users.noreply.github.com"` '
                            "and amend unpushed commits with `git commit --amend --reset-author`."
                        ),
                        cwe="CWE-200",
                    )
                )

        if not flagged_user_in_git and user_re is not None:
            for meta_val in (an, ae, cn, ce):
                if user_re.search(meta_val):
                    flagged_user_in_git = True
                    findings.append(
                        Finding(
                            rule_id="PRV006",
                            title="Local OS Account Username Present in Git Author Metadata",
                            severity=Severity.HIGH,
                            direction=Direction.OUTBOUND,
                            category=Category.PRIVACY_LEAK,
                            message=(
                                f"Commit `{short_hash}` author/committer metadata matches the current "
                                "local machine OS username (`[REDACTED_LOCAL_USER]`)."
                            ),
                            file_path=".git/COMMIT_METADATA",
                            line=1,
                            snippet=f"commit {short_hash} author=[REDACTED_LOCAL_USER]",
                            remediation=(
                                'Configure your public GitHub handle via `git config user.name "<github-handle>"` '
                                "and rewrite author before pushing."
                            ),
                            cwe="CWE-200",
                        )
                    )
                    break

    return findings
