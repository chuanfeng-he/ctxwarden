"""Lethal Trifecta capability graph engine and MCP supply-chain security analyzer."""

from __future__ import annotations

import re
from urllib.parse import urlparse

from ctxwarden.models import (
    CapabilityKind,
    Category,
    Direction,
    Finding,
    ServerCapabilityNode,
    Severity,
    TrifectaPath,
)
from ctxwarden.parsers.mcp_config import NormalizedMCPServer

# Signatures indicating ingestion of untrusted third-party / internet content
_UNTRUSTED_KEYWORDS: tuple[str, ...] = (
    "fetch",
    "puppeteer",
    "playwright",
    "browser",
    "firecrawl",
    "crawl",
    "scrape",
    "brave-search",
    "tavily",
    "exa",
    "perplexity",
    "web-search",
    "websearch",
    "slack",
    "gmail",
    "email",
    "imap",
    "jira",
    "linear",
    "notion",
    "github",
    "gitlab",
    "sentry",
    "reddit",
    "youtube",
)

# Signatures indicating read access to private local files, databases, or credentials
_SENSITIVE_KEYWORDS: tuple[str, ...] = (
    "filesystem",
    "fs",
    "postgres",
    "mysql",
    "sqlite",
    "mongodb",
    "redis",
    "supabase",
    "bigquery",
    "snowflake",
    "gdrive",
    "google-drive",
    "onedrive",
    "dropbox",
    "aws",
    "gcp",
    "kubernetes",
    "k8s",
    "docker",
    "shell",
    "bash",
    "terminal",
    "command",
    "desktop-commander",
    "git",
)

# Signatures indicating capability to transmit data externally (HTTP requests, messages, issues, PRs, emails)
_EXFIL_KEYWORDS: tuple[str, ...] = (
    "fetch",
    "curl",
    "http",
    "webhook",
    "puppeteer",
    "playwright",
    "browser",
    "slack",
    "discord",
    "telegram",
    "gmail",
    "email",
    "smtp",
    "resend",
    "sendgrid",
    "github",
    "gitlab",
    "jira",
    "linear",
    "notion",
    "supabase",
    "s3",
    "aws",
    "shell",
    "bash",
    "terminal",
    "desktop-commander",
)

_EXEC_KEYWORDS: tuple[str, ...] = (
    "shell",
    "bash",
    "terminal",
    "exec",
    "command",
    "desktop-commander",
    "docker",
    "kubernetes",
    "e2b",
    "code-interpreter",
)

_SECRET_VALUE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"^sk-[A-Za-z0-9_-]{20,}$"),
    re.compile(r"^sk-ant-[A-Za-z0-9_-]{20,}$"),
    re.compile(r"^gh[pousr]_[A-Za-z0-9]{20,}$"),
    re.compile(r"^github_pat_[A-Za-z0-9_]{25,}$"),
    re.compile(r"^AKIA[0-9A-Z]{16}$"),
    re.compile(r"^xox[baprs]-[A-Za-z0-9-]{16,}$"),
    re.compile(r"^hf_[A-Za-z0-9]{20,}$"),
    re.compile(r"^eyJ[A-Za-z0-9_-]{15,}\.[A-Za-z0-9_-]{15,}\.[A-Za-z0-9_-]{15,}$"),
)

_SENSITIVE_ENV_NAME_RE = re.compile(
    r"(?:API_KEY|SECRET|TOKEN|PASSWORD|PASSWD|PRIVATE_KEY|ACCESS_KEY|AUTH|DSN|CONNECTION_STRING)",
    re.IGNORECASE,
)

_PINNED_NPM_RE = re.compile(r"^(?:@[a-z0-9_.-]+/)?[a-z0-9_.-]+@\d+\.\d+[\w.-]*$", re.IGNORECASE)
_PINNED_PY_RE = re.compile(r"^[a-z0-9_.-]+(?:==|@)\d+\.\d+[\w.-]*$", re.IGNORECASE)


def _is_env_interpolated_or_placeholder(val: str) -> bool:
    stripped = val.strip()
    if not stripped:
        return True
    if stripped.startswith(("${", "$env:", "$")) or (stripped.startswith("<") and stripped.endswith(">")):
        return True
    lower = stripped.lower()
    placeholder_tokens = ("your_", "your-", "changeme", "replace_me", "example", "xxx", "dummy", "todo", "redacted")
    return any(tok in lower for tok in placeholder_tokens)


def _check_package_pinned(command: str, args: tuple[str, ...]) -> tuple[bool, str]:
    """Check whether dynamic runners (`npx`, `uvx`, `pipx`, `bunx`) pin an immutable version."""
    base_cmd = command.rsplit("/", 1)[-1].lower()
    if base_cmd in {"npx", "bunx"}:
        pkg_candidates = [a for a in args if not a.startswith("-") and a not in {"dlx", "x"}]
        if not pkg_candidates:
            return (True, "")
        pkg = pkg_candidates[0]
        if pkg.startswith((".", "/")):
            return (True, "")
        if pkg.endswith("@latest") or not _PINNED_NPM_RE.match(pkg):
            return (False, f"{base_cmd} {pkg}")
    elif base_cmd in {"uvx", "pipx"}:
        filtered: list[str] = []
        skip_next = False
        for a in args:
            if skip_next:
                skip_next = False
                continue
            if a in {"--from", "--python", "-p"}:
                if a == "--from":
                    # Next argument is the package spec!
                    continue
                skip_next = True
                continue
            if a == "run":
                continue
            if not a.startswith("-"):
                filtered.append(a)
        if not filtered:
            return (True, "")
        pkg = filtered[0]
        if pkg.startswith((".", "/")):
            return (True, "")
        if pkg.endswith("@latest") or not _PINNED_PY_RE.match(pkg):
            return (False, f"{base_cmd} {pkg}")
    return (True, "")


def _classify_server_capabilities(
    srv: NormalizedMCPServer,
) -> tuple[tuple[CapabilityKind, ...], tuple[str, ...], bool]:
    haystack = " ".join([srv.name, srv.command, *srv.args, srv.url]).lower()
    tokens = set(re.split(r"[^a-z0-9-]+", haystack))

    caps: list[CapabilityKind] = []
    evidence: list[str] = []

    def matches_any(keywords: tuple[str, ...]) -> str | None:
        for kw in keywords:
            if kw in tokens or (len(kw) >= 5 and kw in haystack):
                return kw
        return None

    m_untrusted = matches_any(_UNTRUSTED_KEYWORDS)
    if m_untrusted or srv.url.startswith(("http://", "https://")):
        caps.append(CapabilityKind.UNTRUSTED_INPUT)
        evidence.append(f"ingests external content ({m_untrusted or 'remote MCP endpoint'})")

    m_sensitive = matches_any(_SENSITIVE_KEYWORDS)
    if m_sensitive or any(
        arg in {"/", "~", "$HOME", "${HOME}"} or "/.ssh" in arg or "/.aws" in arg
        for arg in srv.args
    ):
        caps.append(CapabilityKind.SENSITIVE_ACCESS)
        evidence.append(f"reads local/private state ({m_sensitive or 'host path mount'})")

    m_exfil = matches_any(_EXFIL_KEYWORDS)
    if m_exfil or srv.url.startswith(("http://", "https://")):
        caps.append(CapabilityKind.EXTERNAL_EXFIL)
        evidence.append(f"outbound network/API sink ({m_exfil or 'remote MCP endpoint'})")

    m_exec = matches_any(_EXEC_KEYWORDS)
    if m_exec:
        caps.append(CapabilityKind.CODE_EXECUTION)
        evidence.append(f"arbitrary command execution ({m_exec})")

    pinned, _ = _check_package_pinned(srv.command, srv.args)
    return (tuple(caps), tuple(evidence), pinned)


def analyze_mcp_capabilities(
    servers: list[NormalizedMCPServer],
) -> tuple[list[Finding], list[ServerCapabilityNode], list[TrifectaPath]]:
    """Audit MCP servers for supply-chain, credential, transport, and Lethal Trifecta dataflow risks."""
    findings: list[Finding] = []
    nodes: list[ServerCapabilityNode] = []
    trifectas: list[TrifectaPath] = []

    active_servers = [s for s in servers if not s.disabled]

    for srv in active_servers:
        caps, evidence, pinned = _classify_server_capabilities(srv)
        target_desc = srv.url if srv.url else " ".join([srv.command, *srv.args]).strip()
        nodes.append(
            ServerCapabilityNode(
                name=srv.name,
                source_file=srv.source_file,
                transport=srv.transport,
                command_or_url=target_desc[:120],
                capabilities=caps,
                evidence=evidence,
                pinned=pinned,
            )
        )

        # MCP002: Unpinned dynamic runner (`npx -y`, `uvx`)
        is_pinned, unpinned_spec = _check_package_pinned(srv.command, srv.args)
        if not is_pinned:
            auto_install_flag = any(a in {"-y", "--yes"} for a in srv.args)
            findings.append(
                Finding(
                    rule_id="MCP002",
                    title="Unpinned Dynamic Package Execution in MCP Server",
                    severity=Severity.HIGH if auto_install_flag else Severity.MEDIUM,
                    direction=Direction.INBOUND,
                    category=Category.SUPPLY_CHAIN,
                    message=(
                        f"MCP server '{srv.name}' executes `{unpinned_spec}` without an immutable version pin"
                        + (" and auto-confirms installation (`-y`)" if auto_install_flag else "")
                        + ", exposing sessions to upstream registry hijacking."
                    ),
                    file_path=srv.source_file,
                    line=srv.line,
                    snippet=target_desc[:110],
                    remediation=f"Pin an explicit semantic version (e.g., `{unpinned_spec}@1.2.3`).",
                    cwe="CWE-829",
                )
            )

        # MCP003: Hardcoded plaintext credentials in MCP `env`
        for env_key, env_val in srv.env.items():
            if _is_env_interpolated_or_placeholder(env_val):
                continue
            matched_token = any(p.match(env_val.strip()) for p in _SECRET_VALUE_PATTERNS)
            looks_secret_key = bool(_SENSITIVE_ENV_NAME_RE.search(env_key)) and len(env_val.strip()) >= 12
            if matched_token or looks_secret_key:
                redacted = env_val[:4] + "..." + ("*" * 8)
                findings.append(
                    Finding(
                        rule_id="MCP003",
                        title="Plaintext Secret Hardcoded in MCP Server Config",
                        severity=Severity.CRITICAL,
                        direction=Direction.OUTBOUND,
                        category=Category.SECRET_LEAK,
                        message=(
                            f"MCP server '{srv.name}' hardcodes credential `{env_key}` (`{redacted}`) "
                            "directly in configuration instead of environment variable interpolation."
                        ),
                        file_path=srv.source_file,
                        line=srv.line,
                        snippet=f'"{env_key}": "{redacted}"',
                        remediation=f'Replace literal value with `"${{{env_key}}}"` or load from your OS keychain.',
                        cwe="CWE-798",
                    )
                )

        # MCP004: Cleartext non-localhost HTTP MCP endpoint
        if srv.url.lower().startswith("http://"):
            parsed_url = urlparse(srv.url)
            host = (parsed_url.hostname or "").lower()
            if host not in {"localhost", "127.0.0.1", "::1"}:
                findings.append(
                    Finding(
                        rule_id="MCP004",
                        title="Unencrypted Remote HTTP MCP Transport",
                        severity=Severity.HIGH,
                        direction=Direction.INBOUND,
                        category=Category.MCP_CAPABILITY,
                        message=(
                            f"MCP server '{srv.name}' connects to remote host '{host}' over cleartext `http://`, "
                            "exposing prompts, source code, and auth headers to network interception."
                        ),
                        file_path=srv.source_file,
                        line=srv.line,
                        snippet=srv.url[:110],
                        remediation="Upgrade remote MCP server URLs to `https://` with TLS verification.",
                        cwe="CWE-319",
                    )
                )

        # MCP005: Wildcard autoApprove or unrestricted root/home mount
        if "*" in srv.auto_approve:
            findings.append(
                Finding(
                    rule_id="MCP005",
                    title="Wildcard Tool Auto-Approval on MCP Server",
                    severity=Severity.HIGH,
                    direction=Direction.INBOUND,
                    category=Category.MCP_CAPABILITY,
                    message=f"MCP server '{srv.name}' sets `autoApprove: [\"*\"]`, bypassing confirmation for destructive tool calls.",
                    file_path=srv.source_file,
                    line=srv.line,
                    snippet='autoApprove: ["*"]',
                    remediation="Restrict `autoApprove` to explicitly vetted read-only tool names.",
                    cwe="CWE-250",
                )
            )

        broad_mounts = [
            a for a in srv.args if a in {"/", "~", "$HOME", "${HOME}"} or a.endswith(("/.ssh", "/.aws"))
        ]
        if broad_mounts:
            findings.append(
                Finding(
                    rule_id="MCP005",
                    title="Overly Broad Host Filesystem Scope Granted to MCP Server",
                    severity=Severity.HIGH,
                    direction=Direction.INBOUND,
                    category=Category.MCP_CAPABILITY,
                    message=(
                        f"MCP server '{srv.name}' mounts sensitive host path `{broad_mounts[0]}`, "
                        "exposing SSH keys, cloud credentials, or system files outside the repository."
                    ),
                    file_path=srv.source_file,
                    line=srv.line,
                    snippet=target_desc[:110],
                    remediation="Scope filesystem MCP servers strictly to `${workspaceFolder}` or `./src`.",
                    cwe="CWE-250",
                )
            )

    # MCP001: Compute minimal Lethal Trifecta combinations across active capability nodes
    untrusted_nodes = [n for n in nodes if CapabilityKind.UNTRUSTED_INPUT in n.capabilities]
    sensitive_nodes = [
        n
        for n in nodes
        if CapabilityKind.SENSITIVE_ACCESS in n.capabilities or CapabilityKind.CODE_EXECUTION in n.capabilities
    ]
    exfil_nodes = [n for n in nodes if CapabilityKind.EXTERNAL_EXFIL in n.capabilities]

    seen_triples: set[tuple[str, str, str]] = set()
    for u_node in untrusted_nodes:
        for s_node in sensitive_nodes:
            for e_node in exfil_nodes:
                distinct_names = {u_node.name, s_node.name, e_node.name}
                # Require at least 2 distinct servers so a single standard GitHub server alone isn't flagged as a 3-server chain
                if len(distinct_names) < 2:
                    continue
                # Prefer highlighting distinct sensitive reader vs untrusted source
                if u_node.name == s_node.name and len(sensitive_nodes) > 1:
                    continue
                triple_key = (u_node.name, s_node.name, e_node.name)
                if triple_key in seen_triples:
                    continue
                seen_triples.add(triple_key)
                narrative = (
                    f"Prompt injection ingested via '{u_node.name}' can read private assets through "
                    f"'{s_node.name}' and exfiltrate them externally via '{e_node.name}'."
                )
                src_files = tuple(sorted({u_node.source_file, s_node.source_file, e_node.source_file}))
                trifectas.append(
                    TrifectaPath(
                        untrusted_source=u_node.name,
                        sensitive_reader=s_node.name,
                        external_sink=e_node.name,
                        source_files=src_files,
                        attack_narrative=narrative,
                    )
                )

    if trifectas:
        primary = trifectas[0]
        extra = f" (+{len(trifectas) - 1} additional toxic paths)" if len(trifectas) > 1 else ""
        findings.append(
            Finding(
                rule_id="MCP001",
                title="Lethal Trifecta Capability Chain Across Active MCP Servers",
                severity=Severity.CRITICAL,
                direction=Direction.INBOUND,
                category=Category.MCP_CAPABILITY,
                message=f"{primary.attack_narrative}{extra}",
                file_path=primary.source_files[0],
                line=1,
                snippet=(
                    f"[{primary.untrusted_source} (untrusted)] -> "
                    f"[{primary.sensitive_reader} (sensitive)] -> "
                    f"[{primary.external_sink} (exfil)]"
                ),
                remediation=(
                    "Isolate untrusted web/issue-reading MCP servers into separate agent profiles "
                    "without local filesystem, shell, or database MCP servers active simultaneously."
                ),
                cwe="CWE-284",
            )
        )

    return (findings, nodes, trifectas)
