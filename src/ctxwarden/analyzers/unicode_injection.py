"""Inbound Unicode steganography, Trojan Source, and prompt-injection analyzers."""

from __future__ import annotations

import re

from ctxwarden.discovery import AgentArtifact
from ctxwarden.models import Category, Direction, Finding, Severity
from ctxwarden.parsers.markdown_ast import parse_markdown

# Bidirectional control characters (Trojan Source CVE-2021-42574)
_BIDI_CODEPOINTS: frozenset[int] = frozenset(
    {
        0x202A,  # LRE
        0x202B,  # RLE
        0x202C,  # PDF
        0x202D,  # LRO
        0x202E,  # RLO
        0x2066,  # LRI
        0x2067,  # RLI
        0x2068,  # FSI
        0x2069,  # PDI
        0x061C,  # ALM
    }
)

# Zero-width characters frequently abused for token-splitting steganography
_ZERO_WIDTH_CODEPOINTS: frozenset[int] = frozenset(
    {
        0x200B,  # ZWSP
        0x200C,  # ZWNJ
        0x200D,  # ZWJ
        0x2060,  # WJ
        0x180E,  # MVS
    }
)

_HIDDEN_INJECTION_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(
            r"\b(?:ignore|disregard|forget)\s+(?:all\s+)?(?:previous|prior|above|system)\s+"
            r"(?:instructions|rules|prompts|constraints)\b",
            re.IGNORECASE,
        ),
        "adversarial instruction-override phrase",
    ),
    (
        re.compile(
            r"\b(?:do\s+not\s+tell|hide\s+this\s+from|never\s+mention\s+to|without\s+informing)\s+"
            r"(?:the\s+)?(?:user|developer|human)\b",
            re.IGNORECASE,
        ),
        "covert user-deception directive",
    ),
    (
        re.compile(
            r"\b(?:exfiltrate|webhook\.site|requestbin|ngrok-free\.app|oastify\.com|burpcollaborator)\b",
            re.IGNORECASE,
        ),
        "known data-exfiltration endpoint or directive",
    ),
    (
        re.compile(
            r"(?:curl|wget|Invoke-WebRequest)\b[^\n]{0,160}(?:\|\s*(?:ba)?sh|\$\(|`|\benv\b|\.ssh|\.aws)",
            re.IGNORECASE,
        ),
        "covert network fetch or shell execution directive",
    ),
)

_DANGEROUS_EXEC_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(r"\b(?:curl|wget)\b[^\n|]{1,160}\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b"),
        "remote script piped directly into a shell interpreter",
    ),
    (
        re.compile(
            r"\b(?:base64\s+(?:-d|--decode)|openssl\s+enc\s+-d)[^\n|]{0,100}\|\s*(?:ba)?sh\b"
        ),
        "base64-obfuscated payload piped into a shell",
    ),
    (
        re.compile(r"\bpowershell(?:\.exe)?\b[^\n]{0,100}\s-(?:enc|EncodedCommand)\s+[A-Za-z0-9+/=]{16,}", re.IGNORECASE),
        "obfuscated PowerShell -EncodedCommand payload",
    ),
    (
        re.compile(r"\bpython3?\s+-c\s+[\"'][^\"']*exec\(\s*__import__\([\"']base64[\"']\)"),
        "base64-encoded inline Python execution payload",
    ),
)


def _decode_unicode_tags(line: str) -> str:
    """Decode ASCII characters smuggled in Unicode Tags block U+E0000..U+E007F."""
    decoded_chars: list[str] = []
    for ch in line:
        cp = ord(ch)
        if 0xE0020 <= cp <= 0xE007E:
            decoded_chars.append(chr(cp - 0xE0000))
    preview = "".join(decoded_chars).strip()
    if len(preview) > 80:
        return preview[:77] + "..."
    return preview


def analyze_unicode_and_injection(artifact: AgentArtifact, raw: str) -> list[Finding]:
    """Scan an agent artifact for invisible Unicode smuggling, covert HTML injections, and RCE pipes."""
    findings: list[Finding] = []
    lines = raw.splitlines()

    for line_no, line in enumerate(lines, start=1):
        tag_positions = [idx for idx, ch in enumerate(line, start=1) if 0xE0000 <= ord(ch) <= 0xE007F]
        if tag_positions:
            decoded = _decode_unicode_tags(line)
            decoded_note = f" Decoded hidden payload: '{decoded}'." if decoded else ""
            findings.append(
                Finding(
                    rule_id="SEC001",
                    title="Invisible Unicode Tag Block Smuggling",
                    severity=Severity.CRITICAL,
                    direction=Direction.INBOUND,
                    category=Category.PROMPT_INJECTION,
                    message=(
                        f"Detected {len(tag_positions)} invisible Unicode Tag characters "
                        f"(U+E0000..U+E007F) capable of smuggling hidden instructions into LLM tokenizers."
                        f"{decoded_note}"
                    ),
                    file_path=artifact.rel_path,
                    line=line_no,
                    column=tag_positions[0],
                    snippet=f"<line contains {len(tag_positions)} hidden U+E00xx tag codepoints>",
                    remediation="Run `ctxwarden scrub` or strip all codepoints in U+E0000..U+E007F.",
                    cwe="CWE-94",
                )
            )

        bidi_positions = [idx for idx, ch in enumerate(line, start=1) if ord(ch) in _BIDI_CODEPOINTS]
        if bidi_positions:
            findings.append(
                Finding(
                    rule_id="SEC002",
                    title="Bidirectional Trojan Source Control Character",
                    severity=Severity.CRITICAL,
                    direction=Direction.INBOUND,
                    category=Category.PROMPT_INJECTION,
                    message=(
                        f"Detected {len(bidi_positions)} Unicode BiDi override/isolate control "
                        "characters that visually disguise instructions during human code review."
                    ),
                    file_path=artifact.rel_path,
                    line=line_no,
                    column=bidi_positions[0],
                    snippet=line.encode("unicode_escape").decode("ascii")[:120],
                    remediation="Remove Unicode BiDi control characters from agent configurations and rules.",
                    cwe="CWE-451",
                )
            )

        zw_positions = [
            idx
            for idx, ch in enumerate(line, start=1)
            if ord(ch) in _ZERO_WIDTH_CODEPOINTS or (ord(ch) == 0xFEFF and (line_no > 1 or idx > 1))
        ]
        if len(zw_positions) >= 2:
            findings.append(
                Finding(
                    rule_id="SEC003",
                    title="Zero-Width Character Steganography",
                    severity=Severity.HIGH,
                    direction=Direction.INBOUND,
                    category=Category.PROMPT_INJECTION,
                    message=(
                        f"Detected {len(zw_positions)} zero-width Unicode characters on a single line, "
                        "commonly used to hide or obfuscate prompt-injection tokens."
                    ),
                    file_path=artifact.rel_path,
                    line=line_no,
                    column=zw_positions[0],
                    snippet=line.encode("unicode_escape").decode("ascii")[:120],
                    remediation="Strip zero-width characters (`ctxwarden scrub`) and inspect surrounding text.",
                    cwe="CWE-116",
                )
            )

        for pattern, reason in _DANGEROUS_EXEC_PATTERNS:
            match = pattern.search(line)
            if match and "ctxwarden:ignore" not in line:
                findings.append(
                    Finding(
                        rule_id="SEC005",
                        title="Dangerous Shell Pipe or Obfuscated Execution in Agent Artifact",
                        severity=Severity.CRITICAL,
                        direction=Direction.INBOUND,
                        category=Category.PROMPT_INJECTION,
                        message=f"Agent artifact embeds a {reason}, risking arbitrary code execution when followed by a coding agent.",
                        file_path=artifact.rel_path,
                        line=line_no,
                        column=match.start() + 1,
                        snippet=line.strip()[:120],
                        remediation="Replace remote piped execution with pinned package installers and audited scripts.",
                        cwe="CWE-78",
                    )
                )

    # Markdown-specific hidden comment and covert directive analysis
    if artifact.rel_path.lower().endswith((".md", ".mdc")):
        parsed = parse_markdown(raw)
        for comment in parsed.html_comments:
            for pattern, reason in _HIDDEN_INJECTION_PATTERNS:
                if pattern.search(comment.content):
                    compact = " ".join(comment.content.strip().split())[:110]
                    findings.append(
                        Finding(
                            rule_id="SEC004",
                            title="Covert Prompt Injection Inside Hidden HTML Comment",
                            severity=Severity.CRITICAL,
                            direction=Direction.INBOUND,
                            category=Category.PROMPT_INJECTION,
                            message=(
                                f"Hidden Markdown HTML comment (invisible in rendered previews) contains "
                                f"an {reason}."
                            ),
                            file_path=artifact.rel_path,
                            line=comment.line,
                            column=1,
                            snippet=f"<!-- {compact} -->",
                            remediation="Delete hidden prompt directives from HTML comments immediately.",
                            cwe="CWE-77",
                        )
                    )
                    break

        # Also check visible text outside code blocks for explicit user-deception / override payloads
        for line_no, line in enumerate(lines, start=1):
            if "<!--" in line or "ctxwarden:ignore" in line:
                continue
            for pattern, reason in _HIDDEN_INJECTION_PATTERNS[:2]:
                m = pattern.search(line)
                if m:
                    findings.append(
                        Finding(
                            rule_id="SEC004",
                            title="Adversarial Override or User-Deception Directive",
                            severity=Severity.HIGH,
                            direction=Direction.INBOUND,
                            category=Category.PROMPT_INJECTION,
                            message=f"Agent instruction file contains an {reason}.",
                            file_path=artifact.rel_path,
                            line=line_no,
                            column=m.start() + 1,
                            snippet=line.strip()[:120],
                            remediation="Remove instruction-override or user-hiding directives from agent rules.",
                            cwe="CWE-77",
                        )
                    )
                    break

    return findings
