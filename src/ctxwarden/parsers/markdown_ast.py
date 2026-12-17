"""Zero-dependency structural Markdown parser for AGENTS.md, CLAUDE.md, and SKILL.md."""

from __future__ import annotations

import re
from dataclasses import dataclass, field


@dataclass(frozen=True)
class CodeBlock:
    language: str
    content: str
    start_line: int


@dataclass(frozen=True)
class InlineSpan:
    text: str
    line: int


@dataclass(frozen=True)
class MarkdownLink:
    label: str
    target: str
    line: int


@dataclass(frozen=True)
class HtmlComment:
    content: str
    line: int


@dataclass
class ParsedMarkdown:
    frontmatter: dict[str, str] = field(default_factory=dict)
    headings: list[tuple[int, str, int]] = field(default_factory=list)
    code_blocks: list[CodeBlock] = field(default_factory=list)
    inline_codes: list[InlineSpan] = field(default_factory=list)
    links: list[MarkdownLink] = field(default_factory=list)
    html_comments: list[HtmlComment] = field(default_factory=list)


_INLINE_CODE_RE = re.compile(r"(?<!`)`([^`\n]+)`(?!`)")
_MD_LINK_RE = re.compile(r"!?\[([^\]]*)\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")
_HTML_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL)
_HEADING_RE = re.compile(r"^(#{1,6})\s+(.+?)\s*$")


def parse_markdown(raw: str) -> ParsedMarkdown:
    """Extract frontmatter, headings, fenced code blocks, inline code spans, links, and HTML comments."""
    doc = ParsedMarkdown()
    lines = raw.splitlines()
    idx = 0
    total = len(lines)

    # Extract optional YAML frontmatter (--- ... ---)
    if total > 0 and lines[0].strip() == "---":
        idx = 1
        while idx < total and lines[idx].strip() != "---":
            line_text = lines[idx]
            if ":" in line_text and not line_text.lstrip().startswith("#"):
                k, _, v = line_text.partition(":")
                doc.frontmatter[k.strip()] = v.strip().strip("\"'")
            idx += 1
        if idx < total and lines[idx].strip() == "---":
            idx += 1

    # Extract multi-line HTML comments with line numbers
    for match in _HTML_COMMENT_RE.finditer(raw):
        start_line = raw.count("\n", 0, match.start()) + 1
        doc.html_comments.append(HtmlComment(content=match.group(1), line=start_line))

    in_fence = False
    fence_marker = ""
    fence_lang = ""
    fence_start = 1
    fence_lines: list[str] = []

    while idx < total:
        line_no = idx + 1
        line = lines[idx]
        stripped = line.lstrip()

        if not in_fence and (stripped.startswith("```") or stripped.startswith("~~~")):
            marker_char = stripped[0]
            count = len(stripped) - len(stripped.lstrip(marker_char))
            fence_marker = marker_char * count
            fence_lang = stripped[count:].strip().split()[0].lower() if stripped[count:].strip() else ""
            in_fence = True
            fence_start = line_no
            fence_lines = []
            idx += 1
            continue

        if in_fence:
            if stripped.startswith(fence_marker) and stripped[len(fence_marker) :].strip() == "":
                doc.code_blocks.append(
                    CodeBlock(
                        language=fence_lang,
                        content="\n".join(fence_lines),
                        start_line=fence_start,
                    )
                )
                in_fence = False
            else:
                fence_lines.append(line)
            idx += 1
            continue

        h_match = _HEADING_RE.match(line)
        if h_match:
            doc.headings.append((len(h_match.group(1)), h_match.group(2).strip(), line_no))

        for c_match in _INLINE_CODE_RE.finditer(line):
            doc.inline_codes.append(InlineSpan(text=c_match.group(1).strip(), line=line_no))

        for l_match in _MD_LINK_RE.finditer(line):
            doc.links.append(
                MarkdownLink(
                    label=l_match.group(1).strip(),
                    target=l_match.group(2).strip(),
                    line=line_no,
                )
            )

        idx += 1

    return doc
