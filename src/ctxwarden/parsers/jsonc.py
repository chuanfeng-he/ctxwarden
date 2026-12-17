"""Fault-tolerant JSONC (JSON with comments and trailing commas) parser."""

from __future__ import annotations

import json
import re
from typing import Any


def strip_jsonc(raw: str) -> str:
    """Remove // line comments, /* */ block comments, and trailing commas outside string literals."""
    out: list[str] = []
    i = 0
    n = len(raw)
    in_str = False
    escape = False

    while i < n:
        ch = raw[i]
        if in_str:
            out.append(ch)
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_str = False
            i += 1
            continue

        if ch == '"':
            in_str = True
            out.append(ch)
            i += 1
        elif ch == "/" and i + 1 < n and raw[i + 1] == "/":
            i += 2
            while i < n and raw[i] not in "\r\n":
                i += 1
        elif ch == "/" and i + 1 < n and raw[i + 1] == "*":
            i += 2
            while i + 1 < n and not (raw[i] == "*" and raw[i + 1] == "/"):
                if raw[i] == "\n":
                    out.append("\n")
                i += 1
            i += 2
        else:
            out.append(ch)
            i += 1

    cleaned = "".join(out)
    # Remove trailing commas before closing } or ]
    cleaned = re.sub(r",(\s*[}\]])", r"\1", cleaned)
    return cleaned


def loads_jsonc(raw: str) -> Any:
    """Parse JSON or JSONC text into Python data structures."""
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return json.loads(strip_jsonc(raw))
