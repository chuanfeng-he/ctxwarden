"""Compatibility TOML loader using stdlib tomllib (3.11+) or tomli (3.10)."""

from __future__ import annotations

import sys
from typing import Any

if sys.version_info >= (3, 11):
    import tomllib
else:  # pragma: no cover
    import tomli as tomllib  # type: ignore[import-not-found]


def loads_toml(raw: str) -> dict[str, Any]:
    """Parse TOML string into a dictionary."""
    data = tomllib.loads(raw)
    return data if isinstance(data, dict) else {}
