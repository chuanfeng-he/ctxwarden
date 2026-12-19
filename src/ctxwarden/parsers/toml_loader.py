"""Compatibility TOML loader using stdlib tomllib (3.11+) or tomli (3.10)."""

from __future__ import annotations

import importlib
import sys
from typing import Any


def loads_toml(raw: str) -> dict[str, Any]:
    """Parse TOML string into a dictionary."""
    module_name = "tomllib" if sys.version_info >= (3, 11) else "tomli"
    toml_mod = importlib.import_module(module_name)
    data = toml_mod.loads(raw)
    return data if isinstance(data, dict) else {}
