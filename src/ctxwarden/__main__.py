"""CLI module entry point for `python -m ctxwarden`."""

from __future__ import annotations

import sys

from ctxwarden.cli import main

if __name__ == "__main__":
    sys.exit(main())
