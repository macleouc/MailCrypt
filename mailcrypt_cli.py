#!/usr/bin/env python3
"""Lanzador de la CLI (usado también por PyInstaller)."""

from mailcrypt.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
