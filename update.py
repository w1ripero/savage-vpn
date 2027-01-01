#!/usr/bin/env python3
"""Backward-compatible entry point. Real logic lives in collector.py."""
import sys

from collector import main

if __name__ == "__main__":
    sys.exit(main(sys.argv[1:] or ["--install-sing-box"]))
