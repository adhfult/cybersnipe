"""CLI entry point for bounty-hunter."""

from __future__ import annotations

import argparse
import sys


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="bounty-hunter",
        description="Fail-closed, multi-platform bug-bounty research pipeline",
    )
    parser.add_argument("--version", action="version", version="bounty-hunter 0.3.0")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    parser.parse_args(argv)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
