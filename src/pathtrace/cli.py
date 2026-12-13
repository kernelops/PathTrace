"""Command-line entry point: `pathtrace <command>`.

Commands are added as phases are built (scan, collect, sweep, verify, ...).
"""

import argparse

from pathtrace import __doc__ as about


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="pathtrace", description=about)
    parser.add_argument("--version", action="version", version="pathtrace 0.1.0")
    parser.parse_args(argv)
    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
