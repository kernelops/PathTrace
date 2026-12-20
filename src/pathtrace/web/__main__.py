"""`python -m pathtrace.web --workspace DIR --port N`: the web UI for a workspace folder."""

import argparse
import os
import sys
from pathlib import Path

from pathtrace.dashboard.workspace import REPO
from pathtrace.web import serve

DEMO = REPO / "data" / "fixtures" / "demo"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m pathtrace.web", description=__doc__)
    parser.add_argument(
        "--workspace",
        default=os.environ.get("PATHTRACE_WORKSPACE") or str(DEMO),
        help="a workspace folder (default: PATHTRACE_WORKSPACE, else the demo data)",
    )
    parser.add_argument(
        "--port", type=int, default=serve.DEFAULT_PORT, help="port on 127.0.0.1 (default 8501)"
    )
    args = parser.parse_args(argv)
    workspace = Path(args.workspace)
    if not workspace.is_dir():
        print(f"PathTrace: workspace folder not found: {workspace}", file=sys.stderr)
        return 2
    try:
        serve.run(workspace, args.port)
    except serve.ServeError as exc:
        print(f"PathTrace: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
