"""Run the web app with uvicorn. It binds 127.0.0.1 only: there is no host option."""

import socket
import sys
from pathlib import Path

import uvicorn
from starlette.applications import Starlette

from pathtrace.web.app import STATIC, create_app

HOST = "127.0.0.1"
DEFAULT_PORT = 8501


class ServeError(RuntimeError):
    """The server cannot start; the message says why in words a person can act on."""


def ui_built(static_dir: Path | None = None) -> bool:
    return ((static_dir or STATIC) / "index.html").is_file()


def make_config(app: Starlette, port: int) -> uvicorn.Config:
    return uvicorn.Config(app, host=HOST, port=port, log_level="warning", server_header=False)


def check_port(port: int) -> None:
    """Raise ServeError when something is already listening on 127.0.0.1:port."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            probe.bind((HOST, port))
        except OSError as exc:
            raise ServeError(
                f"port {port} on {HOST} is not available ({exc.strerror}). "
                f"Stop what is using it, or pick another with --port."
            ) from exc


def run(workspace: str | Path, port: int = DEFAULT_PORT, *, executor_spec: str | None = None) -> None:
    """Serve the workspace's UI and API at http://127.0.0.1:<port> until interrupted."""
    check_port(port)
    app = create_app(workspace, executor_spec=executor_spec)
    if not ui_built():
        print(
            "PathTrace: the UI is not built, so only the API answers. Run `make ui-build` to build it.",
            file=sys.stderr,
        )
    print(f"PathTrace UI: http://{HOST}:{port}", flush=True)
    uvicorn.Server(make_config(app, port)).run()
