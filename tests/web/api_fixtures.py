"""API answers for the demo workspace, as JSON files the front end's tests read (`ui/src/api/fixtures/`).

    python -m tests.web.api_fixtures --write

The files are what the real routes return for `data/fixtures/demo` (scan `vuln`, the SSH path), so the front
end is tested against the shape the server really sends. `tests/web/test_api_fixtures.py` fails when they are
stale: run the command above after changing a payload, a route, the demo data or the ATT&CK tables.

Three values that change from run to run are fixed: the session token, whether the UI is built, and the
warm-up state of the server.
"""

import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
DEMO = ROOT / "data" / "fixtures" / "demo"
OUT = ROOT / "ui" / "src" / "api" / "fixtures"
SCAN = "vuln"
PATH_ID = "path-86003668"  # P1, the SSH path: the one the demo's provenance and events describe
RUN_ID = "run-2"  # waiting for approval, with a patch the verifier accepts
TECHNIQUE = "T1190"

URLS = {
    "session": "/api/session",
    "hygiene": "/api/hygiene",
    "overview": f"/api/scans/{SCAN}/overview",
    "findings": f"/api/scans/{SCAN}/findings",
    "alerts": f"/api/scans/{SCAN}/alerts",
    "paths": f"/api/scans/{SCAN}/paths",
    "path-detail": f"/api/scans/{SCAN}/paths/{PATH_ID}",
    "graph": f"/api/scans/{SCAN}/graph",
    "account-graph": f"/api/scans/{SCAN}/account-graph",
    "provenance": f"/api/scans/{SCAN}/paths/{PATH_ID}/provenance",
    "verification": f"/api/scans/{SCAN}/paths/{PATH_ID}/verification",
    "response": "/api/response",
    "response-run": f"/api/response/runs/{RUN_ID}",
    "response-verify": f"/api/response/runs/{RUN_ID}/verify?scan={SCAN}",
    "auto-response": "/api/auto-response",
    "mitre": f"/api/mitre?scan={SCAN}",
    "mitre-technique": f"/api/mitre/techniques/{TECHNIQUE}?scan={SCAN}",
    "mitre-sources": "/api/mitre/sources",
}


def files() -> dict[str, str]:
    """File name to file text, from the real app over the demo workspace."""
    from starlette.testclient import TestClient

    from pathtrace.web.app import create_app

    client = TestClient(create_app(DEMO, executor_spec="", warm=False), base_url="http://127.0.0.1:8501")
    out: dict[str, str] = {}
    for name, url in URLS.items():
        response = client.get(url)
        if response.status_code != 200:
            raise RuntimeError(f"{url} answered {response.status_code}: {response.text[:200]}")
        data: Any = response.json()
        if name == "session":
            data.update(token="fixture-token", ui_built=True, warm={"state": "off", "scan": None})  # noqa: S106
        out[f"{name}.json"] = json.dumps(data, ensure_ascii=False, separators=(",", ":")) + "\n"
    return out


def write() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    produced = files()
    for name, text in produced.items():
        (OUT / name).write_text(text, encoding="utf-8")
    print(f"wrote {len(produced)} files to {OUT.relative_to(ROOT)}")


if __name__ == "__main__":
    if "--write" in sys.argv:
        write()
    else:
        print("usage: python -m tests.web.api_fixtures --write")
