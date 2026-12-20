"""A copy of the demo workspace with hostile text where account data reaches the page.

    root = make_hostile_workspace(tmp_path / "hostile")

The text is `<img src=x onerror=window.__pwn=1>`: if a page ever turned it into markup the browser would
fetch `x` and run the handler, which sets `window.__pwn`. The copy puts it in:

- a run `detail` (run-5) and a run `resource` (run-3) in responses.json,
- a snapshot resource name, a bucket, which then reaches a finding's `resource` and a path's node id,
- a provenance `actor`,
- an OTX pulse name that starts with `=` (a spreadsheet formula), to test the CSV export's escaping.

`check_payloads` asserts each string reaches the API answer for the page that shows it, so a browser check
that finds it rendered as text is not passing because the string never arrived.
"""

import json
import shutil
from pathlib import Path
from typing import Any

HOSTILE = "<img src=x onerror=window.__pwn=1>"
SCAN = "vuln"

PUBLIC_BUCKET = "pt-public-assets-suffix"  # a finding resource (C05, C06, C07) and a graph node
DATA_BUCKET = "pt-customer-data-suffix"  # the target of the top attack paths
DATA_BUCKET_HOSTILE = f"{HOSTILE}-data"
FORMULA = '=HYPERLINK("http://example.invalid/","x")'

DEMO = Path(__file__).resolve().parents[2] / "data" / "fixtures" / "demo"
TEXT_SUFFIXES = {".json", ".yaml", ".yml"}


def make_hostile_workspace(dest: Path, source: Path = DEMO) -> Path:
    """Copy `source` to `dest` and plant the hostile text. Returns `dest`."""
    shutil.copytree(source, dest)
    for file in sorted(dest.rglob("*")):
        # Run files are edited by field below; a README is documentation.
        if file.is_file() and file.suffix in TEXT_SUFFIXES and file.name != "responses.json":
            text = file.read_text(encoding="utf-8")
            changed = text.replace(PUBLIC_BUCKET, HOSTILE).replace(DATA_BUCKET, DATA_BUCKET_HOSTILE)
            if changed != text:
                file.write_text(changed, encoding="utf-8")

    responses = dest / "responses.json"
    data = json.loads(responses.read_text(encoding="utf-8"))
    by_id = {run["run_id"]: run for run in data["runs"]}
    by_id["run-5"]["detail"] = HOSTILE
    by_id["run-3"]["resource"] = HOSTILE
    responses.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")

    provenance = dest / "provenance" / f"{SCAN}.json"
    edges = json.loads(provenance.read_text(encoding="utf-8"))
    edges["edges"][0]["provenance"]["actor"] = HOSTILE
    provenance.write_text(json.dumps(edges, indent=2) + "\n", encoding="utf-8")
    otx = dest / "otx" / "198.51.100.7.json"
    pulses = json.loads(otx.read_text(encoding="utf-8"))
    for pulse in pulses["pulse_info"]["pulses"]:
        pulse["name"] = FORMULA + pulse["name"]
    otx.write_text(json.dumps(pulses, indent=2) + "\n", encoding="utf-8")
    return dest


def places(payloads: dict[str, Any]) -> dict[str, bool]:
    """Which of the six placements appear in the API answers (name -> found)."""
    runs = payloads["response"].get("runs", [])
    return {
        "run detail": any(run.get("detail") == HOSTILE for run in runs),
        "run resource": any(run.get("resource") == HOSTILE for run in runs),
        "finding resource": any(HOSTILE in row["resource"] for row in payloads["findings"]["rows"]),
        "node id": any(HOSTILE in path["route"] for path in payloads["overview"]["top_paths"]),
        "provenance actor": HOSTILE in json.dumps(payloads["provenance"]),
        "formula cell": any(n.startswith("=") for a in payloads["alerts"]["alerts"] for n in a["otx_names"]),
    }


def check_payloads(root: Path) -> dict[str, bool]:
    """Read the real API over the workspace and assert all five strings arrive. Returns the placements."""
    from starlette.testclient import TestClient

    from pathtrace.web.app import create_app

    client = TestClient(create_app(root, executor_spec="", warm=False), base_url="http://127.0.0.1:8501")
    urls = {
        "response": "/api/response",
        "findings": f"/api/scans/{SCAN}/findings",
        "overview": f"/api/scans/{SCAN}/overview",
        "alerts": f"/api/scans/{SCAN}/alerts",
    }
    payloads: dict[str, Any] = {}
    for name, url in urls.items():
        response = client.get(url)
        assert response.status_code == 200, f"{url}: {response.status_code} {response.text[:200]}"
        payloads[name] = response.json()
    # A path's id is a hash of its route, so the rename changed it: find the path that carries the actor.
    rows = client.get(f"/api/scans/{SCAN}/paths").json()["rows"]
    payloads["provenance"] = {}
    for row in rows:
        answer = client.get(f"/api/scans/{SCAN}/paths/{row['path_id']}/provenance")
        if answer.status_code == 200 and HOSTILE in answer.text:
            payloads["provenance"] = answer.json()
            break
    found = places(payloads)
    missing = [name for name, ok in found.items() if not ok]
    assert not missing, f"the hostile text did not reach the API for: {missing}"
    return found
