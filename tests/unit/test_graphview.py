"""The interactive block-diagram graphs: their data, the page they are drawn on, and (where Chrome exists) a
real browser drawing and clicking one."""

import asyncio
import json
import shutil
import subprocess
import urllib.request
from pathlib import Path

import pytest

from pathtrace.dashboard import graphview, views
from pathtrace.dashboard.workspace import Workspace

ROOT = Path(__file__).resolve().parents[2]
DEMO = ROOT / "data" / "fixtures" / "demo"
SSH = "path-86003668"


class FakeSt:
    def __init__(self):
        self.said = []

    def info(self, text):
        self.said.append(text)


def test_the_chain_is_one_path_left_to_right_with_the_cheapest_cut_marked():
    ws = Workspace(DEMO)
    data = views.chain(ws, "vuln", SSH)
    assert not data["merged"] and [n["level"] for n in data["nodes"]] == list(range(len(data["nodes"])))
    assert data["nodes"][0]["role"] == "entry" and data["nodes"][-1]["role"] == "target"
    assert [e["status"] for e in data["edges"]].count("cut") == 1
    (route,) = data["paths"]
    assert route["id"] == SSH and route["edges"] == [e["id"] for e in data["edges"]] and route["cut"]
    cut = next(e for e in data["edges"] if e["status"] == "cut")
    after = views.chain(ws, "vuln", SSH, removed=[[cut["src"], cut["dst"], cut["type"], cut["key"]]])
    assert [e["status"] for e in after["edges"]].count("removed") == 1


def test_the_merged_graph_holds_every_path_and_each_paths_route():
    ws = Workspace(DEMO)
    merged = views.attack_graph(ws, "vuln")
    assert merged["merged"] and len(merged["paths"]) == len(ws.scan("vuln").paths) == 24
    assert {e["status"] for e in merged["edges"]} <= {"cut", "normal"}
    edge_ids = {e["id"] for e in merged["edges"]}
    node_ids = {n["id"] for n in merged["nodes"]}
    for path in merged["paths"]:  # so choosing a path can highlight exactly its boxes and arrows
        assert set(path["nodes"]) <= node_ids and set(path["edges"]) <= edge_ids and path["label"]
    assert all(n["kind"] in graphview.KINDS for n in merged["nodes"])


def test_the_page_is_self_contained_and_cannot_be_broken_out_of():
    hostile = "</script><script>alert(1)</script><!-- & -->"
    data = {
        "merged": False,
        "nodes": [{"id": "a", "label": hostile, "kind": "role", "level": 0, "paths": 1, "role": "entry"}],
        "edges": [],
        "paths": [],
    }
    page = graphview.graph_html(data, 300)
    assert hostile not in page
    assert page.count("</script>") == 2  # only our own two script tags
    assert "\\u003c/script\\u003e" in page and "height: 300px" in page
    ours = page.rsplit("<script>", 1)[1]  # the last script block is the page's own, after the library
    assert "http://" not in ours and "https://" not in ours and "fetch(" not in ours


def test_nothing_to_draw_is_a_message_not_a_crash():
    st = FakeSt()
    graphview.show(st, None)
    graphview.show(st, {"nodes": [], "edges": [], "paths": []})
    assert len(st.said) == 2


def _chrome():
    return next((c for c in ("google-chrome", "chromium", "chromium-browser") if shutil.which(c)), None)


@pytest.mark.skipif(_chrome() is None, reason="no Chrome or Chromium on this machine")
def test_the_graph_draws_and_responds_in_a_real_browser(tmp_path):
    websockets = pytest.importorskip("websockets")
    page = tmp_path / "graph.html"
    page.write_text(graphview.graph_html(views.attack_graph(Workspace(DEMO), "vuln"), 600), encoding="utf-8")
    asyncio.run(_drive(websockets, page, tmp_path))


async def _drive(websockets, page, tmp_path):
    port = 9400 + (hash(str(tmp_path)) % 400)
    proc = subprocess.Popen(  # noqa: S603
        [
            _chrome(),
            "--headless=new",
            "--no-sandbox",
            "--disable-gpu",
            f"--remote-debugging-port={port}",
            f"--user-data-dir={tmp_path / 'profile'}",
            "--window-size=1300,800",
            "about:blank",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        tab = None
        for _ in range(80):
            try:
                tabs = json.load(urllib.request.urlopen(f"http://127.0.0.1:{port}/json"))  # noqa: S310
                tab = next(t for t in tabs if t["type"] == "page")
                break
            except Exception:  # noqa: BLE001 - Chrome is still starting
                await asyncio.sleep(0.25)
        assert tab, "Chrome did not start"
        async with websockets.connect(tab["webSocketDebuggerUrl"], max_size=None) as socket:
            counter = 0
            problems: list[str] = []

            async def call(method, params=None):
                nonlocal counter
                counter += 1
                await socket.send(json.dumps({"id": counter, "method": method, "params": params or {}}))
                while True:
                    message = json.loads(await socket.recv())
                    if message.get("method") == "Runtime.exceptionThrown":
                        problems.append(str(message["params"]["exceptionDetails"]))
                    if message.get("id") == counter:
                        return message.get("result", {})

            async def js(expression):
                result = await call("Runtime.evaluate", {"expression": expression, "returnByValue": True})
                return result.get("result", {}).get("value")

            await call("Runtime.enable")
            await call("Page.navigate", {"url": page.as_uri()})
            for _ in range(60):
                if await js("typeof network !== 'undefined'"):
                    break
                await asyncio.sleep(0.25)
            await asyncio.sleep(1.0)
            assert await js("network.body.data.nodes.length") > 5
            assert await js("network.body.data.edges.length") > 5
            overlaps = (
                "(() => { const b = network.body.data.nodes.getIds().map(i => network.getBoundingBox(i));"
                " let n = 0;"
                " for (let i = 0; i < b.length; i++) for (let j = i + 1; j < b.length; j++)"
                " if (b[i].left < b[j].right && b[j].left < b[i].right"
                " && b[i].top < b[j].bottom && b[j].top < b[i].bottom) n++;"
                " return n; })()"
            )
            assert await js(overlaps) == 0
            dimmed = "network.body.data.nodes.get().filter(n => n.opacity < 1).length"
            await js("const s = document.getElementById('pick'); s.selectedIndex = 1; s.onchange()")
            assert await js(dimmed) > 0  # choosing a path dims everything else
            assert "Cheapest fix" in await js("document.getElementById('side').innerText")
            await js("document.getElementById('reset').click()")
            assert await js(dimmed) == 0
            assert not problems, problems
    finally:
        proc.terminate()
