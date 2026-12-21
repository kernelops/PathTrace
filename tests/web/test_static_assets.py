"""The built UI under `src/pathtrace/web/static/`: how it is served, and guards on what was built.

The two guards on the build skip while `static/index.html` is absent (before the first `npm run build`).

`static/build-info.json` holds `{"sources_sha256": ..., "files": N}`. The hash is the SHA-256 of one line per
source file, in sorted order of their POSIX path relative to `ui/`:

    <relative path> NUL <sha256 of the file's bytes, hex> LF

The files are everything under `ui/src` and `ui/public`, plus `ui/index.html`, `ui/package-lock.json`,
`ui/vite.config.ts` and every `ui/tsconfig*.json`. `ui/scripts/write-build-info.mjs` computes the same hash
after `vite build`; this test recomputes it, so a source change without a rebuild fails here.
"""

import hashlib
import json
import re

import pytest

pytest.importorskip("starlette")
pytest.importorskip("httpx")

from starlette.testclient import TestClient  # noqa: E402

from pathtrace.web.app import STATIC, create_app  # noqa: E402

from .conftest import BASE, DEMO, ROOT  # noqa: E402

UI = ROOT / "ui"
built = pytest.mark.skipif(not (STATIC / "index.html").is_file(), reason="the UI is not built yet")


def source_hash() -> tuple[str, int]:
    files = [p for folder in ("src", "public") for p in (UI / folder).rglob("*") if p.is_file()]
    files += [UI / name for name in ("index.html", "package-lock.json", "vite.config.ts")]
    files += sorted(UI.glob("tsconfig*.json"))
    lines = sorted(
        f"{p.relative_to(UI).as_posix()}\0{hashlib.sha256(p.read_bytes()).hexdigest()}\n" for p in files
    )
    return hashlib.sha256("".join(lines).encode()).hexdigest(), len(lines)


@built
def test_the_build_matches_the_sources():
    info = json.loads((STATIC / "build-info.json").read_text(encoding="utf-8"))
    digest, count = source_hash()
    assert info["sources_sha256"] == digest and info["files"] == count, (
        "ui/ changed since the last build: run `make ui-build`"
    )


@built
def test_the_page_and_the_styles_load_nothing_from_a_url():
    pages = [STATIC / "index.html", *STATIC.rglob("*.css")]
    assert len(pages) >= 2
    for page in pages:
        assert re.findall(r"https?://", page.read_text(encoding="utf-8")) == [], page.name


# ---------- serving, against a small folder written here ----------


@pytest.fixture
def served(tmp_path):
    static = tmp_path / "static"
    (static / "assets").mkdir(parents=True)
    (static / "index.html").write_text("<!doctype html><title>PathTrace</title>", encoding="utf-8")
    (static / "assets" / "app-123.js").write_text("console.log(1)", encoding="utf-8")
    (static / "assets" / "app-123.css").write_text("body{margin:0}", encoding="utf-8")
    (static / "theme-init.js").write_text("document.documentElement.dataset.theme='dark'", encoding="utf-8")
    (tmp_path / "secret.txt").write_text("outside", encoding="utf-8")
    app = create_app(DEMO, executor_spec="", warm=False, static_dir=static)
    return TestClient(app, base_url=BASE)


def test_index_html_is_never_cached(served):
    for url in ("/", "/index.html"):
        response = served.get(url)
        assert response.status_code == 200 and "PathTrace" in response.text
        assert response.headers["cache-control"] == "no-cache"
        assert response.headers["content-type"].startswith("text/html")


def test_hashed_assets_are_cached_for_good_with_the_right_type(served):
    js = served.get("/assets/app-123.js")
    assert js.status_code == 200 and js.headers["cache-control"] == "public, max-age=31536000, immutable"
    assert "javascript" in js.headers["content-type"] and js.headers["x-content-type-options"] == "nosniff"
    assert served.get("/assets/app-123.css").headers["content-type"].startswith("text/css")
    assert served.get("/theme-init.js").headers["cache-control"] == "no-cache"


def test_an_app_route_gets_index_html_and_a_missing_file_does_not(served):
    for url in ("/paths", "/paths/path-1", "/mitre/T1190", "/mitre/T1078.004", "/response"):
        response = served.get(url)
        assert response.status_code == 200 and "<title>PathTrace</title>" in response.text, url
    assert served.get("/assets/missing.js").status_code == 404
    assert served.get("/missing.png").status_code == 404
    assert served.get("/mitre/notes.png").status_code == 404  # only a technique id passes as a page


def test_an_api_path_is_never_answered_with_the_page(served):
    response = served.get("/api/nothing")
    assert response.status_code == 404 and response.json() == {"error": "unknown API route"}
    assert served.get("/api/session").status_code == 200


@pytest.mark.parametrize(
    "url", ["/../secret.txt", "/%2e%2e/secret.txt", "/assets/../../secret.txt", "/..%2fsecret.txt"]
)
def test_a_file_outside_the_static_folder_is_never_served(served, url):
    response = served.get(url)
    assert "outside" not in response.text


def test_without_a_build_the_page_says_how_to_build_it(tmp_path):
    app = create_app(DEMO, executor_spec="", warm=False, static_dir=tmp_path / "none")
    response = TestClient(app, base_url=BASE).get("/")
    assert response.status_code == 503 and "make ui-build" in response.text
    assert response.headers["content-type"].startswith("text/plain")
    assert TestClient(app, base_url=BASE).get("/api/health").status_code == 200
