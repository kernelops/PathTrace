"""The JSON files the front end tests read must be what the routes return now."""

import json

import pytest

pytest.importorskip("starlette")
pytest.importorskip("httpx")

from . import api_fixtures  # noqa: E402

REGENERATE = "python -m tests.web.api_fixtures --write"


@pytest.fixture(scope="module")
def produced():
    return api_fixtures.files()


def test_the_committed_fixtures_are_up_to_date(produced):
    missing = [n for n in produced if not (api_fixtures.OUT / n).is_file()]
    assert not missing, f"missing fixtures {missing}: run {REGENERATE}"
    stale = [n for n, text in produced.items() if (api_fixtures.OUT / n).read_text(encoding="utf-8") != text]
    assert not stale, f"stale fixtures {stale}: run {REGENERATE}"


def test_the_fixtures_describe_the_demo_vuln_scan(produced):
    data = {name: json.loads(text) for name, text in produced.items()}
    assert len(data["findings.json"]["rows"]) == 16 and len(data["paths.json"]["rows"]) == 24
    assert len(data["auto-response.json"]["rules"]) == 20 and len(data["auto-response.json"]["runs"]) == 7
    assert len(data["mitre.json"]["techniques"]) >= 104
    session = data["session.json"]
    assert session["token"] == "fixture-token"  # noqa: S105 and session["warm"] == {"state": "off", "scan": None}
    assert "boto3" not in "".join(produced.values())
