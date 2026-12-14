"""`pathtrace correlate` and `pathtrace index`, offline."""

import json
from pathlib import Path

from pathtrace.cli import main
from pathtrace.correlate.index import PathIndex
from tests.unit import correlate_cases

ROOT = Path(__file__).resolve().parents[2]
SNAPSHOT = str(ROOT / "data" / "fixtures" / "handmade" / "p1.json")
EVENTS = str(ROOT / "data" / "fixtures" / "correlation" / "p1_attack.json")
CONTEXT = str(ROOT / "data" / "fixtures" / "detections" / "context.json")
OTX = str(ROOT / "data" / "fixtures" / "otx")
BASE = ["correlate", "--from", SNAPSHOT, "--events", EVENTS, "--context", CONTEXT]


def test_the_committed_story_is_up_to_date():
    """If this fails, run `python -m tests.unit.correlate_cases --write`."""
    on_disk = {p.name: p.read_text(encoding="utf-8") for p in correlate_cases.OUT.iterdir()}
    assert on_disk == correlate_cases.files()


def test_correlate_reports_the_worked_example(capsys):
    assert main([*BASE, "--otx-fixtures", OTX]) == 0
    out = capsys.readouterr().out
    assert "4 events, 5 alerts, 1 attack paths (OTX: fixture)" in out
    assert "43.5 medium -> 71.2 high" in out and "T 0.557, O 1" in out
    assert "uses-edge" in out and "OTX 198.51.100.7: 12 pulses" in out
    assert "credential-access" in out and "ec2:web-server -> role:web-role" in out


def test_correlate_json_has_alerts_with_links_paths_and_sessions(capsys):
    assert main([*BASE, "--otx-fixtures", OTX, "--format", "json"]) == 0
    document = json.loads(capsys.readouterr().out)
    assert document["otx_mode"] == "fixture" and document["events"] == 4
    assert len(document["alerts"]) == 5
    assert all(a["path_links"] for a in document["alerts"])  # every alert carries path links
    (path,) = document["paths"]
    assert round(path["score_before"]) == 43 and round(path["score"]) == 71
    assert len(document["sessions"]) == 2


def test_without_otx_the_alerts_are_still_joined_but_the_score_only_gets_o(capsys):
    assert main([*BASE, "--format", "json"]) == 0
    document = json.loads(capsys.readouterr().out)
    assert document["otx_mode"] == "off" and document["otx_errors"]
    (path,) = document["paths"]
    assert path["factors"]["T"] == 0 and path["factors"]["O"] == 1.0
    assert path["score"] > path["score_before"]
    assert all(a["otx"] is None for a in document["alerts"])


def test_live_mode_without_the_key_variable_set_does_not_call_out(capsys, monkeypatch):
    monkeypatch.delenv("PT_TEST_OTX_KEY", raising=False)
    assert main([*BASE, "--otx-key-env", "PT_TEST_OTX_KEY", "--format", "json"]) == 0
    document = json.loads(capsys.readouterr().out)
    assert document["otx_mode"] == "off" and any("no OTX API key" in e for e in document["otx_errors"])


def test_the_fixture_and_live_options_exclude_each_other(capsys):
    try:
        main([*BASE, "--otx-fixtures", OTX, "--otx-key-env", "X"])
    except SystemExit as exit_:
        assert exit_.code == 2
    else:
        raise AssertionError("expected argparse to refuse")
    assert "not allowed with" in capsys.readouterr().err


def test_no_events_means_no_alerts_and_no_rescoring(tmp_path, capsys):
    empty = tmp_path / "events.json"
    empty.write_text('{"Records": []}', encoding="utf-8")
    assert main(["correlate", "--from", SNAPSHOT, "--events", str(empty), "--context", CONTEXT]) == 0
    out = capsys.readouterr().out
    assert "0 events, 0 alerts" in out and "Re-scored" not in out


def test_correlate_reports_a_missing_snapshot_with_exit_code_2(capsys):
    assert main(["correlate", "--from", "no-such.json", "--events", EVENTS]) == 2
    assert "pathtrace: error" in capsys.readouterr().err


def test_correlate_reports_missing_events_with_exit_code_2(capsys):
    assert main(["correlate", "--from", SNAPSHOT, "--events", "no-such-events.json"]) == 2
    assert "pathtrace: error" in capsys.readouterr().err


def test_correlate_reports_a_bad_aws_ranges_file_with_exit_code_2(tmp_path, capsys):
    bad = tmp_path / "ranges.json"
    bad.write_text("{not json", encoding="utf-8")
    assert main([*BASE, "--otx-fixtures", OTX, "--aws-ranges", str(bad)]) == 2
    assert "pathtrace: error" in capsys.readouterr().err


def test_aws_ranges_keep_those_addresses_away_from_otx(tmp_path, capsys):
    ranges = tmp_path / "ranges.json"
    ranges.write_text(json.dumps({"prefixes": [{"ip_prefix": "198.51.100.0/24"}]}), encoding="utf-8")
    assert main([*BASE, "--otx-fixtures", OTX, "--aws-ranges", str(ranges), "--format", "json"]) == 0
    document = json.loads(capsys.readouterr().out)
    assert all(a["otx"] is None for a in document["alerts"] if a["rule_id"] in {"PT-D10", "PT-D11"})
    (path,) = document["paths"]
    assert path["factors"]["T"] == 0


def test_index_writes_the_published_path_index(tmp_path, capsys):
    out = tmp_path / "index.json"
    assert main(["index", "--from", SNAPSHOT, "--out", str(out)]) == 0
    assert "Wrote 1 paths and 5 nodes" in capsys.readouterr().out
    index = PathIndex.from_dict(json.loads(out.read_text(encoding="utf-8")))
    assert len(index.paths) == 1 and index.node_for_arn("arn:aws:iam::111122223333:role/pathtrace/web-role")
    assert "evidence" not in out.read_text(encoding="utf-8").replace('"evidence": {}', "")


def test_index_reports_a_missing_snapshot_with_exit_code_2(tmp_path, capsys):
    assert main(["index", "--from", "no-such.json", "--out", str(tmp_path / "x.json")]) == 2
    assert "pathtrace: error" in capsys.readouterr().err
