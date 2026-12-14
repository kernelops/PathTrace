# Demo workspace

Hand-made data for the dashboard and the reports, built from the synthetic lab
(`tests/unit/lab_builder.py`). It stands in for the real snapshots (handoff H3), the response runs (N6),
the sweeper (N1) and provenance (N5) until those exist. Nothing here came from AWS.

    streamlit run src/pathtrace/dashboard/app.py          # opens on this folder
    pathtrace report --workspace data/fixtures/demo --out reports

| Path | What it is |
|---|---|
| `snapshots/vuln.json` | the lab with all twelve planted paths (2026-12-02) |
| `snapshots/nearmiss.json` | the decoys only, which look dangerous and are not (2026-12-05) |
| `snapshots/clean.json` | everything fixed (2026-12-08) |
| `events/vuln.json` | the attack on path P1: SSH opened, instance credentials used from a listed address |
| `context.json`, `otx/` | what the detection rules need, and recorded OTX answers (hand-made) |
| `provenance/vuln.json` | hand-made provenance for the SSH path |
| `responses.json` | six response runs, one waiting for approval (Response page) |
| `hygiene.json` | what the sweeper found and the spend |
| `replay.yaml` | normal use of the lab, for the verifier |

Regenerate with `python -m tests.unit.dashboard_cases --write`.
