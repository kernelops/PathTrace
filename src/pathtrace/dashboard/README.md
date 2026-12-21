# Dashboard and reports (phase S9)
> **The default dashboard is now the React app** (`pathtrace dashboard`, `make dashboard`, `make live-dashboard`;
> source in `ui/`, server in `src/pathtrace/web/`, built files in `src/pathtrace/web/static/`, see `ui/README.md`).
> It listens on `127.0.0.1:8501` only. This folder is the **Streamlit legacy dashboard**, kept working behind
> `pathtrace dashboard --legacy`, plus the code the web API reuses: `views.py`, `workspace.py`,
> `approvals.py` (the Approve and Undo gate, unchanged) and `precompute.py`. The rest of this page describes
> the Streamlit version.
>
> To build the React app: `make ui-install` (npm packages, Node 22), `make ui-build` (writes
> `src/pathtrace/web/static/`, which is committed) and `make ui-check` (lint, type check, tests, build). `make ui-dev`
> runs the hot-reload dev server. Running the app needs no Node, only `pip install -e ".[dashboard]"`.

A Streamlit dashboard with six pages, and an HTML and PDF report generator. Both work offline from a
folder of saved scans (a *workspace*). Neither calls AWS. The one action that can change an account is
Approve (and Undo) on the Response page, and it is off unless an executor is connected.

## Run it

```
pip install -e ".[dashboard]"
pathtrace dashboard --legacy                     # the demo workspace, data/fixtures/demo
pathtrace dashboard --legacy --workspace my-scans --port 8600
pathtrace report --workspace my-scans --out reports      # HTML and PDF for every scan
pathtrace report --from snapshot.json --out reports --formats html
```

For your own lab results, `make live-dashboard` gathers them into `data/live`, runs `pathtrace precompute` and
starts the React dashboard with the live executor. Precompute builds each scan's attack graph and verifies a fix for
every path once (about 2 to 3 minutes per scan on 8 processes) and saves them in `<workspace>/cache/`, so every
page and every path opens instantly, even after a restart. A saved result is checked against a fingerprint of
the snapshot, the assumed-breach list and the replay set, and is ignored when they change. Without a `cache/`
folder nothing is written and pages compute on first view, as before.

The look (dark theme) comes from `.streamlit/config.toml`, which Streamlit reads when started from the
repository root; `pathtrace dashboard --legacy` does that.

The attack-path graphs are block diagrams drawn by vis-network (installed with `pyvis`, so nothing is fetched
from the internet): boxes coloured by kind joined by labelled arrows. Drag a box, scroll to zoom, drag the
background to pan, hover for details. Click a box or an arrow to see what it is and highlight the attack paths
that use it, pick a whole path from the list, or search for a resource by name. The code is
`dashboard/graphview.py`; account names reach it only as escaped JSON and are shown with `textContent` or on a
canvas, never as HTML. The bar charts are Altair. Click a row in a path table to open that path.

The dashboard binds to 127.0.0.1 only. `PATHTRACE_WORKSPACE` sets the folder when you run
`streamlit run src/pathtrace/dashboard/app.py` yourself.

## Workspace layout

```
<root>/
    snapshots/<name>.json     one saved scan each. Required; the scans are shown oldest first
    events/<name>.json        CloudTrail or EventBridge events for that scan
    provenance/<name>.json    who created each edge (from N5; contract below)
    context.json              what the detection rules need to know about the account
    otx/<address>.json        recorded OTX answers. Without them no threat intelligence is shown
    replay.yaml               normal use of the account, for the verifier
    assumed_breach.yaml       identities to start from
    responses.json            response pipeline runs (from N6; contract below)
    hygiene.json              sweeper and spend (from N1 and N8; contract below)
    bundles/<patch>/          evidence bundles written by `pathtrace fix --out`
```

A missing optional file only hides what it feeds. A file that cannot be read or does not fit its contract is
listed in the sidebar and on the page that needs it. It never crashes the dashboard.

`replay.yaml` and `assumed_breach.yaml` fall back to `labs/replay_manual.yaml` and
`labs/assumed_breach.yaml`.

## Pages

| Page | Shows |
| --- | --- |
| Overview | counts by severity, trend across scans, spend (when hygiene.json exists) |
| Findings | posture findings, filterable, grouped by CIS area |
| Attack paths | every path merged into one interactive block diagram, the ranked list, and one path: its chain, score breakdown, cheapest fix, proposed fix |
| Provenance | who made each edge of a path possible, and how sure we are |
| Response | pipeline runs, MTTD and MTTR, Approve and Undo |
| Verification | a pass/fail badge per check V0 to V6, the patch, the chain before and after, what changed, the evidence bundle |

Alerts and hygiene are not pages: they appear in the report (`pathtrace report`), which reads the same
`views.py`. The pages call `views.py`, which is plain data. The report generator uses the same views, so the dashboard
and the report cannot disagree. Text that came from the account is only ever shown with `st.text`,
`st.code` or a dataframe, never as Markdown or HTML.

## Input files for other phases

The shapes are defined and validated in `inputs.py`. Producers should write exactly these.

**`responses.json`** (N6). One entry per pipeline run. `t0` is the event's own time, `t1` received by
EventBridge, `t2` alert recorded (MTTD = t2 - t0), `t3` action done, `t4` verified (MTTR = t4 - t0).

```json
{"runs": [{"run_id": "run-1", "rule_id": "PT-D03", "severity": "high", "resource": "sg-0a1b",
           "action": "revoke_sg_rule", "mode": "auto", "status": "done", "delivery": "regional",
           "t0": "2026-12-02T14:07:11Z", "t1": "...", "t2": "...", "t3": "...", "t4": "...",
           "patch": {}, "undo": {}, "detail": "..."}]}
```

`delivery` is `regional` (the event reached EventBridge) or `global` (the event was an IAM, global STS or console
sign-in call, recorded in us-east-1 where this account cannot run EventBridge, so it was found by polling
CloudTrail). It defaults to `regional`. The Response page and the report give MTTD and MTTR for each separately,
because polled events are detected minutes later. `mode` is `auto`, `human` or `notify`. `status` is `done`, `awaiting_approval`, `approved`, `denied`,
`failed` or `undone`. A run that waits for approval carries its `patch` in the 14-operation language. A
run that can be undone carries its `undo` record.

**`hygiene.json`** (N1 and N8).

```json
{"checked_at": "...", "resources": [{"type": "nat-gateway", "id": "nat-0a1", "region": "ap-southeast-2",
                                      "monthly_cost_usd": 32.4, "note": "..."}],
 "spend": {"month_to_date_usd": 3.2, "budget_usd": 25.0, "by_service": {"Amazon S3": 0.12}}}
```

**`provenance/<scan>.json`** (N5). A list of edges, each with the shared `Provenance` contract.

```json
{"edges": [{"src": "internet", "dst": "sg:pt-web", "type": "reaches", "key": "tcp/22",
            "provenance": {"confidence": "confirmed", "event_id": "..."}}]}
```

## Approve and Undo

`approvals.py` is the gate in front of the executor.

* **No executor, no buttons.** The page says why and offers nothing to click.
* **Only a patch that verifies.** Approve re-runs the verifier (V0 to V4) on the patch against the current
  scan, and refuses if any check fails.
* **A deliberate confirmation.** What the person types depends on `ExecutorBundle.mfa_required`:
  * `True`: a one-time MFA code. `authenticate(code)` turns it into the executor's short session and raises
    `ApprovalError` for a code it refuses.
  * `False`: the id of the patch being approved (or undone), shown next to it. This is the setting for a project
    account created from AWS's new sign-up, which has no IAM user and so no MFA device for `sts:AssumeRole` to
    check (`docs/aws-account-notes.md`). N7 sets it when it builds the bundle.
* **Every click is logged** in memory for the session. N6's audit table is the durable record.

Choose the executor with `PATHTRACE_EXECUTOR`:

* `demo` records what it is asked and changes nothing. It asks for the patch id. `demo-mfa` asks for a six-digit
  code instead, to exercise the MFA path.
* `package.module:factory` names a callable that returns an `ExecutorBundle` (`executor`, `authenticate`,
  `label`). N7 provides the real one.

## Reports

`pathtrace report` writes `<scan>.html` and `<scan>.pdf` per scan. The report has a summary, the top
attack paths (default 5, `--top`) with provenance and the verified fix, findings by CIS area, alerts joined
to paths, and a limitations list built from what applies to that scan (checks that could not run, a small
replay set, edges with no provenance, fixes without V5 and V6, recorded OTX answers).

* **HTML** is one self-contained file: inline CSS and SVG, no script, no link, no external request, and a
  Content-Security-Policy that allows none. Every account string is escaped.
* **PDF** is written without a dependency (`report/pdf.py`). It uses the built-in Courier fonts, so it is
  plain: no colour and no diagrams. Only Latin-1 characters are kept; others print as `?` and control
  characters are dropped. For a report with the path diagrams, print the HTML to PDF.

## Hand-offs

* N5, N6 and N1 and N8: produce the three input files above.
* N7: provide an `ExecutorBundle` factory for `PATHTRACE_EXECUTOR`.
* `pyproject.toml` already has a `dashboard` extra with `streamlit` and `pyvis`. `pyvis` is not used;
  graphs are drawn with `st.graphviz_chart`.
* There is no `report/asff.py`. It would export findings to Security Hub, which the Free plan does not allow.

## Demo data

`data/fixtures/demo/` is made by `python -m tests.unit.dashboard_cases --write`. It is hand-made, and a test
fails when the committed files are out of date.
