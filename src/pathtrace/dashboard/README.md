# Dashboard data layer and reports (phase S9)

The dashboard you open is the React app: `pathtrace dashboard`, `make dashboard` (demo data) and `make live-dashboard`
(your own results). Its source is in `ui/`, its server in `src/pathtrace/web/`, and its built files in
`src/pathtrace/web/static/` (see `ui/README.md`). It listens on `127.0.0.1:8501` only.

This folder is what that server and `pathtrace report` read from. Nothing here draws a page:

| File | What it is |
|---|---|
| `workspace.py` | reads a workspace folder (below), builds each scan's graph and paths, keeps an optional `cache/` |
| `views.py` | each page's content as plain dicts and numbers; the web API and the report both call it, so they cannot disagree |
| `approvals.py` | the Approve and Undo gate in front of the executor (below) |
| `precompute.py` | `pathtrace precompute`: saves every path's verified fix so pages open instantly |
| `inputs.py` | the shapes of the input files (below) |

It and the report work offline from a folder of saved scans (a *workspace*). Neither calls AWS. The one action that
can change an account is Approve (and Undo) on the Response page, and it is off unless an executor is connected.

## Run it

```
pip install -e ".[dashboard]"
pathtrace dashboard                              # the demo workspace, data/fixtures/demo
pathtrace dashboard --workspace my-scans --port 8600
pathtrace report --workspace my-scans --out reports      # HTML and PDF for every scan
pathtrace report --from snapshot.json --out reports --formats html
```

For your own lab results, `make live-dashboard` gathers them into `data/live`, runs `pathtrace precompute` and starts
the dashboard with the live executor. Precompute builds each scan's attack graph and verifies a fix for every path
once (about 2 to 3 minutes per scan on 8 processes) and saves them in `<workspace>/cache/`, so every page and every
path opens instantly, even after a restart. A saved result is checked against a fingerprint of the snapshot, the
assumed-breach list and the replay set, and is ignored when they change. Without a `cache/` folder nothing is written
and fixes are computed on first view.

The server binds to 127.0.0.1 only. Text that came from the account is shown as plain text and never as markup.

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
listed on the page that needs it. It never crashes the dashboard.

`replay.yaml` and `assumed_breach.yaml` fall back to `labs/replay_manual.yaml` and
`labs/assumed_breach.yaml`.

## What the pages read

The web UI has nine pages (see `ui/README.md` and `docs/dashboard-guide.md`). Each one is a view in `views.py` or a
payload in `src/pathtrace/web/payloads/`: Overview, Findings, Alerts, Attack paths, Provenance, Verification,
Response, Auto-response and MITRE ATT&CK. The report (`pathtrace report`) reads the same views, so the UI and the
report cannot disagree.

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
CloudTrail). It defaults to `regional`. The Response and Auto-response pages and the report give MTTD and MTTR for each separately,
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
* `pyproject.toml` has a `dashboard` extra with `starlette` and `uvicorn`, which serve the React app.
* There is no `report/asff.py`. It would export findings to Security Hub, which the Free plan does not allow.

## Demo data

`data/fixtures/demo/` is made by `python -m tests.unit.dashboard_cases --write`. It is hand-made, and a test
fails when the committed files are out of date.
