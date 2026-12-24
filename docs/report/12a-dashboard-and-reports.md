# Dashboard and reports

*Chapter owner: Suneesh (phase S9). Reviewer: Nishant.*

## What it is

A React dashboard with nine pages, served by a small local Python API, and a report generator that writes one HTML and one PDF file per scan.
Both work offline from a folder of saved scans, called a workspace. Neither calls AWS. The one action that can
change an account is Approve (and Undo) on the Response page, and it is switched off unless an executor is
connected.

| Page | Shows |
|---|---|
| Overview | findings and paths by severity, the trend across scans, spend against the budget |
| Findings | posture findings, filterable, grouped by CIS area |
| Attack paths | ranked paths, the chain as a graph, the score breakdown, the cheapest fix and a proposed fix |
| Provenance | who made each edge of a path possible, and how sure the evidence is |
| Alerts and incidents | alerts joined to paths, attacker sessions, paths re-scored by that activity |
| Response | pipeline runs, MTTD and MTTR, Approve and Undo |
| Verification | the V0 to V6 results for a path's fix |
| Hygiene | leftover billable resources and spend |

## Design decisions

**One data layer.** The web API calls plain functions in `dashboard/views.py` that return data. The report
generator calls the same functions, so the dashboard and the report cannot disagree. Starlette and uvicorn (which
serve the React app) are an optional dependency, and the tests for the data layer and the reports run without them.

**Account text is never rendered as markup.** Names, tags and evidence can contain text an attacker chose. The
React pages show it only as text, including inside graph labels and tooltips, and the source never injects HTML
(no `dangerouslySetInnerHTML` or `innerHTML`). The HTML report escapes every string, and carries a Content-Security-Policy that allows no script
and no outside resource. The tests plant `<script>` and attribute-breaking text in bucket names and read the
output.

**Approve is a gate.** `dashboard/approvals.py` sits in front of the executor. With no executor, the buttons
are disabled and say why. Approve re-runs the verifier (V0 to V4) on the patch against the current scan and
refuses if it fails. Then the person confirms, and what they type depends on the executor's `mfa_required`
setting. With MFA required, they type a six-digit code, which the executor's own authentication turns into a short
session. Without it, they type the **id of the patch** shown next to the patch, and the same for Undo. The second
form is the setting for the project's account: it was created from AWS's new sign-up with a Builder ID, has no IAM
user, and so has no MFA device that `sts:AssumeRole` could check (`docs/aws-account-notes.md`). Typing the id is a
deliberate step that shows the person looked at what they are applying, which is weaker than a second factor, and
the report says so. Every click is logged. The real executor is N7's. The demo executor records what it is asked
and changes nothing, and comes in both forms (`demo` and `demo-mfa`).

**Regional and IAM events are shown apart.** IAM, global STS and console sign-in calls are recorded in `us-east-1`,
where EventBridge is not allowed, so they are found by polling and are detected later (chapter 8a). A response run
carries a `delivery` field, `regional` or `global`, and the Response page and the HTML report give MTTD and MTTR for
each separately. The Hygiene page notes that budget data can be hours old.

**Inputs that other phases produce.** Three pages show data from the response plane, the sweeper and the
provenance resolver. Those do not exist yet, so `dashboard/inputs.py` fixes the shape of `responses.json`,
`hygiene.json` and `provenance/<scan>.json`. A file that does not fit is listed on the page and in the sidebar,
and never crashes the dashboard.

**The PDF is written without a library.** `report/pdf.py` writes A4 pages with the built-in Courier fonts,
compressed page streams and a correct cross-reference table. It keeps only Latin-1 characters (others print as
`?`) and drops control characters, so account text cannot break the file. It has no links, images or scripts.
It is plain on purpose. For colour and the path diagrams, the HTML report is printed to PDF.

## The report

Each report has a summary, the top five paths with their provenance and verified fix, findings by CIS area,
alerts joined to paths, and a **limitations** list built from what applies to that scan: checks that could not
run, a small replay set, edges with unknown provenance, fixes whose V5 and V6 did not run, threat intelligence
that came from fixtures. A reader can tell from the report what it does not know.

## How it was tested

The data layer has unit tests on the demo workspace (three scans of the synthetic lab with attack events,
OTX fixtures and response runs). The web API has its own tests (`tests/web`), and a script drives every page in a real
headless Chrome against the demo and live data, checking what is drawn, the theme switch and a hostile-name case. The approval gate has tests for each refusal (no executor, wrong state, verifier rejection, bad MFA
code). The PDF is checked by parsing its structure, and by `pypdf` where installed.

## Limits

* The dashboard has not been opened in a real browser by the author, only run through `AppTest`.
* The demo data is hand-made. The response, hygiene and provenance pages show demo files until N1, N5 and N6
  produce the real ones.
* Approve and Undo have been tested only with the demo executor, in both confirmation forms. The real executor is
  N7's.
* There is no Security Hub export (ASFF). The Free plan does not allow Security Hub.
* The report states limitations that follow from the account: organisation policies are not modelled, a
  security-group fix has no AWS second opinion, and IAM alerts are found by polling.
* The PDF has no colour and no diagrams.
