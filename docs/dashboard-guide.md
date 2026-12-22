# The dashboard in plain words

For explaining PathTrace to someone who has not seen it. Each page answers one question. They go in order, from
"what is wrong" to "who caused it" to "what did the system do about it".

**The one idea:** a normal scanner gives you a list of problems. PathTrace asks a different question: *can an
attacker actually get from the outside to my data, and what is the one change that stops them?*

## How to open it, and the controls

`make dashboard` opens the demo data and `make live-dashboard` your own results. Both serve
**http://127.0.0.1:8501**, on this computer only. The page list is in the sidebar. The top bar has the scan
selector and the **theme switch** with three choices: **Light**, **Dark** and **System**. System, the first-visit default, follows the
computer's colour scheme and changes with it while the page is open; Light and Dark stay as they are. Your choice is remembered.
Everything can be clicked: table headers sort, charts show the exact numbers when you hover, and rows, boxes and
bars open a detail panel. `Esc` closes a panel. If the page says the UI is not built, run `make ui-build`.
The old Streamlit version is `pathtrace dashboard --legacy`.

## The two selectors

- **Scan** (top bar): a snapshot of the AWS account taken at one moment. Pick the newest. Older ones are earlier photos,
  so you can compare "before" and "after".
- **Attack path** (on the Attack paths, Provenance and Verification pages): the list of routes found in that snapshot. Each line reads
  `62  internet → s3:pt-customer-data  (4 hops)`: the **risk score** out of 100, where the attacker **starts**,
  what they **reach**, and how many **steps** it takes. Pick one and the page shows that route.

## 1. Overview: "how bad is it?"

The summary. Four numbers (findings, critical findings, attack paths, conditional paths), two bar charts by
severity, the five riskiest paths, and a trend across scans. **Click a row** to jump to that path.

> "This is one scan of my AWS account. There are 51 problems, but the 30 attack paths are the part that matters:
> those are the ones an attacker can actually use."

## 2. Findings: "what is misconfigured?"

The list a normal scanner gives: 25 checks (15 map to specific controls of the CIS AWS Foundations benchmark, the rest are our own additions), e.g. "bucket is public",
"role has full admin". Each row has a severity, the resource, and a hint how to fix it. Filter by severity.

> "This is the standard approach. The problem is that it is only a list. It does not say which of these
> problems an attacker can actually chain together."

## 3. Attack paths: "how would an attacker get to my data?"

This is the main page.

- **The big diagram:** every attack path in the snapshot merged into one picture. Each **box** is a resource
  (a server, a role, a bucket), coloured by kind. Each **arrow** is "this lets the attacker move on".
  Arrows run left to right, from where the attacker starts to the data they reach.
  **Red arrows are the cheapest fix.**
- **What you can do:** drag to pan, Ctrl+scroll or the + button to zoom, hover for details. **Click a box** to see every path through
  it. Pick one path from the dropdown to light up just that route. Use the search box to find a resource.
- **How a big graph opens:** at a size where the names can be read (13 px text at 70% zoom, about 9 px on screen), on the boxes that lie
  on attack paths. A big graph therefore does not fit the window: drag to see the rest. **Fit all** shows the whole graph (the text
  gets small) and **Readable view** goes back to the opening view. The small text on the arrows is about 8 px in the opening view.
- **Ranked list:** the same paths as a table. Click a row to open it.
- **One path in detail:** the chain, why it got its score (how exposed, how damaging, how easy), and the fix.

> "The small diagrams are real: each is one actual route in this account, not a sample. For example: the
> internet can reach this server on port 22, the server runs as this role, and this role can read the customer
> bucket. Four steps. Cut any one and the attacker is stopped, so we pick the cheapest one."

## 4. Provenance: "who made this possible, and when?"

*Provenance* means where something came from. Each arrow in an attack path is a fact that is true because
someone changed something at some moment. This page uses CloudTrail, AWS's log of every action, to find that
change for each arrow: **who** did it, **what** they did, **when**, and from **which address**.

Columns to mention:
- **confidence:** `confirmed` means we found the exact event; `inferred` means we matched it by pattern;
  `unknown` means no record (usually the change happened before logging started).
- **origin:** `iac` means it was made by our Terraform; anything else would be a manual console change, which is
  a warning sign.

> "In our lab, the open SSH rule was created at 18:09 by our deployment role, using the AuthorizeSecurityGroupIngress
> call. In a real company this answers 'who opened this and was it supposed to happen?'"

## 5. Response: "what did the system do on its own?"

The automatic responder running inside AWS. Each row is one run: a dangerous change was detected, and the system
reacted. Columns show the rule that fired, the resource, the action and whether it was automatic or needed a
human.

- **MTTD:** time from the change to the alert ("mean time to detect").
- **MTTR:** time from the change to the verified fix ("mean time to respond").
- **Waiting for approval:** risky actions pause here until a person approves.
- **Undo:** every automatic change saved how to reverse it first. Undo and Approve ask for an MFA code.

> "Someone opened SSH to the world. About a minute later the system had removed the rule, checked it was gone,
> and emailed me. Every step is logged, and I can undo it."

## 6. Alerts: "what dangerous changes happened?"

Each alert is one detection rule firing on a CloudTrail event (for example "a security group was opened to the
world"). The page needs the scan's events file; without it the page says so and why. Alerts sit on a timeline, one
lane per rule. Each alert is joined to the attack paths it touches, with the path's score before and after.

> "Not every change matters. These do, because each one opens or widens a route to data."

## 7. Auto-response: "how does the system fix things by itself?"

The second mechanism. Inside AWS, EventBridge sees a dangerous change, a Step Functions workflow checks the
safeguards, and a Lambda function undoes the change. The page draws that pipeline, opened at a readable size on the start of the flow (**Fit all** shows all of it, **Start of flow**
goes back), and prints, on each timed step, the median and p95 seconds over all saved runs.
**Show** (above the diagram) switches it to one run: the diagram then prints that run's own seconds on each step (received, alerted,
verified, and the time the states in between sat inside "acted"), marks the run's route and dims what it did not reach, and a strip
above it gives the route in words (**Automatic**, **Human approval**, **Notify only**, **Skipped by a safeguard**), the five times t0 to t4,
the four intervals, MTTD and MTTR. A time the file does not hold says "not recorded", an interval without a time says "no time" and a
state the run never reached says "not reached"; none of them is shown as zero. The route and the state path are worked out from the
run's status and times, because the file keeps five times per run, not one per state. "Skipped by a safeguard" is only said for a run
whose rule would have acted; the file records which safeguard stopped it only when it was the minimum severity. A run's drawer on the
**Runs** tab has **Show this run on the pipeline**, and **Back to all runs** returns to the medians. The **Runs** tab also draws a run's
four intervals. Other tabs list the runs, the 20 detection rules, the 10 remediation Lambdas, the
safeguards (kill switch, a cooldown per resource, an hourly cap, a minimum severity, an approval timeout) and the
actions that are only recorded, never done automatically. This page only reads saved runs and settings. It cannot
change AWS.

> "Fixing in a minute is good. Fixing the wrong thing is worse, so these are the limits."

## 8. MITRE ATT&CK: "how does this map to the standard attacker playbook?"

MITRE ATT&CK is a public catalogue of attacker techniques (for example T1078.004, valid cloud accounts). The page
shows the cloud (IaaS) matrix with every technique coloured by what PathTrace has for it: a detection rule, a
posture check, an attack-path edge, a planted lab path. Below it are coverage by tactic and the **gaps**
(techniques with no rule or no check, which are listed honestly). Click a technique for its drawer: the rules,
checks, runs and alerts that use it, and where each mapping comes from. A mapping we judged ourselves is marked
as an assumption with the reason.

> "Every finding and alert points to a technique, and we can say what we do not cover."

## 9. Verification: "is the fix safe?"

Before any fix is applied, it is tried on a **copy** of the account. This page shows the results of seven
checks, with a green or red badge each:

| Check | Plain meaning |
|---|---|
| V0 | The fix is valid and applies cleanly |
| V1 | The attack path is gone |
| V2 | The fix did not open a new path |
| V3 | Normal use still works (a list of real actions the app performs is replayed) |
| V4 | The change is as small as it can be |
| V5, V6 | AWS's own policy tools agree (these need a live AWS call, so they show "skipped" offline) |

Tabs below show the **Before** and **After** diagrams (the removed arrow is dashed), the patch itself, what
changed, other candidates tried, and a downloadable evidence bundle.

> "A fix is only offered if it breaks the attack and does not break the application."

The line *"still reachable by 1 other route"* means this fix stopped one path, but another route reaches the same
data. That route is its own path with its own fix.

## The story to tell, in order

1. **Overview:** here is the account, and here is how exposed it is.
2. **Findings:** a normal scanner stops here, with a list.
3. **Attack paths:** we go further, and show the routes an attacker would really take.
4. **Provenance:** we can say who created each weakness, and when.
5. **Verification:** we find the cheapest fix and prove it is safe before touching anything.
6. **Response and Auto-response:** and if someone does open a hole, the system closes it within about a minute.
7. **MITRE ATT&CK:** all of it mapped to the standard attacker playbook, with the gaps stated.
