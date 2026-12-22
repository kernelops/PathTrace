# Demo script

The full explanation (what runs where, every AWS service, every page) is in `docs/walkthrough.md`.

About 15 minutes. The story: an attacker can reach customer data through open SSH. PathTrace finds that route,
says who opened it, proves a fix is safe, applies it, and closes the hole on its own when it comes back.

## The day before (about 20 minutes)

```
cd ~/Projects/Cloud-Security-EL && export PATH=$HOME/.local/bin:$PATH && . .venv/bin/activate
. scripts/deployer_env.sh
make up ENV=vuln TFARGS="-var enable_ssrf_demo=true -var my_ip=$(curl -s ifconfig.me)/32" && make seed
. scripts/reader_env.sh
make collect ENV=vuln && scripts/render_replay.sh && make fix ENV=vuln
make sweep SPEND=1
. scripts/deployer_env.sh
make provenance ENV=vuln
pathtrace respond export --out data/bundles/responses.json
aws ssm put-parameter --name /pathtrace/response/enabled --type String --value true --overwrite
make live-dashboard
```

`make live-dashboard` first saves every path's verified fix (about 5 minutes after a new collect, seconds
otherwise). Then every page and path opens instantly. Start it before your teacher arrives. Keep a terminal open next to the browser.

Rules for the day:
- N6 changes the same resource at most once every 10 minutes (the cooldown). Leave 10 minutes between the
  two live SSH demos, or show N6 first and N7 second.
- Credentials last about an hour. Load them just before the live parts.
- If AWS or the network fails, run `make dashboard`. It opens the built-in demo data and needs no AWS.
- The dashboard is the React web app at **http://127.0.0.1:8501** (this computer only). Use the theme switch in the top bar (Light, Dark or System, which follows the computer): dark reads better on a projector, light on paper. If it says the UI is not built, run `make ui-build` (needs Node 22). `pathtrace dashboard --legacy` is the old Streamlit version.

## 1. Overview page (1 minute)

Say: "This is one scan of a real AWS account I built with 12 planted weaknesses." Point at the findings by
severity, the definite attack paths, and the trend across scans.

## 2. Findings page (1 minute)

Say: "These are 25 configuration checks mapped to the CIS benchmark, like every scanner does." Then: "A list
like this doesn't tell you what an attacker can actually reach. That's the next page."

## 3. Attack paths page (3 minutes): the main idea

Pick the top path (internet to the customer-data bucket). Show:
- the chain as a graph: internet, security group, web server, its role, the S3 bucket;
- the score breakdown;
- the **cheapest fix**: the single change that breaks the chain (closing SSH).

Say: "PathTrace builds a graph of the account and evaluates IAM policies the way AWS does, so it reports
routes, not just settings. Of all the edges on the path, it picks the one that is cheapest to cut."

Also show the **MITRE** chips on the path's edges and the technique list in the details panel: each edge says
which ATT&CK technique it is.

## 4. Provenance page (1 minute)

Say: "For each link in the chain, PathTrace searches CloudTrail for who created it and when." Show an edge
resolved to `pt-deployer`, an event name and a time. Edges marked unknown existed before logging started.

## 5. Verification page (2 minutes)

Show the six checks on the SSH fix:
- V0: the patch applies;
- V1: the target path is gone;
- V2: no new path appears;
- V3: normal use still works (the replay set);
- V4: the change is the smallest one that works;
- V5 and V6: AWS's own policy checks (V6 is skipped for network-only fixes, by design).

Say: "A fix is only offered when all of these pass, so the tool can't break the app or open something else."

After the checks, open the **Alerts** page (1 minute) and say: "Each alert is a dangerous change CloudTrail saw, joined
to the attack path it opens, with the path score before and after." It needs the scan's events file; the demo data has it.

## 6. Live: apply the fix with N7 (2 minutes, terminal)

```
. scripts/deployer_env.sh && bash attacks/P1.sh          # port 22 OPEN
. scripts/apply_env.sh
make apply PATCH=data/bundles/<the sg.revoke_ingress bundle>/patch.json
sleep 15
. scripts/deployer_env.sh && bash attacks/P1.sh          # refused or filtered
```

Say: "It ran as `pt-apply`, a role that can only touch lab resources, and it saved an undo record first."

## 7. Live: automatic response with N6 (3 minutes)

Reopen SSH by undoing the fix, then wait:

```
. scripts/apply_env.sh && make undo UNDO=data/undo/<patch id>.json
sleep 60
. scripts/deployer_env.sh && bash attacks/P1.sh          # closed again, with nobody touching it
```

While waiting, explain: "CloudTrail records the change, EventBridge matches one of 20 detection rules, and a
Step Functions workflow checks the kill switch, scores the alert against the attack paths, closes the rule,
checks that it is closed, and emails me." Show the alert email.

Then refresh the data and open the **Response** page:

```
pathtrace respond export --out data/bundles/responses.json && scripts/make_live_workspace.sh
```

Reload the browser. On the **Response** page show the new run, and MTTD (time to detect) and MTTR (time to fix). The
Undo form there reverses a run; it asks for your MFA code.

## 8. Auto-response page (2 minutes): the second mechanism
Open **Auto-response** and say: "This is what just happened, drawn as the pipeline: EventBridge, the Step Functions
workflow, the remediation Lambda." The diagram shows the median and p95 seconds of each timed step over all saved runs. Then pick the N6 run you just made in **Show**
(or open it on the **Runs** tab and press **Show this run on the pipeline**): the diagram marks the route the run took and prints its own
seconds on each step, and the strip above it gives t0 the change, t1 the plane received it, t2 the alert was recorded, t3 the action returned,
t4 the check passed, MTTD and MTTR. A step without a time says "no time" or "not reached", never zero. Then show the other tabs:
the 20 detection rules, the 10 remediation Lambdas, and the safeguards (kill switch, 10-minute cooldown, 10 fixes an
hour, minimum severity, 15-minute approval timeout). Say: "Nine actions are only recorded, never done on their own."
The page reads saved runs and cannot change AWS; the only buttons that do are Approve and Undo on **Response**.

## 9. MITRE ATT&CK page (1 minute)
Open **MITRE ATT&CK**. Say: "Every rule, check and path is mapped to the standard attacker playbook." Show the matrix
(coloured by what we detect, check and find), click a technique the run you just made maps to (the SSH rule is T1686.001 with T1190), and show
the gaps list: "this is what we do not cover."

## Questions to expect

- **How is this different from Prowler or ScoutSuite?** They list misconfigurations. PathTrace chains them
  into routes to data, proves a fix before applying it, and responds automatically.
- **Can the AI break production?** The agent has no AWS credentials. Its patches go through the same
  verifier, and only `pt-apply` can change anything, only on lab-tagged resources.
- **Why are IAM detections slower?** IAM events are recorded in us-east-1, where this account can't run
  EventBridge, so they are found by polling CloudTrail every minute.
- **What does it cost?** The lab is torn down after each session. The response plane is serverless and idle
  costs only the $0.40/month secret.

## Afterwards

```
aws ssm put-parameter --name /pathtrace/response/enabled --type String --value false --overwrite
make down ENV=vuln
. scripts/reader_env.sh && make sweep
```
