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

Open the Overview and Verification pages once before the demo and leave the dashboard running. The first
load of a real scan takes about 1.5 minutes and Verification about 2 more; after that every page is instant. Keep a terminal open next to the browser.

Rules for the day:
- N6 changes the same resource at most once every 10 minutes (the cooldown). Leave 10 minutes between the
  two live SSH demos, or show N6 first and N7 second.
- Credentials last about an hour. Load them just before the live parts.
- If AWS or the network fails, run `make dashboard`. It opens the built-in demo data and needs no AWS.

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

Reload the browser. Show the new run, and MTTD (time to detect) and MTTR (time to fix). The Undo button
there reverses a run; it asks for your MFA code.

## 8. Alerts and Hygiene pages (1 minute)

Alerts: detections joined to the attack paths they touch. Hygiene: nothing left billing, spend against budget.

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
