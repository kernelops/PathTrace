# scripts

Helper scripts: `sanitise.py` (N4), and for the response plane (N6, `infra/response/README.md`):

| Script | What it does |
|---|---|
| `check_patterns.sh` | Tests every EventBridge rule pattern with `aws events test-event-pattern`; AWS must agree with the local matcher on the positive and negative sample of each rule. Skips rules with no pattern (IAM events, found by the poller) |
| `build_layer.sh` | Builds the Lambda layer (pydantic for Linux, the `pathtrace` package, `detections.json`) into `infra/response/build/layer`; run before `sam build` |
| `approve.sh` | Signs in to Cognito and answers an approval email: `scripts/approve.sh approve "<link>"` |
| `replay.sh` | Replays the EventBridge archive: `scripts/replay.sh 60` re-sends the last hour |
| `detonate.sh` | Runs Stratus Red Team techniques against the lab, waits for the plane, cleans up |
