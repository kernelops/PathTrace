# Correlation, OTX enrichment and session timelines

Phase S6. `correlate/` joins alerts to attack paths, re-scores the paths, and stitches events into session
timelines. `enrich/` decides which addresses to ask AlienVault OTX about and asks.

```
alert (S5) ──► enrich.otx ──► correlate.join ──► correlate.rescore ──► paths with T and O
   events ─────────────────────────────────────► correlate.sessions ──► timelines over the path graph
```

From the command line, offline:

```
pathtrace correlate --from data/fixtures/handmade/p1.json \
    --events data/fixtures/correlation/p1_attack.json \
    --context data/fixtures/detections/context.json \
    --otx-fixtures data/fixtures/otx
```

prints the alerts with their path links, `43.5 medium -> 71.2 high` for P1, and the two sessions in the story.
`pathtrace index --from SNAPSHOT --out FILE` writes the path index for the response plane.

## In Python

```python
from pathtrace.correlate.index import PathIndex
from pathtrace.correlate.join import correlate_all
from pathtrace.correlate.rescore import rescore
from pathtrace.correlate.sessions import stitch, tactic_map
from pathtrace.enrich.otx import OtxClient

index = PathIndex.from_graph(paths, graph)  # or PathIndex.from_dict(json) in a Lambda
client = OtxClient(cache, api_key=key, aws=ranges)  # or fixtures="data/fixtures/otx"
alerts = [client.enrich(a, events) for a in alerts]  # sets alert.otx for public source addresses
joined = correlate_all(alerts, events, index, resolver=resolver)
paths = rescore(paths, [c.alert for c in joined])  # T and O go up, never down
sessions = stitch(events, tactics=tactic_map(events, compiled, ctx, alerts), index=index)
```

## The four relations

| Relation | Test | Effect |
|---|---|---|
| `creates-edge` | the alert's event created an edge of the path | alert severity at least the path's band; `path_completing` |
| `uses-edge` | the actor and a resource are the two ends of an edge | `rescore` sets O = 1 for 24 h; `in_progress` |
| `adjacent` | a node of the path is touched, no edge | alert one band up, never above the path's band |
| `unrelated` | no overlap | none |

"Both ends" is worked out from the event: the identity behind the session (the role, not the session ARN), the
instance when the session is named after one (`assumed-role/web-role/i-0abc...`), the resource ARNs (an S3
object is its bucket), and ids in the request (`bucketName`, `groupId`, `instanceId`, `roleName`).

Choices the plan leaves open:

* **Every alert gets a link.** An alert that touches nothing gets one link with `relation="unrelated"` and
  `path_id=""`, so "correlated, no match" is different from "not correlated yet". An alert that already has links
  is returned unchanged, so running the correlator twice cannot raise severity twice.
* **A used edge changes the path, not the alert.** The plan says O = 1 for `uses-edge` and names no alert
  severity change. `Correlated.in_progress` and `.path_completing` are derived from the relation; the `Alert`
  contract has no field for them and was not changed.
* **T applies for `creates-edge` and `uses-edge`**, the alerts whose activity is on the path. An adjacent alert
  with a listed address does not raise the path.
* **O is 1 for a `uses-edge` alert in the last 24 hours.** Every S5 rule fires on something outside the normal
  baseline, so such an alert is use by someone outside it. `rescore(..., now=...)` applies the 24-hour limit;
  without `now` every alert counts, which is what a replay of old events wants.

## OTX

* One call per address to `indicators/IPv4/<address>/general` (IPv6 uses `IPv6`), key in `X-OTX-API-KEY`,
  answer cut to the pulse count, five names and ten tags, cached 24 hours.
* Skipped without a call: anything that is not an address (`ec2.amazonaws.com`, `AWS Internal`), private,
  loopback, link-local and multicast ranges, and addresses inside AWS's published ranges when `AwsRanges` is given.
  The documentation ranges (`203.0.113.x`, `198.51.100.x`) count as public, because the sanitiser uses them.
* **T = min(1, log10(1 + pulses) / 2).** No pulses is T = 0. It never lowers a score and never adds or removes a
  path. A lookup that fails returns `None` (and is not cached), which is not the same as zero pulses.
* Pulse text is third-party text: typed `Untrusted`, stripped of control characters, 200 characters at most.
* Fixture mode (`OtxClient(fixtures=DIR)`) reads `DIR/<address>.json` and never touches the network. The files in
  `data/fixtures/otx/` are **hand-made** in the documented response shape. Swap in a recorded response for a
  known-listed address before the demo (build.md Phase 7 step 6).

## For Nishant: what N6 needs (handoff H12)

* **Publish the path index.** `pathtrace index --from SNAPSHOT --out FILE` writes JSON with path ids, edges,
  scores and the `arn`, `instance_id` and `group_id` of each node on a path. Split it into `PATH#` items as you
  like and rebuild with `PathIndex.from_dict` (the dict is `{"version": 1, "paths": [...], "nodes": {...}}`).
  It holds no evidence JSON and no planted tags.
* **A DynamoDB `OtxCache`.** `get(ip) -> dict | None` (None when missing or expired) and
  `put(ip, value, ttl_hours)`. The value is a small JSON object. Use a DynamoDB TTL attribute, and still check
  the expiry on read, because TTL deletion can lag by hours.
* **The key.** Read `pt/otx-api-key` from Secrets Manager once per cold start and pass it as `api_key=`. The client
  never logs it or puts it in an error message. Use `OtxClient(cache, api_key=..., aws=...)`; HTTP is `urllib`, so
  the layer needs no `requests`.
* **AWS ranges (optional).** `AwsRanges.load(path)` takes AWS's `ip-ranges.json` (about 4 MB). Bundle it, or skip
  it and let the lookup run for AWS addresses too; the cost is a few wasted calls.
* **`match_event_to_edge` (H11).** `creates-edge` needs `ProvenanceResolver.match_event_to_edge` from N5, passed as
  `resolver=`. Without it, `creates-edge` is still found when an edge's provenance carries the alert's event id.
  All S6 tests use the fake resolver until N5 lands.
* **Lambda layer.** pydantic is needed (the schemas). `correlate/*`, `enrich/ipfilter.py` and `enrich/otx.py` import
  only the standard library, `pathtrace.schemas`, `pathtrace.detect.{runtime,context,predicates}` and
  `pathtrace.interfaces` (types only). `enrich/cache.py` (SQLite) is local only. A test checks all of this.
* **Tactics.** `tactic_map` runs the compiled rules (`infra/response/detections.json`) over each event and needs
  the same `Context` the detection step used. Events no rule recognises get `unknown`.

## Not done here

* `pathtrace scan --publish-paths` and the upload itself call AWS, so they belong to N6. `pathtrace index` produces
  the file they would upload.
* M13 (prioritisation: rank alerts by raw severity and by path-aware score) is S10's analysis. The inputs it needs
  are here: `Correlated.original_severity`, the severity after correlation, and the re-scored path scores.
* "Every alert in H8 carries path links" and "the session timeline renders for a Stratus detonation" need the
  recorded detonations (H8). Both are exercised on the hand-made P1 story in `data/fixtures/correlation/`.
