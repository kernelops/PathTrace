# Correlation and threat intelligence

*Chapter owner: Suneesh (phase S6). Reviewer: Nishant.*

## What the module does

A detection alert says that something happened. Correlation says whether it matters for this account, by
joining each alert to the attack paths the account has.

```
alert -> OTX enrichment -> join to paths -> re-score the paths -> session timelines
```

## The four relations

| Relation | Meaning | Effect |
|---|---|---|
| `creates-edge` | the alert's event created an edge of a path | the alert's severity is raised to at least the path's band |
| `uses-edge` | the actor and a resource are the two ends of a path edge | the path's observed factor O becomes 1 |
| `adjacent` | the event touches a node of a path, not an edge | the alert goes up one band, never above the path's band |
| `unrelated` | no overlap | nothing |

An alert that touches nothing still receives one `unrelated` link, so "correlated, no match" differs from "not
correlated yet". Correlating twice returns the same result and cannot raise severity twice. A `uses-edge`
match changes the path, not the alert, because the plan names no alert-severity change for it.

`creates-edge` needs to know which edge an event created. That is the provenance resolver's job
(`match_event_to_edge`, phase N5). Until it exists, only edges whose provenance already carries the alert's
event id are found, and the tests use a fake resolver.

## OTX enrichment

The client asks AlienVault OTX about public source addresses and reads the number of pulses (threat reports)
that list the address. It does not ask about private, loopback or link-local addresses, non-addresses, or
addresses in AWS's published ranges when those are supplied. The threat factor is
`T = min(1, log10(1 + pulses) / 2)`. No pulses gives T = 0. OTX never lowers a score and never adds or removes
a path. A failed lookup returns "unknown", which is different from zero pulses, and is not cached. Pulse
names and tags are third-party text, so they are typed as untrusted, stripped of control characters and
cut to 200 characters. Answers are cached for 24 hours in SQLite locally, and a DynamoDB cache is for N6.

The OTX data in the repository is **hand-made in the documented response shape**. Every report that shows
threat intelligence says that it came from recorded fixtures.

## Re-scoring and sessions

`rescore` raises a path's score using T and O from the alerts linked to it. Scores only go up. In the worked
example, the SSH path to the data bucket (path P1) is 43 medium before the attack events and 71 high after: the
source address is listed in 12 pulses in the hand-made OTX fixture and the attacker used an edge of the path
(T 0.557, O 1).

`stitch` groups events by the identity behind the session, orders them, and names each step's tactic using the
compiled rules, so the timeline of an attack can be drawn over the path graph.

## Late and out-of-order events

IAM events reach PathTrace by polling CloudTrail in `us-east-1` (chapter 8a), minutes after regional events and
after later ones. Correlation does not depend on arrival order: sessions are built from event times, a session's steps
are sorted, and `correlate_all` and `rescore` give the same result whichever alerts are passed first. Tests add a
polled IAM call, made by the attacker with the stolen instance credentials, to the P1 story after everything else
has arrived. It lands between the attacker's other two calls in the right session, its alerts join the same path
with a `uses-edge` link, and the path is re-scored the same either way. Each `Event` now carries the region it was
recorded in (`us-east-1` for IAM calls), so a late event can be told from a regional one.

## Alert prioritisation (metric M13)

The plan asks whether ranking alerts by the score of the path they sit on beats ranking by the severity the
rule gave them. Experiment E9 measures this. The result on the offline scenario and its limits are in chapter
12b. In short, the scenario is constructed, has 3 true alerts in 23, and is not a measurement of the real lab.

## Limits

* The correlator links by identity and resource names. Its precision and recall against known truth were
  50 and 33 percent on the constructed scenario in chapter 12b, which shows how much depends on the
  provenance resolver and on events carrying resource names.
* `T` is derived from a count of reports, not from how relevant they are, and OTX is crowd-sourced.
* The 24-hour window for O is applied only when a reference time is given. A replay of old events counts all
  alerts.
