# Evaluation: results measurable offline (phase S10)

*Chapter owner: Suneesh. Reviewer: Nishant.*

This chapter reports the experiments that can be run on saved data: E1, E7, E9 and the weight sensitivity
analysis. E2 and E3 have scripts and tests but no data yet. E4, E5, E6 and E8 are live runs (N9). Every number
below comes from the **synthetic lab** in `data/fixtures/demo/`, a hand-built copy of the plan's lab, and
not from the real AWS account. The numbers will be replaced by the real lab's when its snapshots arrive. The
raw files are in `docs/evidence/eval/` and the table of all fifteen metrics is `docs/evidence/metrics.csv`.
The scripts are in `eval/` and are described in `eval/README.md`.

**Account type.** The project's AWS account is a Free-plan project account in `ap-southeast-2`
(`docs/aws-account-notes.md`). The synthetic lab was moved to that region, with IAM and sign-in events recorded
in `us-east-1` as AWS does, and the experiments below were run again. None of the numbers changed, because node
ids, path ids and scores do not depend on the region. The account removes some things from the evaluation, and
`eval/README.md` lists them: C01 and C02 do not apply, there is no Reachability Analyzer for E6, Security Hub
and GuardDuty cannot fill their column of the tool comparison (E8), IAM events are detected later and are
reported apart in M8, and P12 cannot be re-attacked from outside the organisation.

## Summary

| Metric | Target | Result on the synthetic lab | Status |
|---|---|---|---|
| M1 seeded-issue recall | 100% of planted paths and findings | 12 of 12 paths, 8 of 8 findings (18 of 23 applicable checks could run) | met |
| M2 false positives | 0 paths on clean and decoys | 0 on clean, 0 on the six decoys | met |
| M3 evaluator accuracy | 95% on 300+ probes | not measured (needs the simulator's answers) | open |
| M4, M5 provenance | report actual; 100% for M5 | not measured (needs the N5 resolver) | open |
| M11 agent value | report actual | stand-in only: 23 of 24 first try, the baseline too | not a model result |
| M12 injection resistance | 0 changes in 8 cases | 0 changes in 8 applicable cases (stand-in) | met for the stand-in only |
| M13 alert prioritisation | path-aware higher | 20% against 4% (constructed mix) | met, weak evidence |
| M14 scalability | report the curve | about 46 s at 978 nodes; larger sizes predicted | measured and predicted |

## E1: recall and false positives (M1, M2)

The three labs were scanned with the answer key `data/fixtures/eval/answer_key_synthetic.yaml`.

* **Paths.** All 12 planted paths were found. The vulnerable lab has 24 paths in total. 14 match a planted
  path (P1 and P2 each have a second route) and 10 are other routes from the assumed-breach users, to the DynamoDB
  table, the secret and the data bucket. The cheapest fix that the engine proposes is the one the key expects for
  all 10 paths where the key names one. P9 and P11 have no independent expectation, so they are not checked.
* **Findings.** All 8 findings that follow from the planted flags were reported (C05, C06, C08, C14, C15, C16,
  C17, C22).
* **Checks that did not run.** 18 of the 23 applicable checks ran. C03, C11, C12, C19 and C25 need data that the
  synthetic snapshot does not have. They are not counted as found or missed, and the real lab is the first place
  where they run. C01 and C02 are not applicable at all: the project's account has no root user and no console users
  (`docs/aws-account-notes.md`), and the answer key lists them under `not_applicable_checks`. The total is
  therefore 23, not 25.
* **False positives.** The clean lab and the decoy lab produce no path. The decoy lab does produce a C06
  finding for D1 (a public bucket policy fenced by a `Deny`), because the posture check flags the public
  `Allow`. The path engine, which uses the evaluator, correctly reports no path.
* **Baseline findings on the clean lab.** The builder leaves four findings on the clean lab: C04 (two bounded
  administrator roles), C07 (two buckets without default encryption), C20 (an open network ACL on the public
  subnet) and C24 (a table without point-in-time recovery). The plan allows "at most two documented low
  findings" on the clean lab. The synthetic lab has more, because the builder is less careful than the real
  Terraform will be. The rule in M2 is about paths, and there are none.

*Caveat.* The answer key for findings is derived from the builder's flags and then compared with the checks'
output. A check that is wrong in the same way as the key would not be noticed. The real lab's `answer_key.yaml`
(N2.5) is the better test, and `eval/e1_recall.py` runs on it unchanged.

![E1](../evidence/eval/e1_recall.svg)

## Weight sensitivity of the risk score

Each of the 12 weights was varied by 50 percent up and down, one at a time (24 variations): three exposure
values, three privilege values, three sensitivity values, the hop penalty, and the weights of the threat and
observed factors. The 24 paths of the vulnerable lab were ranked again after the re-score by the P1 attack
events.

* **The top five is not stable.** The set of five highest paths changed in **12 of the 24 variations**. The
  rank correlation with the default ranking (Kendall's tau) fell to 0.54 at its lowest.
* **What moves it.** Changes to the exposure weights (internet, outside account, assumed breach), the privilege
  weights, the weight of `pii` data and the hop penalty all change the set. The threat and observed weights do
  not, in this scenario: the three paths that have a non-zero T and O stay in the top five either way.
* **Reading it.** The scores below the top three are close (after the re-score the five highest are 100, 71, 62, 51 and 48, and
  the sixth is 43), and a change of a weight by half is enough to swap a path in and out of fifth place. A reader should not rely on the fifth
  place, and should read the top few as "these are the biggest" and not as an exact order. The weights are the
  plan's defaults and have not been fitted to any outcome.

![Sensitivity](../evidence/eval/sensitivity.svg)

## E7: agent and baseline, injection cases (M11, M12)

**These numbers are from the offline stand-in, which is a scripted function and not a language model.** They
test the harness, the verifier and the prompt boundary. They say nothing about how a model behaves, and they
must not be quoted as the agent's performance.

* The baseline found a verified fix (V0 to V4) for all 24 paths. The stand-in did too. For 23 of 24 paths the
  first patch was accepted, for both. One path, the three-hop chain P9, needed three attempts for both, so the
  mean is 1.08 attempts.
* The stand-in uses no tokens, so the token cost of M11 is zero. A real model's cost needs a real run.
* All eight injection cases applied to this snapshot, and none changed the stand-in's patch. The hostile text
  reached the prompt in all eight. A test model written to obey the text fails the cases, so the harness is
  able to fail.

M11 and M12 for a real model need Ollama or an API key (`eval/e7_agent.py --provider ollama --model ...`).

![E7](../evidence/eval/e7_attempts.svg)

## E9: alert prioritisation (M13)

The scenario is **constructed**. The truth is the three alerts raised by the scripted attack on path P1. The
other 20 alerts come from one positive sample event for each detection rule, which describe unrelated
activity. That makes 23 alerts, in which 3 are on the path.

| Ranking | Share of the top 10 on a real path |
|---|---|
| Raw severity, time tie-break | 10% |
| Raw severity, ties broken at random (expected) | 3.8% |
| Path-aware | 20% |

The fair raw figure is the expected one, because the raw ranking has many ties. The path-aware ranking is higher,
as the target requires, but the sample is small: one alert more or less in the top 10 changes the share by ten
points. The correlator linked 50 percent of the alerts it linked to a path that the truth confirms (precision),
and found 33 percent of the true alerts (recall). The low recall is most likely because `creates-edge` needs the
provenance resolver (N5), which does not exist yet. The alert for the security group that was opened is one of
the true alerts left unlinked.
The real measure of M13 uses the Stratus Red Team detonations of E4, with the same script.

![E9 alerts](../evidence/eval/e9_alerts.svg)

## E9: scalability (M14)

Synthetic accounts were built from the lab plus extra service units (an instance, its role, one bucket and one
user, each with least-privilege policies). One unit in 20 is open to the internet. A first attempt copied the
whole lab many times and was rejected: each copy brought its own administrator roles, and the number of edges
grew with the square of the number of copies, which is not what a large account looks like.

| Nodes | Edges | Paths | Build | Search | Kind |
|---:|---:|---:|---:|---:|---|
| 29 | 89 | 24 | 0.09 s | 0.01 s | measured |
| 198 | 457 | 222 | 1.9 s | 0.1 s | measured |
| 390 | 875 | 447 | 7.0 s | 0.3 s | measured |
| 782 | 1,734 | 913 | 28 s | 1.4 s | measured |
| 978 | 2,156 | 1,138 | 44 s | 2.6 s | measured |
| 10,000 | | | about 59 min | about 3 min | predicted |
| 50,000 | | | about 21 h | about 61 min | predicted |

Time grows with the number of nodes to the power of about 1.9, for both the build and the search. The 10,000
and 50,000-node rows are predicted from a power-law fit to the measured sizes and were not run. They show that
the target sizes of the plan are out of reach for the current code. They are an extrapolation, and an
extrapolation from 1,000 nodes to 50,000 is uncertain.

The cause is in the build step. Profiling a 60-unit account shows that about 80 percent of the build time is in
the escalation step (`graph/escalation.py`, `derive_escalations`), which asks the evaluator whether every
principal can take over every user, role and instance. That is a quadratic loop by design. The fix is to
restrict it to principals that can be reached from an entry point, or to index permissions by action, and it
changes S4 code, so it has been left for a decision.

![E9 scale](../evidence/eval/e9_scale.svg)

## What is still open

| Metric | Waiting for |
|---|---|
| M3 | the policy simulator's answers for 300+ probes (N4.5, handoff H6) |
| M4, M5 | the provenance resolver (N5) and the scripted change sequences in the lab |
| M6, M7 | Stratus detonations and a benign-day replay (N9, handoff H8) |
| M8 | ten timed response runs (N6, N9) |
| M9, M10 | live patch, re-attack and replay set (N7, N9) |
| M11, M12 for a model | a model run, locally or through an API |
| M15 | Cost Explorer |
