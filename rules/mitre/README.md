# rules/mitre

MITRE ATT&CK data and the tables that tie this project's rules, checks and paths to it. Code that reads these files is in `src/pathtrace/mitre/`.

| File | What it holds |
|---|---|
| `attack-iaas.json` | ATT&CK Enterprise v20.1, cut to the techniques that apply to AWS (platform IaaS), plus every technique the tables and detection rules name. Generated, do not edit. |
| `attack_paths.yml` | The planted paths P1 to P12 (`labs/answer_key.yaml`, `attacks/P*.sh`). |
| `graph.yml` | The escalation rules E1 to E8 and matchers on single graph edges. The techniques of a scanned path are the union over its edges. |
| `posture_checks.yml` | The posture checks C01 to C25. |

The detection rules keep their own mapping in `rules/detections/PT-D*.yml` (`attack.technique` and `attack.also`). It is not copied here.

## Row format

Each row is `{id, title, techniques: [...]}`. Each entry in `techniques` has:

| Field | Meaning |
|---|---|
| `technique` | An ATT&CK id such as `T1190` or `T1098.003`. It must exist in `attack-iaas.json` and must not be revoked. |
| `basis` | The file or sentence the row comes from. |
| `source` | `rule` (a detection rule in this project maps it), `script` (an `attacks/P*.sh` script does it), `attack-text` (ATT&CK's own description names it) or `judgement`. |
| `assumption` | `true` or `false`. |
| `reason` | Required when `assumption` is true: why the mapping is a judgement. |

A row is **not** an assumption only when the project's own rule or script, or ATT&CK's own description text, says it. Any other row has `assumption: true`, `source: judgement` and a reason. The UI shows an "assumption" badge with the reason.

A path or check with no honest technique has `techniques: []` and a row-level `reason`. An empty list is better than a forced id.

## Edge matchers in `graph.yml`

`match` takes `edge_type` (one name or a list), optionally `src_type` and `dst_type` (a node type or a list) and `attrs` (edge attributes that must equal the given values).

## Regenerate the dataset

```bash
python scripts/build_attack_data.py
```

This needs the network once. It downloads `enterprise-attack-20.1.json` from the `mitre-attack/attack-stix-data` repository into a temporary folder (about 55 MB, never into this repository), records its sha256, keeps the IaaS techniques that are not revoked or deprecated, and writes `attack-iaas.json`. It stops with an error when a technique named in a table or detection rule is missing, revoked or deprecated in that release.

A sub-technique whose parent is not itself an IaaS technique brings the parent into the file, so every `parent` exists.

To move to a newer ATT&CK release, change `VERSION` in the script, run it, and fix whatever it reports. Several techniques the project used earlier were revoked in v18 and later (T1562.007 became T1686.001, T1562.008 became T1685.002).

## Licence

ATT&CK content is copyright The MITRE Corporation. The statement is kept in `attack-iaas.json` under `source.copyright`.
