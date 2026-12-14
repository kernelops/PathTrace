# OTX fixtures

Recorded-style responses from the OTX `indicators/IPv4/<address>/general` endpoint, one file per address. They
are read by `OtxClient(fixtures=...)` and by `pathtrace correlate --otx-fixtures`, and never touch the network.

**These files are hand-made.** They follow the documented response shape (`pulse_info.count`,
`pulse_info.pulses[].name` and `.tags`), but no real OTX call produced them. Replace `198.51.100.7.json` with a
recorded response for a known-listed address before the demo (build.md, Phase 7 step 6). Keep the count at 12 if
the demo should show the worked example (P1: 43 to 71).

| File | What it is for |
|---|---|
| `198.51.100.7.json` | the attacker address used by the detection samples: 12 pulses, so T = 0.557 |
| `203.0.113.50.json` | one pulse, T = 0.15 |
| `203.0.113.77.json` | an address OTX knows, with no pulses: T stays 0 |
| `203.0.113.66.json` | hostile pulse text and control characters, for the prompt-injection test (case I8) |

An address with no file here is answered as "no pulses".
