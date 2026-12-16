# attacks

One script per planted path. Each **demonstrates** that the weakness is real on the `vuln` lab and is gone on the `clean` lab. Run them **only against your own lab**.

```bash
. scripts/deployer_env.sh        # lab credentials (asks for your MFA code)
bash attacks/run_all.sh          # run all twelve and print a summary
bash attacks/P3.sh               # or one at a time
```

Each script exits `0` when it exploited the weakness, `2` when it was blocked (the clean result), and something else on an error.

| Script | What it does | How it proves it |
|---|---|---|
| P1 | SSH open to the world | the port answers on the web server |
| P2 | SSRF + IMDSv1 steals the instance role's keys | needs the SSRF demo (see below) |
| P3 | open API returns customer rows | `curl` the API, HTTP 200 with data |
| P4 | open function URL returns the secret | `curl` the URL, HTTP 200 with data |
| P5 | public bucket | `curl` an object with no credentials |
| P6 | dev-priya: PassRole + Lambda to an admin role | creates and invokes a function, reads the data |
| P7 | ci-bot: rewrites its own policy to admin | creates a new default policy version |
| P8 | contractor: rewrites admin-role's trust, assumes it | updates the trust, then assumes |
| P9 | intern -> analyst -> data role chain | confirms the three trusts line up |
| P10 | public EBS snapshot | reads the snapshot's share list |
| P11 | support-user: run a command on the web server | `ssm send-command` to the instance |
| P12 | role trusts any AWS principal | reads the trust policy |

**How "acting as" a user works.** P6, P7, P8 and P11 need to act as a lab insider. `lib.sh` mints a short-lived access key for that user, runs the attack, and deletes the key on exit (even if the script fails). Nothing long-lived is left behind.

**Config-only checks.** P9 and P12 confirm the dangerous configuration rather than exploiting it live: P9 would need a leaked `intern-role` session, and P12 is blocked from real cross-account use by the account's own organisation policy (so it stays a static finding, as the plan notes).

**The SSRF demo (P2).** The vulnerable fetch app is off unless you ask for it, and then only your own IP can reach it. Build the vuln lab like this to use P2:

```bash
make up ENV=vuln TFARGS="-var enable_ssrf_demo=true -var my_ip=$(curl -s ifconfig.me)/32"
```

**Safety.** All data in the lab is synthetic. The scripts never touch anything outside your account. Destroy the lab when you are done: `make down ENV=vuln`.
