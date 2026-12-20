"""MITRE ATT&CK for AWS: an offline subset of the Enterprise matrix and the project's mapping tables.

* `build`    makes the subset from the official STIX file (`scripts/build_attack_data.py` runs it)
* `data`     loads and checks the committed subset and the mapping tables in `rules/mitre/`
* `mapping`  answers "which techniques does this rule, check, planted path, scan path or alert stand for"
* `coverage` turns the above into per-technique lists and gap lists

Nothing here calls AWS or the network at run time.
"""
