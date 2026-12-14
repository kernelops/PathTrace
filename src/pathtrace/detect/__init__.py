"""Detection rules: 20 ATT&CK-mapped rules written once and run in two places.

Phase S5 (Suneesh). One YAML file per rule in `rules/detections/`. A compiler turns each into an EventBridge
pattern (a coarse pre-filter that runs in AWS) and the Lambda-safe predicates in `predicates.py` give the
exact logic, which also runs offline.

Import the submodule you need. This package imports nothing itself, so the Lambda-safe modules
(`predicates`, `context`, `runtime`) never pull in PyYAML:

    context.py     what a rule may need to know about the account
    predicates.py  the exact logic of the 20 rules          (Lambda-safe)
    runtime.py     evaluate an event against compiled rules (Lambda-safe)
    patterns.py    a local EventBridge pattern matcher
    rules.py       the rule model and loader
    compiler.py    rule files to `infra/response/detections.json`
    offline.py     run every rule over saved events, including the windowed rules D12 and D19
"""
