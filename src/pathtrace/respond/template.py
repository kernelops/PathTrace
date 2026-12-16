"""The EventBridge rules of `infra/response/template.yaml`, written from `detections.json` (phase N6).

Not run in a Lambda. The template is written by hand except for one block between two marker comments. That
block holds one `AWS::Events::Rule` for every compiled rule that has an EventBridge pattern and runs in AWS,
and the queue policy that lets exactly those rules send to the ingest queue. It is generated because the
rules come from `rules/detections/*.yml`; a rule added there cannot be forgotten in the template.

    pathtrace respond template            rewrite the block
    pathtrace respond template --check    exit 1 when the block is out of date (CI)

Global rules (`delivery: global`) have no pattern and are not here: the poller finds them.
"""

import json
import re
from collections.abc import Mapping
from typing import Any

BEGIN = "# BEGIN GENERATED RULES: edit rules/detections/*.yml, then run `pathtrace respond template`"
END = "# END GENERATED RULES"
_BLOCK = re.compile(rf"^[ \t]*{re.escape(BEGIN)}\n.*?^[ \t]*{re.escape(END)}\n?", re.DOTALL | re.MULTILINE)


def logical_id(rule_id: str) -> str:
    return "Rule" + rule_id.replace("-", "")  # PT-D03 -> RulePTD03


def eventbridge_rules(compiled: Mapping[str, Any]) -> dict[str, Mapping[str, Any]]:
    """The compiled rules EventBridge delivers: they have a pattern and run in AWS."""
    return {
        rule_id: meta
        for rule_id, meta in compiled["rules"].items()
        if "pattern" in meta and "aws" in meta["runs_in"]
    }


def render_block(compiled: Mapping[str, Any]) -> str:
    rules = eventbridge_rules(compiled)
    lines = [f"  {BEGIN}"]
    for rule_id, meta in rules.items():
        description = json.dumps(rule_id + ": " + meta["title"])
        lines += [
            f"  {logical_id(rule_id)}:",
            "    Type: AWS::Events::Rule",
            "    Properties:",
            f"      Description: {description}",
            f"      State: {meta.get('state', 'ENABLED')}",
            f"      EventPattern: {json.dumps(meta['pattern'], sort_keys=True)}",
            "      Targets:",
            "        - Id: ingest",
            "          Arn: !GetAtt IngestQueue.Arn",
        ]
    lines += [
        "  IngestQueuePolicy:",
        "    Type: AWS::SQS::QueuePolicy",
        "    Properties:",
        "      Queues: [!Ref IngestQueue]",
        "      PolicyDocument:",
        "        Version: '2012-10-17'",
        "        Statement:",
        "          - Effect: Allow",
        "            Principal: {Service: events.amazonaws.com}",
        "            Action: sqs:SendMessage",
        "            Resource: !GetAtt IngestQueue.Arn",
        "            Condition:",
        "              ArnEquals:",
        "                aws:SourceArn:",
    ]
    lines += [f"                  - !GetAtt {logical_id(rule_id)}.Arn" for rule_id in rules]
    lines.append(f"  {END}")
    return "\n".join(lines) + "\n"


def render(template: str, compiled: Mapping[str, Any]) -> str:
    """The template with its generated block replaced."""
    if not _BLOCK.search(template):
        raise ValueError(f"the template has no block between the markers {BEGIN!r} and {END!r}")
    return _BLOCK.sub(lambda _: render_block(compiled), template, count=1)
