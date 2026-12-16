"""The response plane on Moto: the table, a clock the test moves, and stand-ins for what Moto cannot do.

Use inside `moto.mock_aws()`:

    with mock_aws():
        plane = Plane.build()
        plane.rt            # the `Runtime` the handlers use (set with `runtime.set_runtime`)
        plane.aws.client("ec2")           # Moto
        plane.sfn                         # FakeStepFunctions: records executions, takes task answers
        plane.cloudtrail                  # FakeCloudTrail: the LookupEvents the poller reads in us-east-1

Moto serves DynamoDB, SSM, SNS, SQS, CloudWatch, EC2, S3, IAM, KMS, CloudTrail, Config and Secrets Manager.
It does not run state machines (see `fake_state_machine`) and its CloudTrail has no events to look up.
"""

import json
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

import boto3

from pathtrace.respond.clients import Aws
from pathtrace.respond.config import Settings
from pathtrace.respond.runtime import Runtime
from tests.fakes.fake_state_machine import FakeStepFunctions

REGION = "ap-southeast-2"
TABLE = "pathtrace-response"
START = datetime(2026, 12, 14, 12, 0, tzinfo=UTC)


class Clock:
    """Stands still unless told to move. With `tick` set, every reading also moves it on by that many
    seconds, so the steps of one workflow get distinct, increasing times, as they would in AWS."""

    def __init__(self, start: datetime = START, tick: float = 0.0) -> None:
        self.current = start
        self.tick = tick

    def __call__(self) -> datetime:
        now = self.current
        self.current += timedelta(seconds=self.tick)
        return now

    def advance(self, seconds: float) -> datetime:
        self.current += timedelta(seconds=seconds)
        return self.current


class FakeCloudTrail:
    """`lookup_events` over a list of items, in pages, the way CloudTrail returns them."""

    def __init__(self) -> None:
        self.items: list[dict[str, Any]] = []
        self.calls: list[dict[str, Any]] = []
        self.page = 2

    def lookup_events(self, **kwargs: Any) -> dict[str, Any]:
        self.calls.append(kwargs)
        start = int(kwargs.get("NextToken", "0"))
        chunk = self.items[start : start + self.page]
        reply: dict[str, Any] = {"Events": chunk}
        if start + self.page < len(self.items):
            reply["NextToken"] = str(start + self.page)
        return reply


@dataclass
class Plane:
    clock: Clock
    aws: Aws
    rt: Runtime
    sfn: FakeStepFunctions
    cloudtrail: FakeCloudTrail
    mail_url: str = ""
    settings: Settings = field(default_factory=Settings)

    @classmethod
    def build(
        cls,
        compiled: Mapping[str, Any] | None = None,
        *,
        clock: Clock | None = None,
        **overrides: Any,
    ) -> "Plane":
        clock = clock or Clock()
        sfn, cloudtrail = FakeStepFunctions(), FakeCloudTrail()
        values: dict[str, Any] = {
            "table": TABLE,
            "topic_arn": "",
            "state_machine_arn": "arn:aws:states:ap-southeast-2:111122223333:stateMachine:pt",
            "api_url": "https://abc.execute-api.ap-southeast-2.amazonaws.com",
            "region": REGION,
            "cooldown_seconds": 600,
            "action_cap": 10,
        } | overrides
        settings = Settings(**values)

        def factory(service: str, region: str) -> Any:
            if service == "stepfunctions":
                return sfn
            if service == "cloudtrail" and region == "us-east-1":
                return cloudtrail
            return boto3.client(service, region_name=region)

        aws = Aws(settings, clock=clock, factory=factory)
        aws.client("dynamodb").create_table(
            TableName=TABLE,
            KeySchema=[
                {"AttributeName": "pk", "KeyType": "HASH"},
                {"AttributeName": "sk", "KeyType": "RANGE"},
            ],
            AttributeDefinitions=[
                {"AttributeName": "pk", "AttributeType": "S"},
                {"AttributeName": "sk", "AttributeType": "S"},
            ],
            BillingMode="PAY_PER_REQUEST",
        )
        topic = aws.client("sns").create_topic(Name="pt-alerts")["TopicArn"]
        settings = Settings(**(values | {"topic_arn": topic}))
        aws.settings = settings
        # Moto keeps SNS messages only for subscribers, so a queue listens to the alert topic.
        sqs = aws.client("sqs")
        mail = sqs.create_queue(QueueName="pt-mail")["QueueUrl"]
        mail_arn = sqs.get_queue_attributes(QueueUrl=mail, AttributeNames=["QueueArn"])["Attributes"][
            "QueueArn"
        ]
        aws.client("sns").subscribe(TopicArn=topic, Protocol="sqs", Endpoint=mail_arn)
        return cls(clock, aws, Runtime(aws, compiled=compiled), sfn, cloudtrail, mail, settings)

    def emails(self) -> list[dict[str, str]]:
        """The emails published to the alert topic since the last call, oldest first."""
        sqs = self.aws.client("sqs")
        out: list[dict[str, str]] = []
        while True:
            got = sqs.receive_message(QueueUrl=self.mail_url, MaxNumberOfMessages=10).get("Messages", [])
            if not got:
                return out
            for message in got:
                body = json.loads(message["Body"])
                out.append({"subject": body.get("Subject", ""), "body": body["Message"]})
                sqs.delete_message(QueueUrl=self.mail_url, ReceiptHandle=message["ReceiptHandle"])
