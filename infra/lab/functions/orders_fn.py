"""orders-fn: the function behind the lab's "GET /orders" API route.

Looks up one customer by id, or (scan=1) lists a few. Deliberately small. In the weak lab (P3) the API has
no login and this function's role allows dynamodb:*, so anyone on the internet can read the table. In the
hardened lab the route needs a login token and the role may only call GetItem, so scan=1 is refused.
All data is synthetic.
"""

import json
import os

import boto3
from botocore.exceptions import ClientError

table = boto3.resource("dynamodb").Table(os.environ["TABLE_NAME"])


def handler(event, context):
    params = event.get("queryStringParameters") or {}
    try:
        if "scan" in params:
            body = table.scan(Limit=3)["Items"]
        else:
            body = [table.get_item(Key={"customer_id": params.get("id", "1")}).get("Item", {})]
        status = 200
    except ClientError as err:
        status, body = 403, {"error": err.response["Error"]["Code"]}
    return {
        "statusCode": status,
        "headers": {"content-type": "application/json"},
        "body": json.dumps(body, default=str),
    }
