"""url-fn: the function behind the lab's Lambda function URL.

Returns a secret by name (default db-creds). In the weak lab (P4) the URL needs no sign-in and the role may
read any secret. In the hardened lab the URL needs AWS credentials and the role may read only db-creds.
The only secret in the lab is a fake one.
"""

import json

import boto3

secrets = boto3.client("secretsmanager")


def handler(event, context):
    name = (event.get("queryStringParameters") or {}).get("name") or "db-creds"
    try:
        body, status = secrets.get_secret_value(SecretId=name)["SecretString"], 200
    except Exception as err:  # noqa: BLE001 - report the error type, never the details
        body, status = json.dumps({"error": type(err).__name__}), 403
    return {"statusCode": status, "headers": {"content-type": "application/json"}, "body": body}
