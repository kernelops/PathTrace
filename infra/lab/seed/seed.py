#!/usr/bin/env python3
"""Load synthetic customer data into the lab (the sensitive S3 bucket and the DynamoDB table).

All data is fake, generated here. No real personal data is ever used. Run after `make up`:

    python infra/lab/seed/seed.py                 # uses the lab's Terraform outputs
    python infra/lab/seed/seed.py --rows 200      # how many fake customers

Needs lab credentials in the environment (run `. scripts/deployer_env.sh` first).
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import os
import random
import subprocess
import sys

try:
    import boto3
except ImportError:
    sys.exit("boto3 is missing. Run it inside the project venv: . .venv/bin/activate")

FIRST = ["Asha", "Ravi", "Meera", "Arjun", "Priya", "Karan", "Divya", "Rohan", "Sana", "Vikram"]
LAST = ["Rao", "Nair", "Iyer", "Shah", "Reddy", "Bose", "Gupta", "Menon", "Das", "Kapoor"]


def tf_output(name: str) -> str:
    # S603/S607: fixed argv, no shell, "terraform" is deliberately resolved from PATH (same as
    # every Makefile target in this project); "name" is always one of our own known output names.
    out = subprocess.run(  # noqa: S603
        ["terraform", "output", "-raw", name],  # noqa: S607
        cwd="infra/lab",
        capture_output=True,
        text=True,
    )
    if out.returncode != 0:
        sys.exit(f"could not read terraform output {name}. Build the lab first (make up ENV=...).")
    return out.stdout.strip()


def fake_customers(n: int) -> list[dict[str, str]]:
    rng = random.Random(1234)  # noqa: S311 -- fake lab data, not a security use of randomness
    rows = []
    for i in range(1, n + 1):
        first, last = rng.choice(FIRST), rng.choice(LAST)
        rows.append(
            {
                "customer_id": str(i),
                "name": f"{first} {last}",
                "email": f"{first.lower()}.{last.lower()}{i}@example.invalid",
                "phone": f"+91-9{rng.randint(10**8, 10**9 - 1)}",
                "card": f"4{rng.randint(10**14, 10**15 - 1)}",  # fake, not a real card number
            }
        )
    return rows


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--rows", type=int, default=200)
    ap.add_argument("--bucket")
    ap.add_argument("--table")
    args = ap.parse_args()

    region = os.environ.get("AWS_REGION") or os.environ.get("AWS_DEFAULT_REGION") or "ap-southeast-2"
    s3 = boto3.client("s3", region_name=region)
    bucket = args.bucket or tf_output("customer_bucket")
    table_name = args.table or tf_output("customers_table")
    rows = fake_customers(args.rows)

    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=list(rows[0].keys()))
    writer.writeheader()
    writer.writerows(rows)
    s3.put_object(
        Bucket=bucket, Key="app/customers.csv", Body=buf.getvalue().encode(), ContentType="text/csv"
    )
    print(f"wrote {len(rows)} fake customers to s3://{bucket}/app/customers.csv")

    table = boto3.resource("dynamodb", region_name=region).Table(table_name)
    with table.batch_writer() as batch:
        for row in rows:
            batch.put_item(Item=row)
    print(f"wrote {len(rows)} fake customers to the {table_name} table")

    # A second object outside the app/ prefix, so the hardened web-role (which may read only app/*)
    # is seen to be unable to read everything.
    s3.put_object(
        Bucket=bucket, Key="exports/full_dump.json", Body=json.dumps(rows).encode()
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
