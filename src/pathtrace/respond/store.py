"""The one DynamoDB table of the response plane (phase N6; docs/build.md Phase 6, step 3).

Lambda-safe: standard library and boto3.

One on-demand table, partition key `pk` and sort key `sk`, with the kind of item in the key prefix:

| pk                        | sk       | holds                                                          |
|---------------------------|----------|----------------------------------------------------------------|
| `ALERT#<rule>:<event id>` | `RUN`    | the run: what fired, what was done, the five timestamps        |
| `UNDO#<run id>`           | `RECORD` | an `UndoRecord`, written before anything is changed            |
| `COOLDOWN#<action>#<id>`  | `LOCK`   | "this resource was just changed", until `ttl`                  |
| `CAP#<yyyymmddhh>`        | `COUNT`  | automatic changes made this hour                               |
| `APPROVAL#<approval id>`  | `TOKEN`  | the task token of a waiting workflow, single use               |
| `SEEN#<event id>`         | `ID`     | an event the poller has already handled                        |
| `POLL#watermark`          | `STATE`  | newest event time the poller has seen                          |
| `OTX#<ip>`                | `CACHE`  | an OTX answer (`DynamoOtxCache`)                               |
| `PATH#CURRENT`            | `HEADER` | which uploaded scan the Correlate step reads                   |
| `PATH#<scan>`             | `P#...`  | one attack path, and chunks of node info (`N#...`)             |
| `CONTEXT#current`         | `DOC`    | the `detect.context.Context` for the rules that need one       |

Every value is a JSON string in `doc`, so no float ever reaches DynamoDB (it refuses them). `ttl` is a
number of epoch seconds. DynamoDB deletes expired items late, up to two days, so every read checks `ttl`
itself.
"""

import json
from collections.abc import Collection, Iterable
from datetime import datetime
from typing import Any

from botocore.exceptions import ClientError

from pathtrace.respond.clients import Aws

RUN_TTL = 90 * 86400
UNDO_TTL = 30 * 86400
PATH_TTL = 14 * 86400
NODE_CHUNK = 100
_BATCH = 25


def _s(value: str) -> dict[str, str]:
    return {"S": value}


def _n(value: int) -> dict[str, str]:
    return {"N": str(int(value))}


def _denied(exc: ClientError) -> bool:
    return exc.response.get("Error", {}).get("Code") == "ConditionalCheckFailedException"


class Store:
    def __init__(self, aws: Aws, table: str) -> None:
        self.aws = aws
        self.table = table

    @property
    def db(self) -> Any:
        return self.aws.client("dynamodb")

    def _now(self) -> int:
        return int(self.aws.now().timestamp())

    # ---------- plain items ----------

    def put(
        self,
        pk: str,
        sk: str,
        doc: Any = None,
        *,
        ttl: int | None = None,
        only_new: bool = False,
    ) -> bool:
        """Write an item. With `only_new`, return False instead when an unexpired one is already there."""
        item: dict[str, Any] = {"pk": _s(pk), "sk": _s(sk)}
        if doc is not None:
            item["doc"] = _s(json.dumps(doc, separators=(",", ":"), sort_keys=True))
        if ttl is not None:
            item["ttl"] = _n(self._now() + ttl)
        kwargs: dict[str, Any] = {}
        if only_new:
            kwargs = {
                "ConditionExpression": "attribute_not_exists(pk) OR #t < :now",
                "ExpressionAttributeNames": {"#t": "ttl"},
                "ExpressionAttributeValues": {":now": _n(self._now())},
            }
        try:
            self.db.put_item(TableName=self.table, Item=item, **kwargs)
        except ClientError as exc:
            if only_new and _denied(exc):
                return False
            raise
        return True

    def get(self, pk: str, sk: str) -> Any | None:
        found = self.db.get_item(TableName=self.table, Key={"pk": _s(pk), "sk": _s(sk)}, ConsistentRead=True)
        return self._doc(found.get("Item"))

    def delete(self, pk: str, sk: str) -> None:
        self.db.delete_item(TableName=self.table, Key={"pk": _s(pk), "sk": _s(sk)})

    def _doc(self, item: dict[str, Any] | None) -> Any | None:
        """The decoded `doc` of an item, or None when there is no item, it has expired, or it has no doc."""
        if item is None:
            return None
        if "ttl" in item and int(item["ttl"]["N"]) <= self._now():
            return None
        return json.loads(item["doc"]["S"]) if "doc" in item else {}

    def query(self, pk: str, prefix: str = "") -> list[tuple[str, Any]]:
        """(sk, doc) of every unexpired item under `pk` whose sort key starts with `prefix`."""
        out: list[tuple[str, Any]] = []
        kwargs: dict[str, Any] = {
            "TableName": self.table,
            "KeyConditionExpression": "pk = :p" + (" AND begins_with(sk, :s)" if prefix else ""),
            "ExpressionAttributeValues": {":p": _s(pk), **({":s": _s(prefix)} if prefix else {})},
            "ConsistentRead": True,
        }
        while True:
            page = self.db.query(**kwargs)
            for item in page.get("Items", []):
                doc = self._doc(item)
                if doc is not None:
                    out.append((item["sk"]["S"], doc))
            if "LastEvaluatedKey" not in page:
                return out
            kwargs["ExclusiveStartKey"] = page["LastEvaluatedKey"]

    # ---------- runs ----------

    def put_run(self, key: str, run: dict[str, Any]) -> bool:
        """Record a new run. False when this alert already has one (a duplicate delivery)."""
        return self.put(f"ALERT#{key}", "RUN", run, ttl=RUN_TTL, only_new=True)

    def get_run(self, key: str) -> dict[str, Any] | None:
        doc = self.get(f"ALERT#{key}", "RUN")
        return doc if isinstance(doc, dict) and doc else None

    def save_run(self, run: dict[str, Any]) -> None:
        self.put(f"ALERT#{run['key']}", "RUN", run, ttl=RUN_TTL)

    def delete_run(self, key: str) -> None:
        self.delete(f"ALERT#{key}", "RUN")

    def list_runs(self) -> list[dict[str, Any]]:
        """Every run, oldest first. A scan: the table holds a lab's worth of runs, not millions."""
        runs: list[dict[str, Any]] = []
        kwargs: dict[str, Any] = {
            "TableName": self.table,
            "FilterExpression": "begins_with(pk, :p) AND sk = :s",
            "ExpressionAttributeValues": {":p": _s("ALERT#"), ":s": _s("RUN")},
        }
        while True:
            page = self.db.scan(**kwargs)
            for item in page.get("Items", []):
                doc = self._doc(item)
                if isinstance(doc, dict) and doc:
                    runs.append(doc)
            if "LastEvaluatedKey" not in page:
                break
            kwargs["ExclusiveStartKey"] = page["LastEvaluatedKey"]
        return sorted(runs, key=lambda r: (r.get("t0", ""), r.get("run_id", "")))

    # ---------- undo ----------

    def put_undo(self, run_id: str, record: dict[str, Any]) -> None:
        self.put(f"UNDO#{run_id}", "RECORD", record, ttl=UNDO_TTL)

    def get_undo(self, run_id: str) -> dict[str, Any] | None:
        doc = self.get(f"UNDO#{run_id}", "RECORD")
        return doc if isinstance(doc, dict) and doc else None

    # ---------- cooldown and the action cap ----------

    def in_cooldown(self, action: str, resource: str) -> bool:
        return self.get(f"COOLDOWN#{action}#{resource}", "LOCK") is not None

    def claim_cooldown(self, action: str, resource: str, seconds: int) -> bool:
        """Take the right to change this resource now. False when someone changed it within `seconds`."""
        lock = {"at": self.aws.now().isoformat()}
        return self.put(f"COOLDOWN#{action}#{resource}", "LOCK", lock, ttl=seconds, only_new=True)

    def take_action_slot(self, cap: int) -> bool:
        """Count one automatic change in this hour. False once `cap` have been made."""
        hour = self.aws.now().strftime("%Y%m%d%H")
        try:
            self.db.update_item(
                TableName=self.table,
                Key={"pk": _s(f"CAP#{hour}"), "sk": _s("COUNT")},
                UpdateExpression="ADD n :one SET #t = :ttl",
                ConditionExpression="attribute_not_exists(n) OR n < :cap",
                ExpressionAttributeNames={"#t": "ttl"},
                ExpressionAttributeValues={":one": _n(1), ":cap": _n(cap), ":ttl": _n(self._now() + 7200)},
            )
        except ClientError as exc:
            if _denied(exc):
                return False
            raise
        return True

    # ---------- approvals ----------

    def put_approval(self, approval_id: str, doc: dict[str, Any], ttl: int) -> None:
        self.put(f"APPROVAL#{approval_id}", "TOKEN", doc, ttl=ttl)

    def pop_approval(self, approval_id: str) -> dict[str, Any] | None:
        """Take an approval out of the table. It can be used once; a second try, or a late one, gets None."""
        gone = self.db.delete_item(
            TableName=self.table,
            Key={"pk": _s(f"APPROVAL#{approval_id}"), "sk": _s("TOKEN")},
            ReturnValues="ALL_OLD",
        )
        doc = self._doc(gone.get("Attributes"))
        return doc if isinstance(doc, dict) and doc else None

    # ---------- the poller's memory ----------

    def known(self, event_ids: Collection[str]) -> set[str]:
        """Which of these event ids the poller has already handled."""
        wanted = list(dict.fromkeys(event_ids))
        found: set[str] = set()
        for start in range(0, len(wanted), 100):
            keys = [{"pk": _s(f"SEEN#{i}"), "sk": _s("ID")} for i in wanted[start : start + 100]]
            request: dict[str, Any] = {
                self.table: {
                    "Keys": keys,
                    "ProjectionExpression": "pk, #t",
                    "ExpressionAttributeNames": {"#t": "ttl"},
                }
            }
            for _ in range(5):  # unprocessed keys come back when DynamoDB throttles
                reply = self.db.batch_get_item(RequestItems=request)
                for item in reply.get("Responses", {}).get(self.table, []):
                    if "ttl" not in item or int(item["ttl"]["N"]) > self._now():
                        found.add(item["pk"]["S"].removeprefix("SEEN#"))
                request = reply.get("UnprocessedKeys") or {}
                if not request:
                    break
        return found

    def remember(self, event_ids: Iterable[str], ttl: int) -> None:
        expires = _n(self._now() + ttl)
        ids = list(dict.fromkeys(event_ids))
        for start in range(0, len(ids), _BATCH):
            puts = [
                {"PutRequest": {"Item": {"pk": _s(f"SEEN#{i}"), "sk": _s("ID"), "ttl": expires}}}
                for i in ids[start : start + _BATCH]
            ]
            request: dict[str, Any] = {self.table: puts}
            for _ in range(5):
                reply = self.db.batch_write_item(RequestItems=request)
                request = reply.get("UnprocessedItems") or {}
                if not request:
                    break
            else:
                raise RuntimeError("DynamoDB did not accept the seen ids; the next poll will re-read them")

    def get_watermark(self) -> datetime | None:
        doc = self.get("POLL#watermark", "STATE")
        return datetime.fromisoformat(doc["newest"]) if isinstance(doc, dict) and "newest" in doc else None

    def set_watermark(self, newest: datetime) -> None:
        """Move the watermark forward. It never moves back, so a late, older batch cannot undo progress."""
        current = self.get_watermark()
        if current is None or newest > current:
            self.put("POLL#watermark", "STATE", {"newest": newest.isoformat()})

    # ---------- what the scanner uploads ----------

    def get_context(self) -> dict[str, Any] | None:
        doc = self.get("CONTEXT#current", "DOC")
        return doc if isinstance(doc, dict) and doc else None

    def put_context(self, doc: dict[str, Any]) -> None:
        self.put("CONTEXT#current", "DOC", doc)

    def put_paths(self, scan: str, index: dict[str, Any]) -> int:
        """Upload a path index (`PathIndex.to_dict()`) and point `PATH#CURRENT` at it. Returns items written.

        The new scan's items are written first and the header last, so a reader sees either the old index or
        the whole new one. The previous scan's items are removed after the switch.
        """
        before = self.get("PATH#CURRENT", "HEADER")
        nodes = sorted(index.get("nodes", {}).items())
        chunks = [dict(nodes[i : i + NODE_CHUNK]) for i in range(0, len(nodes), NODE_CHUNK)]
        written = 0
        for path in index.get("paths", []):
            self.put(f"PATH#{scan}", f"P#{path['path_id']}", path, ttl=PATH_TTL)
            written += 1
        for number, chunk in enumerate(chunks):
            self.put(f"PATH#{scan}", f"N#{number:05d}", chunk, ttl=PATH_TTL)
            written += 1
        header = {"scan": scan, "version": index.get("version"), "paths": len(index.get("paths", []))}
        self.put("PATH#CURRENT", "HEADER", header)
        if isinstance(before, dict) and before.get("scan") and before["scan"] != scan:
            for sk, _ in self.query(f"PATH#{before['scan']}"):
                self.delete(f"PATH#{before['scan']}", sk)
        return written + 1

    def get_paths(self) -> dict[str, Any] | None:
        """The uploaded path index as the dict `PathIndex.from_dict` takes, or None when none was uploaded."""
        header = self.get("PATH#CURRENT", "HEADER")
        if not isinstance(header, dict) or "scan" not in header:
            return None
        items = self.query(f"PATH#{header['scan']}")
        nodes: dict[str, Any] = {}
        for _, doc in (i for i in items if i[0].startswith("N#")):
            nodes.update(doc)
        return {
            "version": header.get("version"),
            "paths": [doc for sk, doc in items if sk.startswith("P#")],
            "nodes": nodes,
        }
