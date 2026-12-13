"""SQLite store for scans and findings, with a diff between two scans (phase S2).

Tables: `scans(id, env, started, snapshot_path)`, `findings(scan_id, check_id, severity, resource_arn,
evidence_json, status, ...)` and `skipped(scan_id, check_id, reason)`. A finding is identified across
scans by `(check_id, resource_arn)`.
"""

import json
import sqlite3
from dataclasses import dataclass, field
from datetime import datetime
from os import PathLike
from typing import Literal

from pathtrace.posture.engine import ScanResult, Skipped
from pathtrace.schemas import Finding

Status = Literal["open", "fixed", "accepted"]

_SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    env           TEXT NOT NULL,
    started       TEXT NOT NULL,
    snapshot_path TEXT
);
CREATE TABLE IF NOT EXISTS findings (
    scan_id       INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    check_id      TEXT NOT NULL,
    severity      TEXT NOT NULL,
    resource_arn  TEXT NOT NULL,
    evidence_json TEXT NOT NULL,
    status        TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'fixed', 'accepted')),
    title         TEXT NOT NULL DEFAULT '',
    cis_ref       TEXT,
    fix_hint      TEXT NOT NULL DEFAULT '',
    created_at    TEXT,
    PRIMARY KEY (scan_id, check_id, resource_arn)
);
CREATE TABLE IF NOT EXISTS skipped (
    scan_id  INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    check_id TEXT NOT NULL,
    reason   TEXT NOT NULL,
    PRIMARY KEY (scan_id, check_id)
);
"""


@dataclass(frozen=True)
class ScanRow:
    id: int
    env: str
    started: datetime
    snapshot_path: str | None


@dataclass
class ScanDiff:
    """What changed between an older and a newer scan."""

    new: list[Finding] = field(default_factory=list)
    fixed: list[Finding] = field(default_factory=list)  # in the old scan, gone from the new one
    unchanged: list[Finding] = field(default_factory=list)
    # In the old scan, absent from the new one only because the new scan could not run that check.
    # These are not fixed: nobody looked.
    not_assessed: list[Finding] = field(default_factory=list)


def _key(finding: Finding) -> tuple[str, str]:
    return finding.check_id, finding.resource_arn


class FindingsStore:
    def __init__(self, path: str | PathLike[str] = ":memory:") -> None:
        self._db = sqlite3.connect(path)
        self._db.row_factory = sqlite3.Row
        self._db.execute("PRAGMA foreign_keys = ON")
        self._db.executescript(_SCHEMA)

    def close(self) -> None:
        self._db.close()

    def __enter__(self) -> "FindingsStore":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    # ---------- writing ----------

    def add_scan(
        self,
        env: str,
        started: datetime,
        result: ScanResult,
        snapshot_path: str | PathLike[str] | None = None,
    ) -> int:
        """Save one scan with its findings and skipped checks. Returns the scan id."""
        with self._db:
            cursor = self._db.execute(
                "INSERT INTO scans (env, started, snapshot_path) VALUES (?, ?, ?)",
                (env, started.isoformat(), None if snapshot_path is None else str(snapshot_path)),
            )
            scan_id = int(cursor.lastrowid or 0)
            self._db.executemany(
                "INSERT INTO findings (scan_id, check_id, severity, resource_arn, evidence_json, status,"
                " title, cis_ref, fix_hint, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                [
                    (
                        scan_id,
                        f.check_id,
                        f.severity.value,
                        f.resource_arn,
                        json.dumps(f.evidence, sort_keys=True),
                        f.status,
                        f.title,
                        f.cis_ref,
                        f.fix_hint,
                        None if f.created_at is None else f.created_at.isoformat(),
                    )
                    for f in result.findings
                ],
            )
            self._db.executemany(
                "INSERT INTO skipped (scan_id, check_id, reason) VALUES (?, ?, ?)",
                [(scan_id, s.check_id, s.reason) for s in result.skipped],
            )
        return scan_id

    def set_status(self, scan_id: int, check_id: str, resource_arn: str, status: Status) -> None:
        with self._db:
            cursor = self._db.execute(
                "UPDATE findings SET status = ? WHERE scan_id = ? AND check_id = ? AND resource_arn = ?",
                (status, scan_id, check_id, resource_arn),
            )
        if cursor.rowcount == 0:
            raise KeyError(f"scan {scan_id} has no finding {check_id} on {resource_arn}")

    # ---------- reading ----------

    def scans(self, env: str | None = None) -> list[ScanRow]:
        """Scans, newest first, optionally for one environment."""
        sql = "SELECT id, env, started, snapshot_path FROM scans"
        args: tuple[str, ...] = ()
        if env is not None:
            sql += " WHERE env = ?"
            args = (env,)
        rows = self._db.execute(sql + " ORDER BY id DESC", args).fetchall()
        return [
            ScanRow(r["id"], r["env"], datetime.fromisoformat(r["started"]), r["snapshot_path"]) for r in rows
        ]

    def findings(self, scan_id: int) -> list[Finding]:
        rows = self._db.execute(
            "SELECT * FROM findings WHERE scan_id = ? ORDER BY check_id, resource_arn", (scan_id,)
        ).fetchall()
        return [
            Finding(
                check_id=r["check_id"],
                severity=r["severity"],
                resource_arn=r["resource_arn"],
                title=r["title"],
                evidence=json.loads(r["evidence_json"]),
                cis_ref=r["cis_ref"],
                fix_hint=r["fix_hint"],
                status=r["status"],
                created_at=r["created_at"],
                updated_at=r["created_at"],
            )
            for r in rows
        ]

    def skipped(self, scan_id: int) -> list[Skipped]:
        rows = self._db.execute(
            "SELECT check_id, reason FROM skipped WHERE scan_id = ? ORDER BY check_id", (scan_id,)
        ).fetchall()
        return [Skipped(r["check_id"], r["reason"]) for r in rows]

    def diff(self, old_scan_id: int, new_scan_id: int) -> ScanDiff:
        old = {_key(f): f for f in self.findings(old_scan_id)}
        new = {_key(f): f for f in self.findings(new_scan_id)}
        unassessed = {s.check_id for s in self.skipped(new_scan_id)}
        result = ScanDiff()
        for key, finding in new.items():
            (result.unchanged if key in old else result.new).append(finding)
        for key, finding in old.items():
            if key in new:
                continue
            (result.not_assessed if finding.check_id in unassessed else result.fixed).append(finding)
        return result
