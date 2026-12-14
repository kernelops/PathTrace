"""A folder of scans and the files that go with them (phase S9, task S9.1).

    <root>/
        snapshots/<name>.json      one saved scan each (`vuln`, `clean`, `nearmiss`, or a date)
        events/<name>.json         CloudTrail or EventBridge events for that scan (optional)
        provenance/<name>.json     the creating change of each edge (optional, from N5)
        context.json               what the detection rules need to know about the account (optional)
        otx/<address>.json         recorded OTX answers; without them no threat intelligence is shown
        replay.yaml                normal use of the account, for the verifier (else labs/replay_manual.yaml)
        assumed_breach.yaml        identities to start from (else labs/assumed_breach.yaml)
        responses.json, hygiene.json   from the response plane and the sweeper (see `inputs.py`)
        bundles/<patch>/           evidence bundles written by `pathtrace fix --out`

The workspace reads and computes; it never writes and never calls AWS. A file that is missing is simply
absent, and a file that cannot be read or does not fit its contract is listed in `problems` so a page can
say so. Everything is computed once per scan and kept.
"""

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from pathtrace.dashboard import inputs
from pathtrace.detect.context import Context
from pathtrace.normalise import NormaliseError, load_snapshot, to_events
from pathtrace.paths import AttackPathEngine, load_assumed_breach
from pathtrace.posture.engine import ScanResult, run_checks
from pathtrace.schemas import Event, Graph, Snapshot
from pathtrace.schemas import Path as AttackPath
from pathtrace.verify import replay as replay_set
from pathtrace.verify.checks import Verifier

REPO = Path(__file__).resolve().parents[3]
DEFAULT_BREACH = REPO / "labs" / "assumed_breach.yaml"
DEFAULT_REPLAY = REPO / "labs" / "replay_manual.yaml"
READ_ERRORS = (OSError, ValueError, KeyError, TypeError, ValidationError, NormaliseError)


@dataclass
class Scan:
    name: str
    snapshot: Snapshot
    result: ScanResult
    graph: Graph
    paths: list[AttackPath]
    warnings: list[str] = field(default_factory=list)

    def path(self, path_id: str) -> AttackPath | None:
        return next((p for p in self.paths if p.path_id == path_id), None)


class Workspace:
    def __init__(
        self, root: str | Path, *, assumed_breach: Path | None = None, replay: Path | None = None
    ) -> None:
        self.root = Path(root)
        self._breach_file = assumed_breach or self._first(self.root / "assumed_breach.yaml", DEFAULT_BREACH)
        self._replay_file = replay or self._first(self.root / "replay.yaml", DEFAULT_REPLAY)
        self.problems: dict[str, str] = {}
        self._scans: dict[str, Scan] = {}
        self._verifiers: dict[str, Verifier] = {}
        self._cache: dict[str, Any] = {}

    @staticmethod
    def _first(*candidates: Path) -> Path | None:
        return next((c for c in candidates if c.is_file()), None)

    # ---------- the scans ----------

    def names(self) -> list[str]:
        """The saved scans, oldest first."""
        folder = self.root / "snapshots"
        stems = sorted(p.stem for p in folder.glob("*.json")) if folder.is_dir() else []
        dated = []
        for stem in stems:
            try:
                dated.append((load_snapshot(folder / f"{stem}.json").collected_at, stem))
            except READ_ERRORS as exc:
                self.problems[f"snapshots/{stem}.json"] = str(exc)[:200]
        return [stem for _, stem in sorted(dated)]

    def scan(self, name: str) -> Scan:
        if name not in self._scans:
            snapshot = load_snapshot(self.root / "snapshots" / f"{name}.json")
            engine = AttackPathEngine(assumed_breach=self.assumed_breach())
            graph = engine.build(snapshot)
            self._scans[name] = Scan(
                name, snapshot, run_checks(snapshot), graph, engine.find_paths(graph), engine.warnings
            )
        return self._scans[name]

    def assumed_breach(self) -> list[str]:
        if self._breach_file is None:
            return []
        try:
            return load_assumed_breach(self._breach_file)
        except READ_ERRORS as exc:
            self.problems[str(self._breach_file)] = str(exc)[:200]
            return []

    def replay_items(self) -> list[replay_set.ReplayItem]:
        if self._replay_file is None:
            return []
        try:
            return replay_set.load_manual(self._replay_file)
        except READ_ERRORS as exc:
            self.problems[str(self._replay_file)] = str(exc)[:200]
            return []

    def verifier(self, name: str) -> Verifier:
        """A verifier for the scan, with the workspace's replay set. Built when first needed."""
        if name not in self._verifiers:
            self._verifiers[name] = Verifier(
                self.scan(name).snapshot, assumed_breach=self.assumed_breach(), replay=self.replay_items()
            )
        return self._verifiers[name]

    def memo(self, key: str, make: Any) -> Any:
        """Compute something once per workspace (a fix for a path, a bundle) and keep it."""
        if key not in self._cache:
            self._cache[key] = make()
        return self._cache[key]

    # ---------- optional inputs ----------

    def _optional(self, key: str, path: Path, loader: Any) -> Any:
        if key not in self._cache:
            value = None
            if path.is_file():
                try:
                    value = loader(path)
                except READ_ERRORS as exc:
                    self.problems[str(path.relative_to(self.root))] = str(exc)[:200]
            self._cache[key] = value
        return self._cache[key]

    def events(self, name: str) -> list[Event] | None:
        def load(path: Path) -> list[Event]:
            return to_events(inputs.read_json(path), skip_invalid=True)

        return self._optional(f"events:{name}", self.root / "events" / f"{name}.json", load)  # type: ignore[no-any-return]

    def context(self) -> Context | None:
        return self._optional(
            "context", self.root / "context.json", lambda p: Context.from_dict(inputs.read_json(p))
        )  # type: ignore[no-any-return]

    @property
    def otx_dir(self) -> Path | None:
        folder = self.root / "otx"
        return folder if folder.is_dir() else None

    def provenance(self, name: str) -> inputs.ProvenanceFile | None:
        return self._optional(
            f"provenance:{name}", self.root / "provenance" / f"{name}.json", inputs.load_provenance
        )  # type: ignore[no-any-return]

    def responses(self) -> inputs.ResponsesFile | None:
        return self._optional("responses", self.root / "responses.json", inputs.load_responses)  # type: ignore[no-any-return]

    def hygiene(self) -> inputs.HygieneFile | None:
        return self._optional("hygiene", self.root / "hygiene.json", inputs.load_hygiene)  # type: ignore[no-any-return]

    def bundles(self) -> list[Path]:
        folder = self.root / "bundles"
        return (
            sorted(p for p in folder.iterdir() if (p / "manifest.json").is_file()) if folder.is_dir() else []
        )

    def bundle(self, folder: Path) -> dict[str, Any]:
        """The parts of an evidence bundle a page shows. Missing parts are None."""
        out: dict[str, Any] = {"folder": folder.name}
        for key, name in (
            ("manifest", "manifest.json"),
            ("patch", "patch.json"),
            ("verdict", "verdict.json"),
            ("diff", "diff.json"),
            ("transcript", "agent_transcript.json"),
        ):
            path = folder / name
            try:
                out[key] = json.loads(path.read_text(encoding="utf-8")) if path.is_file() else None
            except (OSError, ValueError):
                out[key] = None
        return out
