"""The verifier: plain code that decides whether a patch is safe (phase S7, task S7.3; plan 13.3).

Two generators propose patches, the min-cut baseline and the LLM agent, and this is the only thing that
decides. It never reads the generator's rationale, and nothing an LLM wrote can change a check's outcome. It
applies the patch to a copy of the snapshot, rebuilds the graph with the same code that scanned the
original, and runs:

* **V0.** Is the patch inside the 14-operation language, and does every operation find its target?
* **V1.** Is the target path gone? No path with the same edges remains, or it is only conditional now.
* **V2.** Did the fix open anything? No new definite path appears. A new conditional one is a warning.
* **V3.** Does normal use still work? Every replay tuple that was allowed is still allowed.
* **V4.** Did it touch only what is on the path? Every operation names a resource on the path, or one of
  the policies attached directly to the path's principals.
* **V5.** Is any new policy document clean? AWS's policy validation reports no ERROR or SECURITY_WARNING.
* **V6.** Does AWS agree? For the policy documents the patch wrote: IAM Access Analyzer `CheckNoNewAccess`
  finds no new access, and the policy simulator and `CheckAccessNotGranted` agree that the access the path
  needs is gone. AWS has no check for a network fix on the Free plan (Reachability Analyzer is not available),
  so a network fix is checked by the live re-attack instead.

`Verdict.passed` needs V0 to V4 to pass. V5 and V6 need AWS (`AwsChecks`), so offline they are `skipped`, and
`Verdict.complete` says whether anything was skipped. A patch that only changes the network never has V6
completed, by design, and says so in the V6 reason. A verdict always carries the replay-set size, because a
small replay set makes V3 weak.

A "path" is matched by its id, which hashes its edges. V1 therefore asks whether *that route* is gone. Other
routes between the same entry and target are reported as a warning, since a patch for one route should not
be failed for another's sake, but a reader must see that the target is still reachable.
"""

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from pydantic import ValidationError

from pathtrace.iam_eval import IamEvaluator
from pathtrace.patch import dsl
from pathtrace.patch.apply_snapshot import Applied, ChangedDocument, PatchError, apply_patch
from pathtrace.paths import AttackPathEngine
from pathtrace.schemas import Decision, Graph, Path, Snapshot, Untrusted
from pathtrace.verify import replay as replay_set
from pathtrace.verify.replay import ReplayItem
from pathtrace.verify.result import CHECKS, CheckResult, CheckStatus, Verdict

if TYPE_CHECKING:
    from pathtrace.interfaces import AwsChecks

MAX_LISTED = 5


def _tail(ident: str) -> str:
    return ident.rsplit("/", 1)[-1].rsplit(":", 1)[-1] if ident.startswith("arn:") else ident


def _first(items: Sequence[str]) -> str:
    shown = ", ".join(items[:MAX_LISTED])
    return shown + (f" and {len(items) - MAX_LISTED} more" if len(items) > MAX_LISTED else "")


@dataclass
class Run:
    """A verdict and what it was computed from, for the evidence bundle."""

    verdict: Verdict
    patch: dsl.TypedPatch | None = None
    applied: Applied | None = None
    after_graph: Graph | None = None
    after_paths: list[Path] = field(default_factory=list)


class Verifier:
    def __init__(
        self,
        snapshot: Snapshot,
        *,
        assumed_breach: Iterable[str] = (),
        replay: Sequence[ReplayItem] = (),
        aws_checks: "AwsChecks | None" = None,
        before_graph: Graph | None = None,
    ) -> None:
        self.snapshot = snapshot
        self.assumed_breach = tuple(assumed_breach)
        self.aws = aws_checks
        self.engine = AttackPathEngine(assumed_breach=self.assumed_breach)
        # A caller that already built this snapshot's graph (the dashboard) passes it in; building is slow.
        self.before_graph = before_graph if before_graph is not None else self.engine.build(snapshot)
        self.before_paths = self.engine.find_paths(self.before_graph)
        self._nodes = {n.id: n for n in self.before_graph.nodes}
        known, self.unresolved = replay_set.resolve(replay, snapshot)
        self.replay = known
        before = IamEvaluator(snapshot)
        self.applicable = [
            r for r in known if before.decide(r.principal, r.action, r.resource) == Decision.ALLOW
        ]

    # ---------- entry points ----------

    def run(self, data: Any) -> Verdict:
        return self.run_detailed(data).verdict

    def run_detailed(self, data: Any) -> Run:
        patch_id = (
            str(data.get("patch_id", "?")) if isinstance(data, Mapping) else getattr(data, "patch_id", "?")
        )
        target = (
            str(data.get("target_path", "?"))
            if isinstance(data, Mapping)
            else getattr(data, "target_path", "?")
        )
        try:
            patch = dsl.parse_patch(data)
        except (ValueError, ValidationError) as exc:
            return Run(self._stop(patch_id, target, f"the patch is not valid: {_first_error(exc)}"))
        path = next((p for p in self.before_paths if p.path_id == patch.target_path), None)
        if path is None:
            return Run(
                self._stop(
                    patch.patch_id, patch.target_path, f"no path {patch.target_path} in this snapshot"
                ),
                patch,
            )
        try:
            applied = apply_patch(self.snapshot, patch)
        except PatchError as exc:
            return Run(self._stop(patch.patch_id, patch.target_path, str(exc)), patch)

        after_graph = self.engine.build(applied.snapshot)
        after_paths = self.engine.find_paths(after_graph)
        warnings: list[str] = []
        checks = [
            _result("V0", "pass", f"{len(patch.ops)} operation(s) applied to a copy of the snapshot"),
            self._v1(path, after_paths, warnings),
            self._v2(after_paths, warnings),
            self._v3(applied.snapshot, warnings),
            self._v4(patch, path, warnings),
            self._v5(applied.changed),
            self._v6(patch, path, applied.changed),
        ]
        verdict = Verdict(
            patch_id=patch.patch_id,
            target_path=patch.target_path,
            checks=checks,
            warnings=[Untrusted(w) for w in warnings],
            replay_size=len(self.replay) + len(self.unresolved),
            replay_applicable=len(self.applicable),
        )
        return Run(verdict, patch, applied, after_graph, after_paths)

    # ---------- V0 ----------

    def _stop(self, patch_id: str, target: str, reason: str) -> Verdict:
        checks = [_result("V0", "fail", reason)] + [
            _result(cid, "skipped", "V0 failed, so this check did not run") for cid in CHECKS if cid != "V0"
        ]
        return Verdict(
            patch_id=patch_id,
            target_path=target,
            checks=checks,
            replay_size=len(self.replay) + len(self.unresolved),
            replay_applicable=len(self.applicable),
        )

    # ---------- V1 and V2 ----------

    def _v1(self, path: Path, after: Sequence[Path], warnings: list[str]) -> CheckResult:
        route = f"{path.entry} -> {path.target}"
        still = {p.path_id: p for p in after}
        others = [
            p.path_id
            for p in after
            if (p.entry, p.target) == (path.entry, path.target) and p.path_id != path.path_id
        ]
        if others:
            warnings.append(f"{route} is still reachable by {len(others)} other route(s): {_first(others)}")
        if path.path_id not in still:
            return _result("V1", "pass", f"path {path.path_id} ({route}) is gone", remaining_routes=others)
        left = still[path.path_id]
        if left.conditional and not path.conditional:
            warnings.append(f"path {path.path_id} now depends on a condition the evaluator cannot resolve")
            return _result("V1", "pass", f"path {path.path_id} is now only conditional", conditional=True)
        return _result("V1", "fail", f"path {path.path_id} ({route}) still exists after the patch")

    def _v2(self, after: Sequence[Path], warnings: list[str]) -> CheckResult:
        before_ids = {p.path_id for p in self.before_paths}
        new = [p for p in after if p.path_id not in before_ids]
        definite = [p for p in new if not p.conditional]
        for p in new:
            if p.conditional:
                warnings.append(f"new conditional path {p.path_id}: {p.entry} -> {p.target}")
        if definite:
            names = [f"{p.path_id} ({p.entry} -> {p.target})" for p in definite]
            return _result(
                "V2",
                "fail",
                f"the patch opens {len(definite)} new path(s): {_first(names)}",
                new=[p.path_id for p in definite],
            )
        return _result("V2", "pass", "no new path appears", conditional_new=[p.path_id for p in new])

    # ---------- V3 ----------

    def _v3(self, patched: Snapshot, warnings: list[str]) -> CheckResult:
        size = len(self.replay) + len(self.unresolved)
        if self.unresolved:
            warnings.append(
                f"{len(self.unresolved)} replay entries name a principal that is not in the snapshot"
            )
        if not self.applicable:
            return _result(
                "V3",
                "skipped",
                f"the replay set has no allowed action to check ({size} entries)",
                replay_size=size,
            )
        after = IamEvaluator(patched)
        broken = [
            r for r in self.applicable if after.decide(r.principal, r.action, r.resource) != Decision.ALLOW
        ]
        if broken:
            shown = [replay_set.describe(r) for r in broken]
            return _result(
                "V3",
                "fail",
                f"{len(broken)} of {len(self.applicable)} normal actions would be denied: {_first(shown)}",
                broken=replay_set.as_dicts(broken),
                replay_size=size,
            )
        return _result(
            "V3",
            "pass",
            f"all {len(self.applicable)} replayed actions are still allowed ({size} in the replay set)",
            replay_size=size,
        )

    # ---------- V4 ----------

    def _v4(self, patch: dsl.TypedPatch, path: Path, warnings: list[str]) -> CheckResult:
        scope = self._scope(path)
        outside = [
            f"{op.op} on {name}"
            for op in patch.ops
            for name in op.touches()
            if name.lower() not in scope and _tail(name).lower() not in scope
        ]
        warnings += self._shared_policies(patch)
        if outside:
            return _result(
                "V4",
                "fail",
                f"changes resources that are not on the path: {_first(outside)}",
                outside=outside,
            )
        return _result(
            "V4", "pass", "every operation touches only resources on the path or its direct policies"
        )

    def _scope(self, path: Path) -> set[str]:
        """Lower-case names, ids and ARNs of everything on the path and its direct policies."""
        seeds: set[str] = set()

        def add(value: Any) -> None:
            if isinstance(value, str) and value:
                seeds.add(value.lower())
                seeds.add(_tail(value).lower())
            elif isinstance(value, (list, tuple)):
                for item in value:
                    add(item)

        for edge in path.edges:
            for node_id in (edge.src, edge.dst):
                add(node_id.rsplit(":", 1)[-1])
                node = self._nodes.get(node_id)
                if node is not None:
                    for key in ("arn", "group_id", "instance_id", "principal"):
                        add(node.attrs.get(key))
            graph_edge = next((e for e in self.before_graph.edges if e.ref() == edge.ref()), edge)
            for key in ("api", "route", "instance", "group", "policy"):
                add(graph_edge.evidence.get(key))
            add(graph_edge.attrs.get("instances"))
            for perm in graph_edge.evidence.get("permissions") or []:
                add(perm.get("resource"))
            add((graph_edge.evidence.get("trust") or {}).get("resource"))
        seeds |= self._direct_policies(seeds)
        return self._with_aliases(seeds)

    def _direct_policies(self, scope: set[str]) -> set[str]:
        details = (self.snapshot.services.get("iam") or {}).get("authorization_details") or {}
        found: set[str] = set()
        groups = {g.get("GroupName"): g for g in details.get("GroupDetailList") or []}
        for list_key, name_key in (("UserDetailList", "UserName"), ("RoleDetailList", "RoleName")):
            for record in details.get(list_key) or []:
                if (
                    str(record.get(name_key)).lower() not in scope
                    and str(record.get("Arn")).lower() not in scope
                ):
                    continue
                owners = [record] + [groups[g] for g in record.get("GroupList") or [] if g in groups]
                for owner in owners:
                    for inline_key in ("UserPolicyList", "RolePolicyList", "GroupPolicyList"):
                        found |= {str(p.get("PolicyName")).lower() for p in owner.get(inline_key) or []}
                    for attached in owner.get("AttachedManagedPolicies") or []:
                        found |= {
                            str(attached.get("PolicyName")).lower(),
                            str(attached.get("PolicyArn")).lower(),
                        }
        return found

    def _with_aliases(self, scope: set[str]) -> set[str]:
        """Add the other name of anything in scope: a bucket's ARN for its name, an API's id for its name."""
        services = self.snapshot.services
        details = (services.get("iam") or {}).get("authorization_details") or {}
        pairs: list[tuple[Any, ...]] = []
        for list_key, name_key in (
            ("UserDetailList", "UserName"),
            ("RoleDetailList", "RoleName"),
            ("GroupDetailList", "GroupName"),
            ("Policies", "PolicyName"),
        ):
            pairs += [(r.get(name_key), r.get("Arn")) for r in details.get(list_key) or []]
        pairs += [(b.get("Name"), b.get("Arn")) for b in (services.get("s3") or {}).get("buckets") or []]
        pairs += [
            (f.get("FunctionName"), f.get("FunctionArn"))
            for f in (services.get("lambda") or {}).get("functions") or []
        ]
        pairs += [(k.get("KeyId"), k.get("Arn")) for k in (services.get("kms") or {}).get("keys") or []]
        pairs += [
            (g.get("GroupId"), g.get("GroupName"))
            for g in (services.get("ec2_vpc") or {}).get("security_groups") or []
        ]
        apigw = services.get("apigw") or {}
        pairs += [(a.get("ApiId"), a.get("Name")) for a in apigw.get("apis") or []]
        pairs += [(a.get("id"), a.get("name")) for a in apigw.get("rest_apis") or []]
        out = set(scope)
        for pair in pairs:
            names = {str(p).lower() for p in pair if p}
            if names & scope:
                out |= names | {_tail(str(p)).lower() for p in pair if p}
        return out

    def _shared_policies(self, patch: dsl.TypedPatch) -> list[str]:
        """Warn when an edited managed policy is attached to more than the path's own principal."""
        details = (self.snapshot.services.get("iam") or {}).get("authorization_details") or {}
        warnings: list[str] = []
        for op in patch.ops:
            if not isinstance(op, (dsl.IamPolicyRemoveStatement, dsl.IamPolicyRestrictResource)):
                continue
            holders = [
                r.get("UserName") or r.get("RoleName") or r.get("GroupName")
                for key in ("UserDetailList", "RoleDetailList", "GroupDetailList")
                for r in details.get(key) or []
                if any(
                    op.policy in (a.get("PolicyName"), a.get("PolicyArn"))
                    for a in r.get("AttachedManagedPolicies") or []
                )
            ]
            others = [h for h in holders if h and h != _tail(op.principal)]
            if others:
                warnings.append(
                    f"managed policy {op.policy} is also attached to {_first([str(o) for o in others])}"
                )
        return warnings

    # ---------- V5 and V6 ----------

    def _v5(self, changed: Sequence[ChangedDocument]) -> CheckResult:
        if not changed:
            return _result("V5", "pass", "the patch writes no policy document, so there is nothing to lint")
        if self.aws is None:
            return _result(
                "V5", "skipped", f"{len(changed)} policy document(s) to lint, and no AWS checks to lint them"
            )
        issues = [(c, issue) for c in changed for issue in self.aws.validate_policy(c.document, c.kind)]
        blocking = [(c, i) for c, i in issues if i.blocking]
        if blocking:
            shown = [f"{i.finding_type} {i.code} in {c.label}" for c, i in blocking]
            return _result("V5", "fail", f"policy validation: {_first(shown)}", issues=len(issues))
        return _result(
            "V5",
            "pass",
            f"{len(changed)} policy document(s) have no error or security warning",
            issues=len(issues),
        )

    def _v6(self, patch: dsl.TypedPatch, path: Path, changed: Sequence[ChangedDocument]) -> CheckResult:
        """AWS's second opinion on the policy documents the patch wrote.

        Three questions, all about IAM and resource policies:

        * does the written document grant anything the old one did not (`CheckNoNewAccess`)?
        * does the simulator still allow what the path's edge needs?
        * does `CheckAccessNotGranted` still find that the document grants it?

        For a network fix (a security group rule) AWS offers nothing here: Reachability Analyzer is not
        available (docs/aws-account-notes.md). Such an operation adds a note, never a pass, so a patch that
        only changes the network has V6 `skipped`, and the live re-attack (experiment E6) is its evidence.
        """
        if self.aws is None:
            return _result("V6", "skipped", "no AWS checks available offline")
        notes: list[str] = []
        failures: list[str] = []
        checked = 0
        for doc in changed:
            if doc.before is None:
                continue
            checked += 1
            if not self.aws.check_no_new_access(doc.before, doc.document, doc.kind):
                failures.append(f"Access Analyzer finds new access in the {doc.label}")
        for doc in (c for c in changed if c.kind == "identity" and c.principal):
            for edge, requests in self._key_requests(path, doc.principal or ""):
                checked += 1
                if not any(self.aws.simulate([doc.document], a, r) != Decision.ALLOW for a, r in requests):
                    failures.append(f"the simulator still allows what {edge} needs")
                if not any(
                    self.aws.check_access_not_granted(doc.document, [a], "identity", [r]) for a, r in requests
                ):
                    failures.append(
                        f"Access Analyzer still finds that the {doc.label} grants what {edge} needs"
                    )
        if any(isinstance(op, dsl.SgRevokeIngress) for op in patch.ops):
            notes.append(
                "AWS has no second opinion on the network change (Reachability Analyzer is not available on "
                "this plan); the live re-attack is the evidence"
            )
        if failures:
            return _result("V6", "fail", _first(failures))
        if checked:
            return _result("V6", "pass", "; ".join([f"AWS agrees on {checked} check(s)", *notes]))
        return _result(
            "V6", "skipped", "; ".join(notes) or "no IAM or resource policy change for AWS to second-guess"
        )

    def _key_requests(self, path: Path, principal: str) -> list[tuple[str, list[tuple[str, str]]]]:
        """For path edges that start at this principal: the (action, resource) pairs each edge needs."""
        found: list[tuple[str, list[tuple[str, str]]]] = []
        for edge in path.edges:
            if _tail(edge.src.rsplit(":", 1)[-1]).lower() != _tail(principal).lower():
                continue
            graph_edge = next((e for e in self.before_graph.edges if e.ref() == edge.ref()), edge)
            requests: list[tuple[str, str]] = []
            if edge.type == "can-become":
                requests = [
                    (p["action"], p["resource"])
                    for p in graph_edge.evidence.get("permissions") or []
                    if "action" in p
                ]
            elif edge.type == "can-access":
                node = self._nodes.get(edge.dst)
                arn = str(node.attrs.get("arn")) if node is not None else ""
                resource = f"{arn}/*" if node is not None and node.attrs.get("kind") == "bucket" else arn
                requests = [(a, resource) for a in graph_edge.attrs.get("actions") or []]
            if requests:
                found.append((f"{edge.src} -> {edge.dst}", requests))
        return found


def _result(check_id: str, status: CheckStatus, reason: str, **details: Any) -> CheckResult:
    return CheckResult(id=check_id, name=CHECKS[check_id], status=status, reason=reason, details=details)  # type: ignore[arg-type]


def _first_error(exc: Exception) -> str:
    if isinstance(exc, ValidationError):
        first = exc.errors()[0]
        where = ".".join(str(p) for p in first["loc"])
        return f"{where}: {first['msg']}"[:300]
    return str(exc)[:300]
