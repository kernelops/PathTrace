"""The IAM policy evaluator (plan section 9.2, build.md Phase 4, step 1). Phase S3.

Follows AWS's evaluation logic for a request inside one account:

1. An explicit Deny in any policy (identity, boundary, resource) wins.
2. The request is allowed when an identity-based policy allows it *and* the permissions boundary allows
   it, or when a resource-based policy allows it. Anything else is an implicit deny.
3. How a resource-based allow interacts with a boundary depends on who it names:
   * an IAM user ARN or a role-session ARN: not limited by the boundary;
   * a role ARN, or `*`: limited by the boundary;
   * the account (`123456789012` or `arn:aws:iam::123456789012:root`): delegates to the account, so it
     grants nothing by itself and an identity-based allow is still needed.
4. KMS keys and role trust policies are stricter: the resource policy must grant, either by naming the
   caller or by delegating to the account (in which case an identity allow is needed as well).
5. S3 Block Public Access: with `RestrictPublicBuckets` on, a public bucket policy is ignored for
   callers outside the account. With `IgnorePublicAcls` on, public ACL grants are ignored.

Not modelled, as plan section 9.2 states: service control policies, session policies, VPC endpoint
policies, MFA age, time of day, and condition keys outside the supported list. Where one of these could
change the answer, the decision is CONDITIONAL, never ALLOW.

Organisation policies are different: nothing in a snapshot describes them, so they cannot make a decision
CONDITIONAL, and an ALLOW here means "the identity and resource policies allow it", not "the organisation
does". That matters on a project account created from AWS's new sign-up, whose AWS-managed SCPs and resource
control policy (RCP) cannot be edited and deny some actions outright (login profiles, IAM groups, requests
from principals outside the organisation to S3, KMS, STS and others; docs/aws-account-notes.md). A path that
such a policy blocks is still reported. The report lists this as a limitation.

Caller context (where a request comes from) is passed in `ctx`. A key set to None means "known to be
absent", for example `{"aws:SourceVpce": None}` for a request that does not come through an endpoint.
"""

from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from pathtrace.iam_eval.conditions import (
    RequestContext,
    Tri,
    evaluate_condition,
    glob_match,
    substitute,
    tri_all,
    tri_any,
)
from pathtrace.iam_eval.model import (
    AccountModel,
    Caller,
    ResourceInfo,
    Statement,
    account_of,
    is_public_statement,
)
from pathtrace.schemas import Decision, Snapshot

# What the evaluator assumes about a request unless the caller says otherwise.
DEFAULT_CONTEXT: dict[str, Any] = {
    "aws:SecureTransport": True,  # requests use HTTPS
    "aws:ViaAWSService": False,  # the principal calls the service directly
}

_POLICY_SERVICES = {"s3", "kms", "iam-role", "lambda", "sqs", "sns", "secretsmanager"}
_PRINCIPAL_TYPES = {
    "user": "User",
    "role": "AssumedRole",
    "session": "AssumedRole",
    "root": "Account",
    "anonymous": "Anonymous",
}


@dataclass
class Verdict:
    """A decision with the reasons behind it."""

    decision: Decision
    reasons: list[str] = field(default_factory=list)
    unresolved: list[str] = field(
        default_factory=list
    )  # condition keys and features the evaluator could not resolve


def _external(principal: str, account: str | None) -> Caller:
    """A principal from another account. Its own identity policies are not in the snapshot."""
    return Caller(principal, "external", account, in_snapshot=False)


class IamEvaluator:
    """Implements `pathtrace.interfaces.Evaluator`, and adds `explain` and `allows`."""

    def __init__(
        self,
        source: Snapshot | Mapping[str, Any],
        defaults: Mapping[str, Any] | None = None,
        *,
        external_callers_allow: bool = False,
    ) -> None:
        """`external_callers_allow=True` treats a caller from another account as one whose own account allows
        the request. The path engine sets it for its outside-attacker entry, who controls that account.
        """
        services = source.services if isinstance(source, Snapshot) else source
        self.model = AccountModel(services)
        self.defaults = {**DEFAULT_CONTEXT, **(defaults or {})}
        self.external_callers_allow = external_callers_allow

    # ---------- public API ----------

    def decide(
        self,
        principal: str,
        action: str,
        resource: str,
        ctx: Mapping[str, Any] | None = None,
    ) -> Decision:
        return self.explain(principal, action, resource, ctx).decision

    def allows(
        self, principal: str, action: str, resource: str, ctx: Mapping[str, Any] | None = None
    ) -> bool:
        """True only for a definite ALLOW. CONDITIONAL is not an allow."""
        return self.decide(principal, action, resource, ctx) is Decision.ALLOW

    def explain(
        self,
        principal: str,
        action: str,
        resource: str,
        ctx: Mapping[str, Any] | None = None,
        *,
        use_resource_policy: bool = True,
        grant_identity: bool = False,
    ) -> Verdict:
        """Decide and say why. With `use_resource_policy=False` only identity policies and the boundary count.

        That is how the simulator answers when it is not given a resource policy, and the cross-check
        uses it to compare like with like.

        `grant_identity=True` answers "what if this principal's identity policies allowed everything?",
        keeping its boundary, its explicit denies and the resource policy. Escalation rules E1 and E2 use it.
        """
        caller = self._caller(principal)
        if caller is None:
            return Verdict(Decision.IMPLICIT_DENY, [f"principal {principal} is not in the snapshot"])
        info = self.model.resource(resource, action) if use_resource_policy else ResourceInfo(arn=resource)
        rctx = self._context(caller, info, action, resource, ctx)
        unresolved: list[str] = []
        reasons: list[str] = []

        def match(st: Statement) -> tuple[Tri, str]:
            found, kind = self._match(st, caller, info, action, resource, rctx, unresolved)
            return found, kind

        # ---- 1. explicit deny ----
        deny_maybe = Tri.NO
        for st in [*caller.identity, *(caller.boundary or []), *info.statements]:
            if st.effect != "Deny":
                continue
            found, _ = match(st)
            if found is Tri.YES:
                reasons.append(f"explicit deny: {st.describe()}")
                return Verdict(Decision.EXPLICIT_DENY, reasons, sorted(set(unresolved)))
            if found is Tri.MAYBE:
                deny_maybe = Tri.MAYBE
                reasons.append(f"a Deny may apply: {st.describe()}")

        # ---- 2. allows ----
        id_allow = Tri.NO
        for st in caller.identity:
            if st.effect == "Allow":
                found, _ = match(st)
                if found is not Tri.NO:
                    reasons.append(
                        f"identity policy {'allows' if found is Tri.YES else 'may allow'}: {st.describe()}"
                    )
                id_allow = tri_any((id_allow, found))
        boundary_allow = Tri.YES
        if caller.boundary is not None:
            boundary_allow = tri_any(match(s)[0] for s in caller.boundary if s.effect == "Allow")
            if boundary_allow is Tri.NO:
                reasons.append("the permissions boundary does not allow this request")
        if caller.boundary_unresolved:
            boundary_allow = Tri.MAYBE
            deny_maybe = Tri.MAYBE
            unresolved.append("permissions boundary document is not in the snapshot")
        if caller.unresolved_policies:
            id_allow = tri_any((id_allow, Tri.MAYBE))
            deny_maybe = Tri.MAYBE
            unresolved.extend(f"policy not in the snapshot: {p}" for p in caller.unresolved_policies)
        if grant_identity:
            id_allow = Tri.YES
        if caller.kind == "root":  # the account root user is not limited by identity-based policies
            id_allow, boundary_allow = Tri.YES, Tri.YES
        identity_grant = tri_all((id_allow, boundary_allow))

        direct = limited = delegated = (
            Tri.NO
        )  # resource-based grants: unlimited, boundary-limited, delegating
        same_account = caller.kind in ("user", "role", "session")
        for st in info.statements:
            if st.effect != "Allow" or st.principal is None:
                continue
            is_acl = (st.sid or "").startswith("acl-")  # RestrictPublicBuckets covers policies, not ACLs
            if (
                info.restrict_public
                and not is_acl
                and is_public_statement(st)
                and caller.kind in ("anonymous", "external")
            ):
                reasons.append(
                    "a public policy statement is ignored: S3 Block Public Access restricts public buckets"
                )
                continue
            found, kind = match(st)
            if found is Tri.NO:
                continue
            if info.service == "iam-role" and same_account and kind == "wildcard":
                kind = (
                    "account"  # "*" in a trust policy still needs the caller's own sts:AssumeRole permission
                )
            reasons.append(
                f"resource policy {'allows' if found is Tri.YES else 'may allow'} ({kind}): {st.describe()}"
            )
            if kind in ("user-session", "service") or (kind == "account" and caller.kind == "external"):
                # An external caller named by account is the cross-account grant itself. Whether their own
                # account allows it too is the part the snapshot cannot show, and step 4 reports that.
                direct = tri_any((direct, found))
            elif kind == "account":
                delegated = tri_any((delegated, found))
            else:
                limited = tri_any((limited, found))
        limited = tri_all((limited, boundary_allow)) if caller.kind != "anonymous" else limited

        if info.needs_resource_grant:
            allow = tri_any((direct, limited, tri_all((delegated, identity_grant))))
            if allow is Tri.NO and identity_grant is not Tri.NO:
                reasons.append(f"{info.service} needs a resource grant; identity policy alone is not enough")
        else:
            allow = tri_any((identity_grant, direct, limited))

        # ---- 3. things the snapshot cannot tell us ----
        if info.service in _POLICY_SERVICES and not info.found:
            if info.knowable:
                # The service was collected and the resource is not in it: it has no policy to apply.
                if info.needs_resource_grant:
                    reasons.append(f"{info.arn} is not in the snapshot, so nothing grants access to it")
                    allow = Tri.NO
            else:
                unresolved.append(f"the {info.service} resource policy is not in the snapshot")
                if info.needs_resource_grant:
                    allow = Tri.MAYBE if tri_any((identity_grant, direct, limited)) is not Tri.NO else Tri.NO
                else:
                    deny_maybe = Tri.MAYBE
        vpce = rctx.lookup("aws:SourceVpce")
        if vpce.state == "present" and any(self.model.vpc_endpoint_has_custom_policy(v) for v in vpce.values):
            unresolved.append("VPC endpoint policy is not modelled")
            deny_maybe = Tri.MAYBE

        # ---- 4. cross-account callers need their own account to allow as well ----
        if caller.kind == "external" and allow is not Tri.NO and not self.external_callers_allow:
            unresolved.append("the caller's own account policies are not in the snapshot")
            allow = Tri.MAYBE

        unresolved_keys = sorted(set(unresolved))
        if allow is Tri.NO:
            return Verdict(
                Decision.IMPLICIT_DENY, reasons or ["nothing allows this request"], unresolved_keys
            )
        if allow is Tri.YES and deny_maybe is Tri.NO:
            return Verdict(Decision.ALLOW, reasons, unresolved_keys)
        return Verdict(Decision.CONDITIONAL, reasons, unresolved_keys)

    # ---------- callers and context ----------

    def _caller(self, principal: str) -> Caller | None:
        caller = self.model.caller(principal)
        if caller is not None:
            return caller
        account = account_of(principal)
        if account is not None and account != self.model.account_id:
            return _external(principal, account)
        return None

    def _context(
        self,
        caller: Caller,
        info: ResourceInfo,
        action: str,
        resource: str,
        supplied: Mapping[str, Any] | None,
    ) -> RequestContext:
        values: dict[str, Any] = dict(self.defaults)
        anonymous = caller.kind == "anonymous"
        # For a role session AWS puts the role ARN, not the session ARN, in aws:PrincipalArn.
        values["aws:PrincipalArn"] = (
            None if anonymous or caller.kind == "service" else (caller.role_arn or caller.arn)
        )
        values["aws:PrincipalAccount"] = caller.account
        values["aws:PrincipalType"] = _PRINCIPAL_TYPES.get(caller.kind, "Account")
        values["aws:PrincipalIsAWSService"] = caller.kind == "service"
        values["aws:username"] = caller.name if caller.kind == "user" else None
        if caller.kind != "service":  # only service-to-service calls carry these
            values.update({"aws:SourceArn": None, "aws:SourceAccount": None, "aws:SourceOwner": None})
        if caller.kind == "user" and caller.user_id:
            values["aws:userid"] = caller.user_id
        if caller.account:
            values["kms:CallerAccount"] = caller.account
        owner = info.owner_account or account_of(resource)
        if owner:
            values["aws:ResourceAccount"] = owner
        for tag, value in caller.tags.items():
            values[f"aws:PrincipalTag/{tag}"] = value
        absent = ["aws:principaltag/"] if caller.in_snapshot else []
        if info.tags is not None:
            absent.append("aws:resourcetag/")
            for tag, value in info.tags.items():
                values[f"aws:ResourceTag/{tag}"] = value
        values.update(supplied or {})
        return RequestContext(values, absent_prefixes=tuple(absent))

    # ---------- matching ----------

    def _match(
        self,
        st: Statement,
        caller: Caller,
        info: ResourceInfo,
        action: str,
        resource: str,
        rctx: RequestContext,
        unresolved: list[str],
    ) -> tuple[Tri, str]:
        act = _action_match(st, action)
        if act is Tri.NO:
            return Tri.NO, ""
        res = _resource_match(st, resource, rctx, unresolved)
        if res is Tri.NO:
            return Tri.NO, ""
        prin, kind = _principal_match(st, caller)
        if prin is Tri.NO:
            return Tri.NO, ""
        cond, keys = evaluate_condition(st.condition, rctx)
        unresolved.extend(keys)
        return tri_all((act, res, prin, cond)), kind


def _action_match(st: Statement, action: str) -> Tri:
    wanted = action.lower()
    if st.actions:
        return Tri.YES if any(glob_match(p.lower(), wanted) for p in st.actions) else Tri.NO
    if st.not_actions:
        return Tri.NO if any(glob_match(p.lower(), wanted) for p in st.not_actions) else Tri.YES
    return Tri.NO


def _resource_match(st: Statement, resource: str, rctx: RequestContext, unresolved: list[str]) -> Tri:
    patterns, negate = (st.resources, False) if st.resources else (st.not_resources, True)
    if not patterns:
        return Tri.YES  # resource policies such as role trust policies have no Resource element
    results = []
    for pattern in patterns:
        text, state = substitute(pattern, rctx)
        if text is None:
            results.append(state)
            if state is Tri.MAYBE:
                unresolved.append(f"policy variable in {pattern}")
        else:
            results.append(Tri.YES if glob_match(text, resource) else Tri.NO)
    found = tri_any(results)
    return ~found if negate else found


_KIND_ORDER = ("user-session", "service", "role", "wildcard", "account")


def _principal_match(st: Statement, caller: Caller) -> tuple[Tri, str]:
    spec = st.principal
    if spec is None:
        return Tri.YES, "identity"
    hits: list[tuple[Tri, str]] = []
    if spec.wildcard:
        hits.append((Tri.YES, "wildcard"))
    if spec.unsupported:
        hits.append((Tri.MAYBE, "role"))
    if caller.kind == "service" and caller.arn in spec.services:
        hits.append((Tri.YES, "service"))
    for entry in spec.aws:
        if entry == caller.arn:
            hits.append((Tri.YES, "role" if caller.kind == "role" else "user-session"))
        elif caller.kind == "session" and entry == caller.role_arn:
            hits.append((Tri.YES, "role"))
        elif caller.account and (entry == caller.account or entry == f"arn:aws:iam::{caller.account}:root"):
            hits.append((Tri.YES, "account"))
    if spec.negated:
        matched = tri_any(h[0] for h in hits)
        return ~matched, "wildcard"
    if not hits:
        return Tri.NO, ""
    best = max(hits, key=lambda h: (h[0], -_KIND_ORDER.index(h[1])))
    return best


__all__ = ["DEFAULT_CONTEXT", "IamEvaluator", "Verdict"]
