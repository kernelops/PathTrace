"""Privilege-escalation rules E1 to E8 (plan section 9.3) as derived `can-become` edges.

Each rule checks both sides of the technique: what the actor may do, and what the target allows. A rule
that only checked the actor's side would fire on decoy D6 (PassRole to a role that only EC2 can assume).

    E1  iam:CreatePolicyVersion on a policy the actor holds   -> the actor as an admin ("admin:<actor>")
    E2  Attach*Policy / Put*Policy on self or a role it can assume -> that principal, as an admin
    E3  iam:PassRole + lambda:CreateFunction + lambda:InvokeFunction; the role trusts Lambda -> the role
    E4  iam:PassRole + ec2:RunInstances; the role trusts EC2 and has an instance profile -> the role
    E5  iam:UpdateAssumeRolePolicy on a role                   -> the role
    E6  iam:CreateAccessKey / CreateLoginProfile / UpdateLoginProfile on another user -> that user
    E7  lambda:UpdateFunctionCode on a function with an execution role -> the role
    E8  ssm:SendCommand or ssm:StartSession on an instance with an instance profile -> the instance's role

"Admin" means the principal's own identity policies allow everything. The permissions boundary and any
explicit deny still apply, so the lab's containment boundary is respected.
"""

from dataclasses import dataclass, field
from typing import Any

from pathtrace.graph.judge import NO, Answer, combine
from pathtrace.graph.world import Principal, World

ADMIN_PREFIX = "admin:"
# AWS denies these on a project account created from the new sign-up (docs/aws-account-notes.md), whatever the
# identity policy says. The evaluator does not model organisation policies, so the edge is still derived and
# its evidence says that AWS blocks it there.
BLOCKED_ON_PROJECT_ACCOUNTS = frozenset({"iam:CreateLoginProfile", "iam:UpdateLoginProfile"})


@dataclass
class Derived:
    """One escalation edge, before it becomes an `Edge`."""

    src: str  # graph node id of the actor
    dst: str  # graph node id of what it becomes
    technique: str
    answer: Answer
    evidence: dict[str, Any] = field(default_factory=dict)
    admin_of: Principal | None = None  # set when `dst` is an "admin:<principal>" node


def _arn(world: World, service: str, resource: str) -> str:
    return f"arn:aws:{service}:{world.region}:{world.account}:{resource}"


def _perm(action: str, resource: str, answer: Answer) -> dict[str, Any]:
    return {
        "action": action,
        "resource": resource,
        "decision": answer.decision.value,
        "reasons": list(answer.reasons),
    }


def e1_create_policy_version(world: World, actor: Principal) -> list[Derived]:
    model = world.judge.model
    if model is None or world.judge.is_full_admin(actor.arn):  # an admin gains nothing
        return []
    found = []
    for name, arn in model.attached_policies(actor.arn):
        if arn not in world.policies:  # AWS-managed policies cannot be edited
            continue
        answer = world.judge.ask(actor.arn, "iam:CreatePolicyVersion", arn)
        if answer.possible:
            found.append(
                Derived(
                    actor.node,
                    ADMIN_PREFIX + actor.node,
                    "E1",
                    answer,
                    {"policy": name, "permissions": [_perm("iam:CreatePolicyVersion", arn, answer)]},
                    admin_of=actor,
                )
            )
    return found


def e2_attach_policy(world: World, actor: Principal) -> list[Derived]:
    targets = [actor] + [
        world.by_arn[a] for a in sorted(world.assume.get(actor.arn, ())) if a in world.by_arn
    ]
    found = []
    for target in targets:
        if world.judge.is_full_admin(target.arn):  # already an admin: attaching a policy gains nothing
            continue
        actions = (
            ("iam:AttachUserPolicy", "iam:PutUserPolicy")
            if target.kind == "user"
            else ("iam:AttachRolePolicy", "iam:PutRolePolicy")
        )
        answers = [(a, world.judge.ask(actor.arn, a, target.arn)) for a in actions]
        usable = [(a, ans) for a, ans in answers if ans.possible]
        if usable:
            action, answer = usable[0]
            found.append(
                Derived(
                    actor.node,
                    ADMIN_PREFIX + target.node,
                    "E2",
                    answer,
                    {"target": target.node, "permissions": [_perm(a, target.arn, ans) for a, ans in usable]},
                    admin_of=target,
                )
            )
    return found


def e3_passrole_lambda(world: World, actor: Principal) -> list[Derived]:
    fn = _arn(world, "lambda", "function:pt-probe")
    # The function does not exist yet, so no resource policy can apply to it.
    create = world.judge.ask(actor.arn, "lambda:CreateFunction", fn, identity_only=True)
    invoke = world.judge.ask(actor.arn, "lambda:InvokeFunction", fn, identity_only=True)
    if not (create.possible and invoke.possible):
        return []
    found = []
    for role in world.roles:
        if role.arn == actor.arn:
            continue
        passrole = world.judge.ask(actor.arn, "iam:PassRole", role.arn)
        trust = world.judge.ask("lambda.amazonaws.com", "sts:AssumeRole", role.arn)  # the other side
        both = combine(create, invoke, passrole, trust)
        if both.possible:
            found.append(
                Derived(
                    actor.node,
                    role.node,
                    "E3",
                    both,
                    {
                        "permissions": [
                            _perm("lambda:CreateFunction", fn, create),
                            _perm("lambda:InvokeFunction", fn, invoke),
                            _perm("iam:PassRole", role.arn, passrole),
                        ],
                        "trust": _perm("sts:AssumeRole by lambda.amazonaws.com", role.arn, trust),
                    },
                )
            )
    return found


def e4_passrole_ec2(world: World, actor: Principal) -> list[Derived]:
    instance = _arn(world, "ec2", "instance/i-probe")
    run = world.judge.ask(actor.arn, "ec2:RunInstances", instance, identity_only=True)
    if not run.possible:
        return []
    found = []
    for role in world.roles:
        if role.arn == actor.arn or not role.record.get("InstanceProfileList"):
            continue  # EC2 can only use a role through an instance profile
        passrole = world.judge.ask(actor.arn, "iam:PassRole", role.arn)
        trust = world.judge.ask("ec2.amazonaws.com", "sts:AssumeRole", role.arn)
        both = combine(run, passrole, trust)
        if both.possible:
            found.append(
                Derived(
                    actor.node,
                    role.node,
                    "E4",
                    both,
                    {
                        "permissions": [
                            _perm("ec2:RunInstances", instance, run),
                            _perm("iam:PassRole", role.arn, passrole),
                        ],
                        "trust": _perm("sts:AssumeRole by ec2.amazonaws.com", role.arn, trust),
                    },
                )
            )
    return found


def e5_update_trust(world: World, actor: Principal) -> list[Derived]:
    found = []
    for role in world.roles:
        if role.arn == actor.arn:
            continue
        answer = world.judge.ask(actor.arn, "iam:UpdateAssumeRolePolicy", role.arn)
        if answer.possible:
            found.append(
                Derived(
                    actor.node,
                    role.node,
                    "E5",
                    answer,
                    {"permissions": [_perm("iam:UpdateAssumeRolePolicy", role.arn, answer)]},
                )
            )
    return found


def e6_take_over_user(world: World, actor: Principal) -> list[Derived]:
    found = []
    for user in world.users:
        if user.arn == actor.arn:
            continue
        answers = [
            (a, world.judge.ask(actor.arn, a, user.arn))
            for a in ("iam:CreateAccessKey", "iam:CreateLoginProfile", "iam:UpdateLoginProfile")
        ]
        usable = [(a, ans) for a, ans in answers if ans.possible]
        if usable:
            evidence: dict[str, Any] = {"permissions": [_perm(a, user.arn, ans) for a, ans in usable]}
            blocked = [a for a, _ in usable if a in BLOCKED_ON_PROJECT_ACCOUNTS]
            if blocked:
                evidence["blocked_on_project_accounts"] = blocked
            if len(blocked) == len(usable):
                evidence["note"] = (
                    "AWS denies login profiles on a project account created from the new sign-up, so this "
                    "takeover only works on an account that allows them"
                )
            found.append(Derived(actor.node, user.node, "E6", usable[0][1], evidence))
    return found


def e7_update_function_code(world: World, actor: Principal) -> list[Derived]:
    found = []
    for fn in world.functions:
        role = world.by_arn.get(fn.role_arn or "")
        if role is None or role.arn == actor.arn:
            continue
        answer = world.judge.ask(actor.arn, "lambda:UpdateFunctionCode", fn.arn)
        if answer.possible:
            found.append(
                Derived(
                    actor.node,
                    role.node,
                    "E7",
                    answer,
                    {
                        "function": fn.name,
                        "permissions": [_perm("lambda:UpdateFunctionCode", fn.arn, answer)],
                    },
                )
            )
    return found


def e8_run_on_instance(world: World, actor: Principal) -> list[Derived]:
    found = []
    for instance in world.instances:
        role = world.by_arn.get(instance.role_arn or "")
        if role is None or role.arn == actor.arn:
            continue
        answers = [
            (a, world.judge.ask(actor.arn, a, instance.arn)) for a in ("ssm:SendCommand", "ssm:StartSession")
        ]
        usable = [(a, ans) for a, ans in answers if ans.possible]
        if usable:
            found.append(
                Derived(
                    actor.node,
                    role.node,
                    "E8",
                    usable[0][1],
                    {
                        "instance": instance.node,
                        "permissions": [_perm(a, instance.arn, ans) for a, ans in usable],
                    },
                )
            )
    return found


RULES = (
    e1_create_policy_version,
    e2_attach_policy,
    e3_passrole_lambda,
    e4_passrole_ec2,
    e5_update_trust,
    e6_take_over_user,
    e7_update_function_code,
    e8_run_on_instance,
)


def derive_escalations(world: World) -> list[Derived]:
    """Every escalation edge in the account, actors in a stable order."""
    found: list[Derived] = []
    for actor in sorted(world.principals, key=lambda p: p.node):
        for rule in RULES:
            found += [d for d in rule(world, actor) if d.answer is not NO and d.src != d.dst]
    return found
