"""Patch: a proposed fix in a small typed language. Produced by patch and agent (S7, S8), applied by N7.

The 14 typed operations belong to phase S7 (`pathtrace.patch.dsl`). Until that format is frozen
(handoff H9), `ops` holds loosely typed operations. S7 narrows them by subclassing:

    class TypedPatch(Patch):
        ops: list[Op] = Field(min_length=1, max_length=5)   # Op = discriminated union of the 14
"""

from typing import Literal

from pydantic import ConfigDict, Field

from pathtrace.schemas.common import Contract
from pathtrace.schemas.untrusted import Untrusted


class PatchOp(Contract):
    """One operation. `op` names it, for example "sg.revoke_ingress"; the other fields are its parameters."""

    model_config = ConfigDict(extra="allow")

    op: str = Field(pattern=r"^[a-z0-9_]+(\.[a-z0-9_]+)+$")


class Patch(Contract):
    patch_id: str
    target_path: str  # Path.path_id this patch is meant to break
    ops: list[PatchOp] = Field(min_length=1, max_length=5)
    # Written by an LLM that has read hostile text, so typed Untrusted. The verifier never reads it.
    rationale: Untrusted = Field(max_length=1200)
    generator: Literal["baseline", "agent"]
