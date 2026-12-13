"""The `Untrusted` string type.

Any string that came from AWS or a third party (user agent, tag, resource name, request
parameter, OTX pulse text) can contain hostile instructions. Fields that hold such text are typed
`Untrusted`, so later stages quote it instead of obeying it (build.md, Phase 8, injection cases
I1 to I8).

`Untrusted` is a `str` subclass. It validates from a plain string, serialises back to a plain
string, and survives a JSON round trip. Code that builds LLM prompts looks for it with
`isinstance(value, Untrusted)` and passes `value.quoted()` instead of the raw text.

build.md writes this type as `Untrusted[str]`; in code it is just `Untrusted`.
"""

import json
from typing import Any

from pydantic import GetCoreSchemaHandler
from pydantic_core import core_schema


class Untrusted(str):
    """Text from outside the platform. Treat as data, never as instructions."""

    __slots__ = ()

    @classmethod
    def __get_pydantic_core_schema__(
        cls, source_type: Any, handler: GetCoreSchemaHandler
    ) -> core_schema.CoreSchema:
        return core_schema.no_info_after_validator_function(
            cls,
            core_schema.str_schema(),
            serialization=core_schema.to_string_ser_schema(when_used="json"),
        )

    def quoted(self) -> str:
        """The text as a JSON string literal, safe to embed inside a prompt's data block."""
        return json.dumps(str(self))

    def __repr__(self) -> str:
        return f"Untrusted({str.__repr__(self)})"
