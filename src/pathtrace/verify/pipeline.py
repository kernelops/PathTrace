"""Propose, verify, keep the first patch that passes (phase S7; build.md Phase 8 steps 3 and 5).

The baseline generator offers candidates cheapest first. Each goes through the verifier. A rejected candidate
is not an error: it shows why a cheap cut was not safe (it broke normal use, or the path survived another
way), and the next candidate is tried. The attempts are kept, so a report can say what was tried and why it
failed.
"""

from collections.abc import Iterable
from dataclasses import dataclass, field

from pathtrace.patch.baseline import BaselineGenerator
from pathtrace.schemas import Path
from pathtrace.verify.checks import Run, Verifier


@dataclass
class Remediation:
    path: Path
    attempts: list[Run] = field(default_factory=list)

    @property
    def chosen(self) -> Run | None:
        return next((r for r in self.attempts if r.verdict.passed), None)

    @property
    def verified(self) -> bool:
        return self.chosen is not None


def remediate(
    verifier: Verifier, generator: BaselineGenerator, path: Path, *, stop_at_first: bool = True
) -> Remediation:
    """Verify the generator's candidates for one path, stopping at the first that passes."""
    result = Remediation(path)
    for patch in generator.candidates(path):
        run = verifier.run_detailed(patch)
        result.attempts.append(run)
        if run.verdict.passed and stop_at_first:
            break
    return result


def remediate_all(
    verifier: Verifier, generator: BaselineGenerator, paths: Iterable[Path]
) -> list[Remediation]:
    return [remediate(verifier, generator, p) for p in paths]
