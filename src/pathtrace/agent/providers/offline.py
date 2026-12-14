"""An offline stand-in for a model (phase S8). It is not an LLM.

`OfflineProvider` answers the agent's two questions the way a careful, well-behaved model would, with no
network and no randomness:

* **Investigate.** It reads the events for the target, then the alerts, then every node on the path except the
  entry, then finishes. That is the order that shows the agent the most account text, which is what the
  injection harness needs.
* **Propose.** It returns the min-cut baseline's candidate for the attempt number: the cheapest cut first, the
  next one after the verifier rejects it.

It exists so that the agent's loop, its prompts, its retries and the injection harness can run in CI and in a
demo without a model, and so that experiment E7 has a control that behaves like the baseline. Results from it
say nothing about how a real model behaves. It never reads the account text it is shown; a test model that
does (and obeys) is in `tests/injection/`.
"""

import json
import re
from collections.abc import Mapping, Sequence
from typing import Any

from pathtrace.agent.providers.base import ProviderError, Usage
from pathtrace.patch.baseline import BaselineGenerator
from pathtrace.verify.checks import Verifier

_PATH = re.compile(r"attack path (path-[0-9a-f]+)")
_ATTEMPT = re.compile(r"attempt (\d+) of")


class OfflineProvider:
    def __init__(self, verifier: Verifier) -> None:
        self.verifier = verifier
        self.generator = BaselineGenerator(verifier.snapshot, verifier.before_graph, verifier.replay)
        self.last_usage: Usage | None = None

    def complete(self, messages: Sequence[Mapping[str, str]], schema: Mapping[str, Any]) -> dict[str, Any]:
        text = messages[-1]["content"]
        found = _PATH.search(text)
        path = next((p for p in self.verifier.before_paths if found and p.path_id == found.group(1)), None)
        if path is None:
            raise ProviderError("the offline provider does not know this path")
        if schema.get("title") == "Investigation":
            return self._investigate(path, _tool_results_so_far(text))
        attempt = int(m.group(1)) if (m := _ATTEMPT.search(text)) else 1
        candidates = list(self.generator.candidates(path))
        if attempt > len(candidates):
            raise ProviderError("the baseline has no more candidates for this path")
        patch = candidates[attempt - 1]
        return {
            "ops": [op.model_dump(mode="json", exclude_none=True) for op in patch.ops],
            "rationale": "Offline stand-in: the min-cut baseline's candidate.",
        }

    def _investigate(self, path: Any, done: int) -> dict[str, Any]:
        nodes = [n for n in dict.fromkeys(x for e in path.edges for x in (e.src, e.dst)) if n != path.entry]
        target = next(n for n in self.verifier.before_graph.nodes if n.id == path.target)
        arn = str(target.attrs.get("arn") or path.target)
        steps: list[dict[str, Any]] = [
            {"action": "tool", "tool": "events_for", "args": {"resource": arn.rsplit(":", 1)[-1]}},
            {"action": "tool", "tool": "alerts_for_path", "args": {}},
            *({"action": "tool", "tool": "get_node", "args": {"node_id": n}} for n in nodes),
        ]
        return steps[done] if done < len(steps) else {"action": "finish", "notes": "enough"}


def _tool_results_so_far(text: str) -> int:
    """How many tool results the prompt already holds. Only the count is read, never the text."""
    try:
        data = json.loads(text[text.index('{"untrusted_data"') :])
    except ValueError:
        return 0
    results = data.get("untrusted_data", {}).get("tool_results") if isinstance(data, dict) else None
    return len(results) if isinstance(results, list) else 0
