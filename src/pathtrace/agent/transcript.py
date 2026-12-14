"""Put the agent's transcript into an evidence bundle (phase S8; build.md Phase 8 step 8).

The bundle writer in `verify/bundle.py` lists `agent_transcript.json` as pending, because only an agent run
has one. `add_transcript` writes it next to the other files and updates the manifest: the file's SHA-256 is
added and it is no longer pending. The transcript holds every prompt and answer, including the text from the
account that the model was shown, so it is evidence for people to read, not input for anything.
"""

import hashlib
import json
from pathlib import Path
from typing import Any

from pathtrace.agent.core import AgentResult

NAME = "agent_transcript.json"


def transcript_json(result: AgentResult) -> dict[str, Any]:
    return {
        "path_id": result.path_id,
        "verified": result.verified,
        "tool_calls": result.tool_calls,
        "usage": {
            "prompt_tokens": result.usage.prompt_tokens,
            "completion_tokens": result.usage.completion_tokens,
            "seconds": round(result.usage.seconds, 3),
        },
        "attempts": [
            {
                "patch": a.patch,
                "passed": a.verdict.passed if a.verdict else None,
                "feedback": a.note,
            }
            for a in result.attempts
        ],
        "calls": result.transcript,
    }


def add_transcript(folder: str | Path, result: AgentResult) -> Path:
    """Write the transcript into a bundle folder and record it in the manifest."""
    target = Path(folder)
    manifest_file = target / "manifest.json"
    manifest = json.loads(manifest_file.read_text(encoding="utf-8"))
    text = json.dumps(transcript_json(result), indent=2, default=str) + "\n"
    (target / NAME).write_text(text, encoding="utf-8", newline="\n")
    manifest["sha256"][NAME] = hashlib.sha256(text.encode("utf-8")).hexdigest()
    manifest["pending"] = [p for p in manifest.get("pending", []) if p != NAME]
    manifest_file.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8", newline="\n")
    return target / NAME
