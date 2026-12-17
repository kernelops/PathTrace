"""Work out every path's verified fix once and save it, so the dashboard opens any path instantly.

    pathtrace precompute --workspace data/live          (make live-dashboard runs it)

For each scan in the workspace it writes, under `<workspace>/cache/`:

    <scan>.graph.json      the attack graph (building it is the slow part of opening a scan)
    <scan>.fixes.json      per path: the baseline fix and the verifier's V0 to V6 result, as pages show them
    <scan>.bundles/        the evidence bundle of each verified fix, for the download button

Each file carries a fingerprint of the snapshot, the assumed-breach list and the replay set. A scan whose
fixes are already saved for the same inputs is skipped, so running it again costs nothing. Paths are spread
over worker processes; each verified fix still rebuilds the graph for every candidate it tries.
"""

from __future__ import annotations

import os
import shutil
import time
from collections.abc import Callable
from concurrent.futures import ProcessPoolExecutor, as_completed
from pathlib import Path
from typing import Any

from pathtrace.dashboard import views
from pathtrace.dashboard.workspace import Workspace
from pathtrace.verify.bundle import write_bundle

_WS: Workspace | None = None


def _start_worker(root: str) -> None:
    global _WS
    _WS = Workspace(root)


def _fix_one(name: str, path_id: str) -> tuple[str, dict[str, Any] | None]:
    ws = _WS
    assert ws is not None
    verification = views.compute_verification(ws, name, path_id)
    if verification is None:
        return path_id, None
    bundle = None
    result = views.remediation(ws, name, path_id)
    if result is not None and result.chosen is not None and result.chosen.applied is not None:
        bundle = write_bundle(ws.fixes_bundle_dir(name), ws.verifier(name), result.chosen).name
    return path_id, {
        "propose": views.compute_propose_fix(ws, name, path_id),
        "verification": verification,
        "bundle": bundle,
    }


def precompute(
    root: str | Path,
    *,
    scans: list[str] | None = None,
    workers: int | None = None,
    force: bool = False,
    progress: Callable[[str], None] = print,
) -> dict[str, int]:
    """Save every path's fix for each scan. Returns {scan: number of paths saved} (0 when already current)."""
    root = Path(root)
    ws = Workspace(root)
    ws.cache_dir.mkdir(exist_ok=True)
    names = scans or ws.names()
    workers = workers or max(1, min(8, (os.cpu_count() or 2) - 1))
    done: dict[str, int] = {}
    for name in names:
        started = time.perf_counter()
        fingerprint = ws.fingerprint(name, with_replay=True)
        file = ws.cache_dir / f"{name}.fixes.json"
        if not force and ws._read_cache(file, fingerprint) is not None:  # noqa: SLF001 - same package
            progress(f"{name}: fixes already saved for these inputs")
            done[name] = 0
            continue
        progress(f"{name}: building the attack graph ...")
        paths = [p.path_id for p in ws.scan(name).paths]  # writes cache/<scan>.graph.json for the workers
        bundles = ws.fixes_bundle_dir(name)
        shutil.rmtree(bundles, ignore_errors=True)
        bundles.mkdir(parents=True)
        progress(f"{name}: verifying a fix for each of {len(paths)} paths on {workers} workers ...")
        saved: dict[str, Any] = {}
        with ProcessPoolExecutor(
            max_workers=workers, initializer=_start_worker, initargs=(str(root),)
        ) as pool:
            futures = [pool.submit(_fix_one, name, path_id) for path_id in paths]
            for count, future in enumerate(as_completed(futures), 1):
                path_id, entry = future.result()
                if entry is not None:
                    saved[path_id] = entry
                verified = (
                    "verified" if entry and entry["propose"] and entry["propose"]["verified"] else "no fix"
                )
                progress(f"  {count}/{len(paths)} {path_id}: {verified}")
        ws.write_cache(file, {"fingerprint": fingerprint, "paths": saved})
        progress(f"{name}: saved {len(saved)} fixes in {time.perf_counter() - started:.0f} s")
        done[name] = len(saved)
    return done
