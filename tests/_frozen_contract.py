"""Frozen contract: what an externally trained model is evaluated against.

A fine-tuned model is evaluated in this gym with ``cloud_compromise`` and
``apt_campaign`` held out of its training data. Its numbers only mean
something if three things never change underneath it:

1. the agent-facing interface: the ``SOCAction`` / ``SOCObservation`` JSON
   schemas and the HTTP routes;
2. the two held-out tasks: every generated scenario, byte for byte, and the
   task metadata the server advertises for them;
3. how those tasks are scored: the full per-step reward trace and final score
   of fixed reference policies.

``compute()`` fingerprints all of that; ``tests/fixtures/frozen_contract.json``
holds the committed fingerprints and ``tests/test_frozen_contract.py`` compares
them. A mismatch means a change touched the frozen surface. If the change is
intended (it should almost never be), regenerate the fixture with::

    python -m tests._frozen_contract --write

and say why in the PR, because it invalidates every result produced against
the old contract.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

FIXTURE = Path(__file__).parent / "fixtures" / "frozen_contract.json"

FROZEN_TASKS: tuple[str, ...] = ("cloud_compromise", "apt_campaign")
SCENARIO_SEEDS: tuple[int, ...] = (0, 1, 2, 3, 7, 42, 99, 123, 256, 789, 1024)
POLICY_SEEDS: tuple[int, ...] = (42, 123, 256, 789, 1024)
# Policies whose code is part of the contract fixture: neither may change
# behaviour without regenerating it. The improvable heuristic is deliberately
# excluded so it can keep getting better.
REFERENCE_POLICIES: tuple[str, ...] = ("submit", "random", "oracle")


def _digest(obj: Any) -> str:
    blob = json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


# Schema keys that define the wire format. Titles, descriptions and examples
# are documentation: pydantic releases reword them without changing what an
# agent may send or will receive, so they are left out of the fingerprint.
_WIRE_KEYS = frozenset(
    {"type", "enum", "const", "items", "anyOf", "oneOf", "allOf", "properties", "required", "$ref", "$defs", "default"}
)


def _wire_schema(node: Any) -> Any:
    if isinstance(node, dict):
        return {
            k: (_wire_schema(v) if k not in ("properties", "$defs") else {n: _wire_schema(s) for n, s in v.items()})
            for k, v in node.items()
            if k in _WIRE_KEYS
        }
    if isinstance(node, list):
        return [_wire_schema(v) for v in node]
    return node


def _interface() -> dict[str, Any]:
    from models import SOCAction, SOCObservation
    from server.app import app

    routes = sorted(
        f"{method} {route.path}"
        for route in app.routes
        for method in sorted(getattr(route, "methods", None) or ["WS"])
        if method != "HEAD"
    )
    return {
        "action_schema": _digest(_wire_schema(SOCAction.model_json_schema())),
        "observation_schema": _digest(_wire_schema(SOCObservation.model_json_schema())),
        "routes": routes,
    }


def _scenarios() -> dict[str, dict[str, str]]:
    from scenarios import SCENARIO_REGISTRY

    out: dict[str, dict[str, str]] = {}
    for task in FROZEN_TASKS:
        cls = SCENARIO_REGISTRY[task]
        out[task] = {
            str(seed): hashlib.sha256(cls(seed=seed).generate().model_dump_json().encode("utf-8")).hexdigest()
            for seed in SCENARIO_SEEDS
        }
    return out


def _task_metadata() -> dict[str, str]:
    from server.app import TASKS

    return {t["id"]: _digest(t) for t in TASKS if t["id"] in FROZEN_TASKS}


def _policies() -> dict[str, dict[str, dict[str, Any]]]:
    from baselines import make_agent, run_episode

    out: dict[str, dict[str, dict[str, Any]]] = {}
    for task in FROZEN_TASKS:
        out[task] = {}
        for name in REFERENCE_POLICIES:
            for seed in POLICY_SEEDS:
                result = run_episode(make_agent(name), task, seed)
                out[task][f"{name}:{seed}"] = {
                    "score": result.score,
                    "steps": result.steps,
                    "reward_trace": _digest([round(r, 6) for r in result.step_rewards]),
                }
    return out


def compute() -> dict[str, Any]:
    return {
        "interface": _interface(),
        "scenarios": _scenarios(),
        "task_metadata": _task_metadata(),
        "policies": _policies(),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--write", action="store_true", help="regenerate the committed fixture")
    args = parser.parse_args()
    current = compute()
    if args.write:
        FIXTURE.parent.mkdir(parents=True, exist_ok=True)
        FIXTURE.write_text(json.dumps(current, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(f"wrote {FIXTURE}")
    else:
        print(json.dumps(current, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
