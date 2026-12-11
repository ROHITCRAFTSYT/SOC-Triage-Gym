"""Test helpers: ground-truth team policies and seed selection.

Harness tests (evaluation loops, text-policy parsing, prompt plumbing) used
the scripted ``train_grpo.oracle_action`` as a stand-in for "a policy that
plays well". That policy classifies by alert severity, which only worked
while severity leaked the label. These helpers give harness tests a policy
that is correct by construction, so they test the harness, not a heuristic.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from typing import Any

from baselines import TeamOracleAgent
from scenarios import SCENARIO_REGISTRY


def attack_seeds(task: str, n: int, start: int = 100) -> list[int]:
    """The first ``n`` seeds >= ``start`` whose scenario needs a Tier-2 escalation."""
    seeds: list[int] = []
    seed = start
    while len(seeds) < n:
        if SCENARIO_REGISTRY[task](seed=seed).generate().ground_truth.required_escalations:
            seeds.append(seed)
        seed += 1
    return seeds


def privileged_team_policy(task: str, seeds: Iterable[int]) -> Callable[[dict[str, Any]], dict[str, Any]]:
    """A dict-action policy that plays every role from ground truth.

    It recognises which seed it is playing from the alert ids in the
    observation, and starts a fresh plan whenever an episode starts (step 0).
    """
    configs = [SCENARIO_REGISTRY[task](seed=seed).generate() for seed in seeds]
    agents: dict[int, TeamOracleAgent] = {}
    last_step: dict[int, int] = {}

    def act(obs: dict[str, Any]) -> dict[str, Any]:
        # Alert ids are seeded random, so the ids a role can see pick out one
        # seed's scenario. Later roles may see only part of the queue.
        seen = {a["alert_id"] for a in obs.get("alert_queue") or []}
        idx = next(i for i, cfg in enumerate(configs) if seen <= {a.alert_id for a in cfg.alerts})
        step = obs.get("step", 0)
        if idx not in agents or step <= last_step.get(idx, -1):
            agent = TeamOracleAgent()
            agent.reset(task, 0, "team", configs[idx])
            agents[idx] = agent
        last_step[idx] = step
        return agents[idx].act(obs)

    return act
