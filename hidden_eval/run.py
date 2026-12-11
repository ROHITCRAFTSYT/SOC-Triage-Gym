"""Play agents on a hidden pack and produce scorecards that reveal no scenario detail."""

from __future__ import annotations

import importlib
import statistics
import subprocess
from pathlib import Path
from typing import Any

from baselines import AGENTS, TEAM_TASKS, Agent, make_agent
from models import EpisodeMode, ScenarioConfig, SOCAction
from server.environment import SOCEnvironment

from .pack import HiddenPack

STEP_CAP = 1000
# Reference agents that read ground truth. Only these ever receive the config.
PRIVILEGED = frozenset({"oracle", "team_oracle"})
ROOT = Path(__file__).resolve().parent.parent


def load_agent(spec: str, task_id: str) -> tuple[Agent, bool]:
    """Build an agent from a spec. Returns (agent, privileged).

    * ``evidence``, ``severity``, ... : a built-in reference agent
    * ``oracle``                      : the privileged ceiling (``team_oracle`` on team tasks)
    * ``llm:<provider>:<model>``      : ``llm_agent.LLMAgent``
    * ``module:<pkg.mod>:<Class>``    : your agent class; constructed with no arguments
    """
    if spec == "oracle":
        name = "team_oracle" if task_id in TEAM_TASKS else "oracle"
        return make_agent(name), True
    if spec.startswith("llm:"):
        from llm_agent import LLMAgent

        return LLMAgent(spec[len("llm:") :]), False
    if spec.startswith("module:"):
        _, mod, cls = spec.split(":", 2)
        return getattr(importlib.import_module(mod), cls)(), False
    if spec in AGENTS:
        return make_agent(spec), spec in PRIVILEGED
    raise ValueError(f"unknown agent spec {spec!r}")


def play(agent: Agent, config: ScenarioConfig, privileged: bool) -> float:
    """One episode on a prebuilt hidden scenario. Non-privileged agents never see the config."""
    mode = EpisodeMode.TEAM.value if config.task_id in TEAM_TASKS else EpisodeMode.TIER1_SOLO.value
    env = SOCEnvironment()
    obs = env.reset(config.task_id, seed=config.seed, mode=mode, config=config)
    agent.reset(config.task_id, config.seed, mode, config.model_copy(deep=True) if privileged else None)
    steps = 0
    while not obs.done and steps < STEP_CAP:
        obs = env.step(SOCAction.model_validate(agent.act(obs.model_dump(mode="json"))))
        steps += 1
    if obs.task_score is not None:
        return float(obs.task_score)
    return max(0.001, min(0.999, env.grade() * env._efficiency_multiplier()))


def code_version() -> str:
    try:
        out = subprocess.run(
            ["git", "describe", "--always", "--dirty", "--tags"], cwd=ROOT, capture_output=True, text=True, check=False
        )
        return out.stdout.strip() or "unknown"
    except OSError:
        return "unknown"


def score(pack: HiddenPack, agent_spec: str, progress: bool = False) -> dict[str, Any]:
    """Scorecard for one agent: per-task mean and the overall mean. No seeds, no labels."""
    per_task: dict[str, list[float]] = {}
    for task_id, seed in pack.episodes():
        config = pack.build(task_id, seed)
        agent, privileged = load_agent(agent_spec, task_id)
        per_task.setdefault(task_id, []).append(play(agent, config, privileged))
        if progress:
            done = sum(len(v) for v in per_task.values())
            print(f"  {agent_spec}: {done}/{len(pack.episodes())} episodes", flush=True)
    tasks = {t: {"mean": round(statistics.fmean(v), 4), "n": len(v)} for t, v in sorted(per_task.items())}
    committed = pack.committed_digest()
    return {
        "pack_id": pack.pack_id,
        "pack_sha256": pack.digest(),
        "matches_commitment": committed == pack.digest() if committed else None,
        "code_version": code_version(),
        "agent": agent_spec,
        "tasks": tasks,
        "overall": round(statistics.fmean(t["mean"] for t in tasks.values()), 4),
    }


def render_table(cards: list[dict[str, Any]], public: dict[str, dict[str, float]] | None = None) -> str:
    """Markdown table of hidden scores; with ``public``, show ``public → hidden`` per cell."""
    agents = [c["agent"] for c in cards]
    tasks = sorted({t for c in cards for t in c["tasks"]})
    lines = ["| Task | " + " | ".join(f"`{a}`" for a in agents) + " |", "|---|" + "---:|" * len(agents)]
    for t in tasks:
        cells = []
        for c in cards:
            hidden = c["tasks"].get(t, {}).get("mean")
            before = (public or {}).get(c["agent"], {}).get(t)
            if hidden is None:
                cells.append("–")
            elif before is None:
                cells.append(f"{hidden:.3f}")
            else:
                cells.append(f"{before:.3f} → {hidden:.3f}")
        lines.append(f"| `{t}` | " + " | ".join(cells) + " |")
    lines.append("| **Mean** | " + " | ".join(f"**{c['overall']:.3f}**" for c in cards) + " |")
    return "\n".join(lines) + "\n"
