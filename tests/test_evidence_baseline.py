"""The evidence baseline must be fair: it may read only what any agent sees.

Fairness check: invert every label and scramble the answer key after reset.
Tool results (logs, intel, user and asset records) do not depend on the label
key, but rewards and messages do. An agent that never reads the key, the
rewards or the messages takes exactly the same actions.
"""

import pytest

from baselines import SOLO_TASKS, TEAM_TASKS, make_agent, run_episode
from evidence_baseline import EvidenceAgent
from models import AlertClassification, SOCAction
from server.environment import SOCEnvironment

FLIP = {
    AlertClassification.TRUE_POSITIVE: AlertClassification.FALSE_POSITIVE,
    AlertClassification.FALSE_POSITIVE: AlertClassification.TRUE_POSITIVE,
    AlertClassification.BENIGN_TRUE_POSITIVE: AlertClassification.TRUE_POSITIVE,
}


def _actions(task, seed, scramble):
    mode = "team" if task in TEAM_TASKS else "tier1_solo"
    env = SOCEnvironment()
    obs = env.reset(task, seed=seed, mode=mode).model_dump(mode="json")
    if scramble:
        gt = env._config.ground_truth
        gt.alert_classifications = {a: FLIP[c] for a, c in gt.alert_classifications.items()}
        gt.relevant_log_sources = {a: list(reversed(s)) for a, s in gt.relevant_log_sources.items()}
        gt.relevant_indicators = {}
        gt.required_escalations = []
    agent = EvidenceAgent()
    agent.reset(task, seed, mode, None)
    actions = []
    while not obs["done"] and len(actions) < 200:
        action = agent.act(obs)
        actions.append(action)
        obs = env.step(SOCAction(**action)).model_dump(mode="json")
    return actions


@pytest.mark.parametrize("task", SOLO_TASKS + TEAM_TASKS)
def test_evidence_agent_ignores_the_answer_key(task):
    for seed in (100, 101):
        assert _actions(task, seed, scramble=False) == _actions(task, seed, scramble=True)


@pytest.mark.parametrize(
    "task", ["phishing", "ransomware", "lateral_movement", "queue_management", "insider_threat", "team_lateral_team"]
)
def test_evidence_beats_card_only_shortcuts(task):
    """Reading the evidence must beat reading the card; else the evidence is noise."""
    seeds = range(100, 108)

    def mean(agent):
        return sum(run_episode(make_agent(agent), task, s).score for s in seeds) / len(seeds)

    evidence = mean("evidence")
    assert evidence > max(mean("severity"), mean("keyword")) + 0.1


@pytest.mark.parametrize("task", ["phishing", "queue_management", "team_lateral_team"])
def test_oracle_bounds_evidence(task):
    oracle = "team_oracle" if task in TEAM_TASKS else "oracle"
    seeds = range(100, 106)
    ev = sum(run_episode(make_agent("evidence"), task, s).score for s in seeds)
    ref = sum(run_episode(make_agent(oracle), task, s).score for s in seeds)
    assert ref > ev
