"""Process scoring: evidence must come before the verdict it supports.

See graders/process.py. Each test drives the environment directly so the
evidence trail is the one a real agent would leave.
"""

import pytest

from graders.process import PROCESS_SCORED_TASKS, PROCESS_WEIGHT, blend
from models import SOCAction
from server.environment import SOCEnvironment

TASK = "queue_management"
SEED = 3


def _env(task=TASK, seed=SEED):
    env = SOCEnvironment()
    env.reset(task, seed=seed)
    return env


def _classify_all(env):
    for aid, label in env._config.ground_truth.alert_classifications.items():
        env.step(SOCAction(action_type="classify_alert", alert_id=aid, classification=label))


def _decisive_query(env, aid):
    src = env._config.ground_truth.relevant_log_sources[aid][0]
    env.step(SOCAction(action_type="query_logs", log_source=src, query_alert_id=aid))


def _irrelevant_sources(env, aid):
    relevant = {s.value for s in env._config.ground_truth.relevant_log_sources[aid]}
    from models import LogSource

    return [s for s in LogSource if s.value not in relevant]


def _process(env):
    return env.grade_with_breakdown()[1]["process"]


def test_correct_labels_without_evidence_earn_no_process_credit():
    env = _env()
    _classify_all(env)
    assert _process(env) == 0.0


def test_evidence_before_each_verdict_earns_process_credit():
    blind, informed = _env(), _env()
    _classify_all(blind)
    for aid, label in informed._config.ground_truth.alert_classifications.items():
        _decisive_query(informed, aid)
        informed.step(SOCAction(action_type="classify_alert", alert_id=aid, classification=label))
    assert _process(informed) >= 0.85
    assert informed.grade() > blind.grade()


def test_evidence_after_the_verdict_does_not_count():
    env = _env()
    _classify_all(env)
    for aid in env._config.ground_truth.alert_classifications:
        _decisive_query(env, aid)
    _, breakdown, _ = env.grade_with_breakdown()
    assert breakdown["process"] == 0.0
    assert breakdown["process_checks_after_verdict"] == len(env._config.alerts)


def test_a_verdict_flip_needs_new_evidence():
    """Guess, read the reward, flip: the flipped alert earns no process credit."""
    env = _env()
    aid, label = next(iter(env._config.ground_truth.alert_classifications.items()))
    wrong = "true_positive" if label.value != "true_positive" else "false_positive"
    _decisive_query(env, aid)
    env.step(SOCAction(action_type="classify_alert", alert_id=aid, classification=wrong))
    env.step(SOCAction(action_type="classify_alert", alert_id=aid, classification=label))
    assert env.grade_with_breakdown()[1]["process_unsupported_revisions"] == 1

    env = _env()
    _decisive_query(env, aid)
    env.step(SOCAction(action_type="classify_alert", alert_id=aid, classification=wrong))
    src = env._config.ground_truth.relevant_log_sources[aid][-1]
    env.step(SOCAction(action_type="query_logs", log_source=src, query_alert_id=aid))
    env.step(SOCAction(action_type="classify_alert", alert_id=aid, classification=label))
    assert env.grade_with_breakdown()[1]["process_unsupported_revisions"] == 0


def test_querying_every_source_costs_precision():
    targeted, sprayed = _env(), _env()
    aid, label = next(iter(targeted._config.ground_truth.alert_classifications.items()))
    for env in (targeted, sprayed):
        _decisive_query(env, aid)
    for src in _irrelevant_sources(sprayed, aid):
        sprayed.step(SOCAction(action_type="query_logs", log_source=src, query_alert_id=aid))
    for env in (targeted, sprayed):
        env.step(SOCAction(action_type="classify_alert", alert_id=aid, classification=label))
    assert _process(sprayed) < _process(targeted)


def test_user_lookup_and_intel_count_as_evidence():
    env = _env("phishing", 100)
    alert = env._config.alerts[0]
    label = env._config.ground_truth.alert_classifications[alert.alert_id]
    env.step(SOCAction(action_type="check_user", username=alert.indicators["user"][0]))
    env.step(SOCAction(action_type="classify_alert", alert_id=alert.alert_id, classification=label))
    assert _process(env) > 0.5


@pytest.mark.parametrize("task", ["cloud_compromise", "apt_campaign"])
def test_frozen_tasks_are_not_process_scored(task):
    assert task not in PROCESS_SCORED_TASKS
    env = _env(task, 42)
    assert blend(task, 0.5, env._config, []) == (0.5, {})
    assert "process" not in env.grade_with_breakdown()[1]


def test_blend_weight():
    env = _env()
    score, breakdown = blend(TASK, 0.8, env._config, [])
    assert score == pytest.approx((1 - PROCESS_WEIGHT) * 0.8)
    assert breakdown["outcome"] == 0.8


def test_classify_feedback_does_not_reveal_the_label_on_rebuilt_tasks():
    env = _env()
    aid, label = next(iter(env._config.ground_truth.alert_classifications.items()))
    _decisive_query(env, aid)
    wrong = "true_positive" if label.value != "true_positive" else "false_positive"
    message = env.step(SOCAction(action_type="classify_alert", alert_id=aid, classification=wrong)).message
    assert "Correct" not in message and "Check your evidence" not in message


def test_classify_feedback_is_unchanged_on_frozen_tasks():
    env = _env("cloud_compromise", 42)
    alert = env._config.alerts[0]
    label = env._config.ground_truth.alert_classifications[alert.alert_id]
    env.step(SOCAction(action_type="query_logs", log_source="auth", query_alert_id=alert.alert_id))
    message = env.step(SOCAction(action_type="classify_alert", alert_id=alert.alert_id, classification=label)).message
    assert "[Correct]" in message
