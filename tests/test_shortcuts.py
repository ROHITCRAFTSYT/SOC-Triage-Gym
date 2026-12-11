"""Shortcut test: the answer must come from the investigation, not the alert card.

Fails the build if, on any task we are allowed to change:

* the severity rule ("HIGH or CRITICAL means attack") or the keyword
  baseline scores more than 60% of the ground-truth oracle;
* either one calls attack vs. not-attack more than 10 points better than
  always guessing the majority class;
* a naive-Bayes classifier trained on alert cards from one seed range
  beats majority-class guessing by more than 10 points on another range.

``cloud_compromise`` and ``apt_campaign`` are excluded on purpose: they are
frozen evaluation tasks for an externally trained model
(``tests/_frozen_contract.py``) and still carry the v1 leak, which the
leakage report in ``benchmarks/leakage.md`` documents.
"""

import pytest

from baselines import SOLO_TASKS, TEAM_TASKS
from shortcuts import leakage_report, learned_probe_accuracy
from tests._frozen_contract import FROZEN_TASKS

CHECKED_TASKS = [t for t in SOLO_TASKS + TEAM_TASKS if t not in FROZEN_TASKS]
SEEDS = list(range(500, 512))
MAX_SCORE_RATIO = 0.60
MAX_LABEL_LIFT = 0.10


@pytest.fixture(scope="module")
def report() -> dict:
    return leakage_report(CHECKED_TASKS, SEEDS, ("severity", "keyword", "oracle"))


@pytest.mark.parametrize("task", CHECKED_TASKS)
@pytest.mark.parametrize("probe", ["severity", "keyword"])
def test_probe_scores_far_below_oracle(report, task, probe):
    oracle = report[task]["oracle"]["score"]
    got = report[task][probe]["score"]
    assert got <= MAX_SCORE_RATIO * oracle, (
        f"{probe} scores {got:.3f} on {task}, {got / oracle:.0%} of the oracle's {oracle:.3f}: labels leak from the card"
    )


@pytest.mark.parametrize("task", CHECKED_TASKS)
@pytest.mark.parametrize("probe", ["severity", "keyword"])
def test_probe_labels_no_better_than_majority(report, task, probe):
    row = report[task][probe]
    lift = row["accuracy"] - row["majority_accuracy"]
    assert lift <= MAX_LABEL_LIFT, (
        f"{probe} gets {row['accuracy']:.0%} of attack calls right on {task} vs {row['majority_accuracy']:.0%} "
        f"for majority guessing (+{lift:.0%})"
    )


@pytest.mark.parametrize("task", CHECKED_TASKS)
def test_learned_card_probe_has_no_lift(task):
    acc, majority = learned_probe_accuracy(task, range(2000, 2150), range(0, 60))
    assert acc - majority <= MAX_LABEL_LIFT, (
        f"a classifier trained on alert cards gets {acc:.0%} on {task} vs {majority:.0%} majority: the card leaks"
    )


def test_frozen_tasks_are_the_only_exclusions():
    assert set(SOLO_TASKS + TEAM_TASKS) - set(CHECKED_TASKS) == set(FROZEN_TASKS)


MAX_MAJORITY_SHARE = 0.85


@pytest.mark.parametrize(
    "task", [t for t in CHECKED_TASKS if t not in ("phishing", "ransomware", "team_phishing_escalation")]
)
def test_constant_answer_cannot_win(report, task):
    """A queue where (nearly) every alert is an attack is solved by 'say attack'. v1 lateral_movement was 100% TP."""
    share = report[task]["severity"]["majority_accuracy"]
    assert share <= MAX_MAJORITY_SHARE, f"{share:.0%} of {task} alerts share one label: a constant answer wins"


@pytest.mark.parametrize("task", ["phishing", "ransomware", "team_phishing_escalation"])
def test_single_alert_label_is_a_coin_flip(task):
    """Single-alert tasks: across seeds the label must be mixed, or 'always attack' wins."""
    from scenarios import SCENARIO_REGISTRY

    tps = sum(SCENARIO_REGISTRY[task](seed=s).generate().ground_truth.true_positive_ids != [] for s in range(100, 160))
    assert 0.3 <= tps / 60 <= 0.75, f"{task}: {tps}/60 seeds are attacks"


def test_seed_spec_accepts_ranges():
    from shortcuts import parse_seeds

    assert parse_seeds("1,2,5-8") == [1, 2, 5, 6, 7, 8]
    assert parse_seeds("42") == [42]
