"""Guard the frozen contract (see ``tests/_frozen_contract.py``).

A trained model is evaluated on ``cloud_compromise`` and ``apt_campaign``
(held out of its training data) through the public interface. These tests fail
on any change to that interface, those scenarios or how they are scored.
"""

import json

import pytest

from tests import _frozen_contract as contract


@pytest.fixture(scope="module")
def frozen() -> dict:
    return json.loads(contract.FIXTURE.read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def current() -> dict:
    return contract.compute()


HINT = "Frozen contract changed. If intended, run `python -m tests._frozen_contract --write` and justify it in the PR."


def test_action_and_observation_schemas_unchanged(frozen, current):
    for key in ("action_schema", "observation_schema"):
        assert current["interface"][key] == frozen["interface"][key], f"{key}: {HINT}"


def test_no_http_route_removed(frozen, current):
    # Adding routes is backwards compatible; removing or renaming one is not.
    missing = sorted(set(frozen["interface"]["routes"]) - set(current["interface"]["routes"]))
    assert not missing, f"routes removed: {missing}. {HINT}"


@pytest.mark.parametrize("task", contract.FROZEN_TASKS)
def test_frozen_scenarios_byte_identical(frozen, current, task):
    changed = sorted(
        seed for seed, digest in frozen["scenarios"][task].items() if current["scenarios"][task].get(seed) != digest
    )
    assert not changed, f"{task} scenarios changed for seeds {changed}. {HINT}"


def test_frozen_task_metadata_unchanged(frozen, current):
    assert current["task_metadata"] == frozen["task_metadata"], HINT


@pytest.mark.parametrize("task", contract.FROZEN_TASKS)
def test_frozen_scoring_unchanged(frozen, current, task):
    diffs = {
        key: (want, current["policies"][task].get(key))
        for key, want in frozen["policies"][task].items()
        if current["policies"][task].get(key) != want
    }
    assert not diffs, f"{task} scoring changed: {diffs}. {HINT}"
