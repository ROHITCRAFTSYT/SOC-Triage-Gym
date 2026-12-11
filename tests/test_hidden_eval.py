"""Hidden test set: packs, dialects, privilege gate, and repo hygiene."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

import hidden_eval.__main__ as cli
from baselines import make_agent
from hidden_eval import HIDDEN_TASKS, DialectError, HiddenPack, PackError, apply_dialect
from hidden_eval.run import load_agent, play, score
from scenarios import SCENARIO_REGISTRY

ROOT = Path(__file__).resolve().parent.parent
EXAMPLE = ROOT / "tests" / "fixtures" / "example_hidden_pack"
COMMITMENTS = ROOT / "hidden_eval" / "commitments.json"


@pytest.fixture(scope="module")
def pack() -> HiddenPack:
    return HiddenPack.load(EXAMPLE)


@pytest.fixture
def dialect(pack) -> dict:
    return pack.dialects[0]


# ---------------------------------------------------------------------------
# Dialects preserve meaning
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("task", sorted(HIDDEN_TASKS))
def test_dialect_keeps_ids_labels_and_validity(task, dialect):
    original = SCENARIO_REGISTRY[task](seed=7).generate()
    rewritten = apply_dialect(original, dialect)
    assert [a.alert_id for a in rewritten.alerts] == [a.alert_id for a in original.alerts]
    assert rewritten.ground_truth.alert_classifications == original.ground_truth.alert_classifications
    assert [a.severity for a in rewritten.alerts] == [a.severity for a in original.alerts]


def test_dialect_renames_entities_everywhere(dialect):
    original = SCENARIO_REGISTRY["queue_management"](seed=7).generate()
    rewritten = apply_dialect(original, dialect)
    old_users = {u for u in original.user_db if "." in u}
    text = rewritten.model_dump_json()
    assert old_users and not any(f'"{u}"' in text for u in old_users)
    assert "acmecorp.com" not in text
    # Every user an alert names is still in the directory, so check_user works.
    for alert in rewritten.alerts:
        for user in alert.indicators.get("user", []):
            assert user in rewritten.user_db or user.startswith("svc_")


@pytest.mark.parametrize("task", ["phishing", "lateral_movement", "team_phishing_escalation"])
def test_oracle_scores_the_same_before_and_after_rewrite(task, dialect):
    """The rewrite changes words, not the case: the privileged oracle is unaffected."""
    original = SCENARIO_REGISTRY[task](seed=11).generate()
    rewritten = apply_dialect(original, dialect)
    a = play(load_agent("oracle", task)[0], original, privileged=True)
    b = play(load_agent("oracle", task)[0], rewritten, privileged=True)
    assert a == b


def test_titles_stay_label_independent(dialect):
    """Both twins of a detector get the same rewritten title."""
    by_title: dict[str, set[str]] = {}
    for seed in range(6):
        config = apply_dialect(SCENARIO_REGISTRY["queue_management"](seed=seed).generate(), dialect)
        truth = config.ground_truth.alert_classifications
        for alert in config.alerts:
            by_title.setdefault(alert.title, set()).add(getattr(truth[alert.alert_id], "value", truth[alert.alert_id]))
    assert any(len(labels) > 1 for labels in by_title.values())


def test_dialect_needs_a_name():
    with pytest.raises(DialectError):
        apply_dialect(SCENARIO_REGISTRY["phishing"](seed=1).generate(), {"titles": {}})


def test_unknown_user_scheme_is_rejected():
    with pytest.raises(DialectError):
        apply_dialect(SCENARIO_REGISTRY["phishing"](seed=1).generate(), {"name": "x", "user_scheme": "nope"})


# ---------------------------------------------------------------------------
# Packs
# ---------------------------------------------------------------------------


def test_seeds_are_secret_and_stable(pack, tmp_path):
    assert pack.seeds("phishing") == HiddenPack.load(EXAMPLE).seeds("phishing")
    other = _copy_pack(tmp_path, salt="11" * 32)
    assert other.seeds("phishing") != pack.seeds("phishing")
    assert not set(pack.seeds("phishing")) & {42, 123, 256, 789, 1024}


def test_build_is_deterministic_and_carries_the_canary(pack):
    task, seed = pack.episodes()[0]
    a, b = pack.build(task, seed), pack.build(task, seed)
    assert a == b
    assert pack.canary in a.description


def test_frozen_tasks_are_refused(tmp_path):
    for frozen in ("cloud_compromise", "apt_campaign"):
        with pytest.raises(PackError, match="not allowed"):
            _copy_pack(tmp_path / frozen, tasks={frozen: 1})


def test_short_salt_is_refused(tmp_path):
    with pytest.raises(PackError, match="salt"):
        _copy_pack(tmp_path, salt="ab")


def test_dialect_path_cannot_escape_the_pack(tmp_path):
    with pytest.raises(PackError, match="escapes"):
        _copy_pack(tmp_path, dialects=["../outside.json"])


def test_digest_changes_with_any_edit(pack, tmp_path):
    other = _copy_pack(tmp_path, canary="different")
    assert other.digest() != pack.digest()


def test_verify_rejects_a_pack_that_differs_from_its_commitment(tmp_path, monkeypatch):
    import hidden_eval.pack as pack_mod

    commitments = tmp_path / "commitments.json"
    commitments.write_text(json.dumps({"example-public": {"sha256": "0" * 64}}), encoding="utf-8")
    monkeypatch.setattr(pack_mod, "COMMITMENTS", commitments)
    with pytest.raises(PackError, match="does not match"):
        HiddenPack.load(EXAMPLE).verify()


def _copy_pack(dest: Path, **overrides) -> HiddenPack:
    shutil.copytree(EXAMPLE, dest, dirs_exist_ok=True)
    manifest = json.loads((dest / "manifest.json").read_text(encoding="utf-8"))
    manifest.update(overrides)
    (dest / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    return HiddenPack.load(dest)


# ---------------------------------------------------------------------------
# Scoring
# ---------------------------------------------------------------------------


class _Spy:
    name = "spy"
    configs: list = []

    def reset(self, task_id, seed, mode, config):
        _Spy.configs.append(config)
        self._inner = make_agent("evidence")
        self._inner.reset(task_id, seed, mode, None)

    def act(self, obs):
        return self._inner.act(obs)


def test_submitted_agents_never_receive_the_config(pack, monkeypatch):
    import sys
    import types

    module = types.ModuleType("spy_agent_mod")
    module.Spy = _Spy
    monkeypatch.setitem(sys.modules, "spy_agent_mod", module)
    _Spy.configs = []
    card = score(pack, "module:spy_agent_mod:Spy")
    assert _Spy.configs and all(c is None for c in _Spy.configs)
    assert set(card) >= {"pack_id", "pack_sha256", "tasks", "overall", "agent"}


def test_scorecard_reveals_no_seed_or_label(pack):
    card = score(pack, "severity")
    text = json.dumps(card)
    for _, seed in pack.episodes():
        assert str(seed) not in text
    for word in ("true_positive", "false_positive", "benign_true_positive"):
        assert word not in text


def test_shortcuts_stay_far_below_the_oracle_on_the_example_pack(pack):
    oracle = score(pack, "oracle")["overall"]
    for shortcut in ("severity", "keyword"):
        assert score(pack, shortcut)["overall"] < oracle - cli.SHORTCUT_MARGIN


def test_init_refuses_a_directory_inside_a_git_repo(tmp_path):
    assert cli.main(["init", "--out", str(ROOT / "hidden-pack-should-not-exist")]) == 2
    assert not (ROOT / "hidden-pack-should-not-exist").exists()


def test_init_creates_a_loadable_pack_with_a_fresh_salt(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "_inside_git_repo", lambda p: False)
    assert cli.main(["init", "--out", str(tmp_path / "a")]) == 0
    assert cli.main(["init", "--out", str(tmp_path / "b")]) == 0
    a, b = HiddenPack.load(tmp_path / "a"), HiddenPack.load(tmp_path / "b")
    assert a.manifest["salt"] != b.manifest["salt"] and a.canary != b.canary
    assert set(a.manifest["tasks"]) <= HIDDEN_TASKS


# ---------------------------------------------------------------------------
# Repo hygiene: no real pack is ever committed
# ---------------------------------------------------------------------------


def _tracked_files() -> list[Path]:
    out = subprocess.run(["git", "ls-files"], cwd=ROOT, capture_output=True, text=True, check=False)
    if out.returncode != 0:
        pytest.skip("not a git checkout")
    return [ROOT / line for line in out.stdout.splitlines()]


def test_no_hidden_pack_is_tracked():
    for path in _tracked_files():
        if path.name != "manifest.json" or not path.exists():
            continue
        data = json.loads(path.read_text(encoding="utf-8"))
        if data.get("format", "").startswith("soc-triage-gym-hidden-pack"):
            assert data["pack_id"] == "example-public", f"{path} looks like a real hidden pack"


def test_committed_canaries_appear_only_in_docs_and_commitments():
    canaries = [v["canary"] for v in json.loads(COMMITMENTS.read_text(encoding="utf-8")).values()]
    allowed = {COMMITMENTS.resolve(), (ROOT / "docs" / "HIDDEN_TEST_SET.md").resolve()}
    for path in _tracked_files():
        if path.resolve() in allowed or not path.is_file() or path.suffix in {".png", ".pdf", ".jpg"}:
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        for canary in canaries:
            assert canary not in text, f"hidden-set canary found in {path}"
