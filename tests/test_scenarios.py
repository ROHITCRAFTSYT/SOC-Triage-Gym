"""
Tests for scenario generation: alert counts, determinism, ground truth.
"""

import os

from models import AlertClassification
from scenarios import SCENARIO_REGISTRY
from scenarios.cloud_compromise import CloudCompromiseScenario
from scenarios.lateral_movement import LateralMovementScenario
from scenarios.phishing import PhishingScenario
from scenarios.queue_management import QueueManagementScenario
from scenarios.ransomware import RansomwareScenario

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))

SEEDS = range(40)
NON_ATTACK = {AlertClassification.FALSE_POSITIVE, AlertClassification.BENIGN_TRUE_POSITIVE}


class TestPhishingScenario:
    def test_phishing_generates_1_alert(self):
        """Phishing scenario should generate exactly 1 alert."""
        config = PhishingScenario(seed=42).generate()
        assert len(config.alerts) == 1
        assert config.task_id == "phishing"
        assert config.max_steps == 15

    def test_phishing_ground_truth(self):
        """Ground truth should have a classification for the single alert."""
        config = PhishingScenario(seed=42).generate()
        alert_id = config.alerts[0].alert_id
        assert config.ground_truth.alert_classifications[alert_id] in NON_ATTACK | {AlertClassification.TRUE_POSITIVE}

    def test_phishing_card_never_states_the_verdict(self):
        """Malicious and benign twins share the title; the description never carries a verdict."""
        titles: dict[bool, set[str]] = {True: set(), False: set()}
        for seed in SEEDS:
            config = PhishingScenario(seed=seed).generate()
            alert = config.alerts[0]
            is_attack = config.ground_truth.true_positive_ids == [alert.alert_id]
            titles[is_attack].add(alert.title)
            text = f"{alert.title} {alert.description} {alert.raw_log_snippet}".lower()
            for giveaway in ("false positive", "expected behavior", "legitimate", "not an attack", "malicious"):
                assert giveaway not in text, (seed, giveaway)
        assert titles[True] == titles[False]


class TestLateralMovementScenario:
    def test_lateral_movement_shape(self):
        """One 4-5 step attack chain plus 1-4 benign look-alikes."""
        for seed in SEEDS:
            config = LateralMovementScenario(seed=seed).generate()
            gt = config.ground_truth
            assert config.task_id == "lateral_movement" and config.max_steps == 30
            assert 4 <= len(gt.kill_chain_order or []) <= 5
            assert 1 <= len(gt.false_positive_ids) + len(gt.benign_tp_ids) <= 4
            assert len(config.alerts) == len(gt.kill_chain_order) + len(gt.false_positive_ids) + len(gt.benign_tp_ids)

    def test_lateral_movement_kill_chain(self):
        """The kill chain is exactly the true positives, ordered oldest first."""
        config = LateralMovementScenario(seed=42).generate()
        gt = config.ground_truth
        alerts = {a.alert_id: a for a in config.alerts}
        assert set(gt.kill_chain_order) == set(gt.true_positive_ids)
        stamps = [alerts[a].timestamp for a in gt.kill_chain_order]
        assert stamps == sorted(stamps)

    def test_seeds_change_the_attack_path(self):
        paths = {
            tuple(
                a.rule_triggered
                for a in sorted(c.alerts, key=lambda a: a.timestamp)
                if a.alert_id in c.ground_truth.true_positive_ids
            )
            for c in (LateralMovementScenario(seed=s).generate() for s in SEEDS)
        }
        assert len(paths) >= 20


class TestQueueManagementScenario:
    def test_queue_management_shape(self):
        """About 20 alerts: two chains (4-6 TPs) and 12-17 benign alerts of both kinds."""
        for seed in SEEDS:
            config = QueueManagementScenario(seed=seed).generate()
            gt = config.ground_truth
            assert config.task_id == "queue_management" and config.max_steps == 60
            assert 16 <= len(config.alerts) <= 23
            assert len(gt.attack_chain_ids) == 2
            assert 4 <= len(gt.true_positive_ids) <= 6
            assert gt.benign_tp_ids and gt.false_positive_ids, "queue lost a benign class"
            assert 12 <= len(gt.benign_tp_ids) + len(gt.false_positive_ids) <= 17

    def test_queue_mix_and_timing_change_with_seed(self):
        configs = [QueueManagementScenario(seed=s).generate() for s in range(10)]
        mixes = {tuple(sorted(a.rule_triggered for a in c.alerts)) for c in configs}
        timelines = {tuple(a.timestamp for a in c.alerts) for c in configs}
        assert len(mixes) == 10 and len(timelines) == 10

    def test_noise_reuses_attack_detectors(self):
        """Most attack detectors also fire benignly in the same queue (twins)."""
        shared = 0
        for seed in SEEDS:
            c = QueueManagementScenario(seed=seed).generate()
            gt = c.ground_truth
            attack_rules = {a.rule_triggered for a in c.alerts if a.alert_id in gt.true_positive_ids}
            benign_rules = {a.rule_triggered for a in c.alerts if a.alert_id not in gt.true_positive_ids}
            shared += bool(attack_rules & benign_rules)
        assert shared / len(SEEDS) >= 0.8


class TestScenarioDeterminism:
    def test_scenario_determinism(self):
        """Same seed should produce identical scenario configs."""
        config1 = PhishingScenario(seed=77).generate()
        config2 = PhishingScenario(seed=77).generate()

        assert config1.scenario_id == config2.scenario_id
        assert len(config1.alerts) == len(config2.alerts)
        assert config1.alerts[0].alert_id == config2.alerts[0].alert_id
        assert config1.alerts[0].title == config2.alerts[0].title
        assert config1.alerts[0].indicators == config2.alerts[0].indicators

        # Different seed should give different results
        config3 = PhishingScenario(seed=78).generate()
        assert config3.alerts[0].alert_id != config1.alerts[0].alert_id

    def test_lateral_movement_determinism(self):
        """Same seed produces identical lateral movement scenarios."""
        config1 = LateralMovementScenario(seed=99).generate()
        config2 = LateralMovementScenario(seed=99).generate()

        assert config1.scenario_id == config2.scenario_id
        for i in range(5):
            assert config1.alerts[i].alert_id == config2.alerts[i].alert_id


class TestGroundTruthCompleteness:
    def test_ground_truth_has_all_alerts(self):
        """Ground truth alert_classifications should cover every alert."""
        for ScenarioCls, task_id in [
            (PhishingScenario, "phishing"),
            (LateralMovementScenario, "lateral_movement"),
            (QueueManagementScenario, "queue_management"),
        ]:
            config = ScenarioCls(seed=42).generate()
            gt = config.ground_truth
            alert_ids = {a.alert_id for a in config.alerts}
            classified_ids = set(gt.alert_classifications.keys())
            assert alert_ids == classified_ids, f"{task_id}: alert IDs {alert_ids} != classified IDs {classified_ids}"


class TestRansomwareScenario:
    def test_ransomware_generates_1_alert(self):
        """Ransomware scenario should generate exactly 1 alert."""
        config = RansomwareScenario(seed=42).generate()
        assert len(config.alerts) == 1
        assert config.task_id == "ransomware"
        assert config.max_steps == 15

    def test_ransomware_registered(self):
        """The scenario must be reachable through the registry."""
        assert SCENARIO_REGISTRY.get("ransomware") is RansomwareScenario

    def test_ransomware_produces_both_variants(self):
        """Across seeds the generator yields attacks and benign backup activity."""
        seen = set()
        for seed in range(24):
            config = RansomwareScenario(seed=seed).generate()
            aid = config.alerts[0].alert_id
            seen.add(config.ground_truth.alert_classifications[aid])
        assert AlertClassification.TRUE_POSITIVE in seen
        assert seen & NON_ATTACK

    def test_ransomware_ground_truth_is_consistent(self):
        """The single alert is classified, and the id lists match it."""
        for seed in range(12):
            config = RansomwareScenario(seed=seed).generate()
            aid = config.alerts[0].alert_id
            gt = config.ground_truth
            assert set(gt.alert_classifications) == {aid}
            cls = gt.alert_classifications[aid]
            if cls == AlertClassification.TRUE_POSITIVE:
                assert gt.true_positive_ids == [aid]
                assert gt.expected_techniques.get(aid)  # TP names ATT&CK techniques
            else:
                assert (gt.false_positive_ids + gt.benign_tp_ids) == [aid]
                assert not gt.expected_techniques.get(aid)

    def test_ransomware_is_deterministic(self):
        """Same seed → identical scenario (id + alert content)."""
        a = RansomwareScenario(seed=7).generate()
        b = RansomwareScenario(seed=7).generate()
        assert a.scenario_id == b.scenario_id
        assert a.alerts[0].raw_log_snippet == b.alerts[0].raw_log_snippet


class TestCloudCompromiseScenario:
    def test_cloud_generates_1_alert(self):
        config = CloudCompromiseScenario(seed=42).generate()
        assert len(config.alerts) == 1
        assert config.task_id == "cloud_compromise"
        assert config.max_steps == 15

    def test_cloud_registered(self):
        assert SCENARIO_REGISTRY.get("cloud_compromise") is CloudCompromiseScenario

    def test_cloud_produces_both_variants(self):
        seen = set()
        for seed in range(24):
            config = CloudCompromiseScenario(seed=seed).generate()
            aid = config.alerts[0].alert_id
            seen.add(config.ground_truth.alert_classifications[aid])
        assert AlertClassification.TRUE_POSITIVE in seen
        assert AlertClassification.FALSE_POSITIVE in seen

    def test_cloud_uses_auth_and_cloudtrail_sources(self):
        # The TP variant's evidence spans the AUTH + CloudTrail log sources.
        config = CloudCompromiseScenario(seed=2).generate()
        aid = config.alerts[0].alert_id
        srcs = config.ground_truth.relevant_log_sources[aid]
        names = {s.value for s in srcs}
        assert {"auth", "cloud_trail"} <= names

    def test_cloud_ground_truth_is_consistent(self):
        for seed in (2, 5):
            config = CloudCompromiseScenario(seed=seed).generate()
            aid = config.alerts[0].alert_id
            gt = config.ground_truth
            assert set(gt.alert_classifications) == {aid}
            cls = gt.alert_classifications[aid]
            if cls == AlertClassification.TRUE_POSITIVE:
                assert gt.true_positive_ids == [aid]
                assert gt.expected_techniques.get(aid)
            else:
                assert gt.false_positive_ids == [aid]

    def test_cloud_is_deterministic(self):
        a = CloudCompromiseScenario(seed=7).generate()
        b = CloudCompromiseScenario(seed=7).generate()
        assert a.scenario_id == b.scenario_id
        assert a.alerts[0].raw_log_snippet == b.alerts[0].raw_log_snippet


def test_scenarios_are_identical_across_processes():
    """A seed must reproduce the same scenario in any process.

    Set iteration order follows ``str`` hashing, which Python randomizes per
    process (PYTHONHASHSEED). Feeding a set into the seeded rng made the same
    seed produce different queues in CI and locally.
    """
    import subprocess
    import sys

    code = (
        "import hashlib; from scenarios import SCENARIO_REGISTRY as R; "
        "print(','.join(hashlib.sha256(R[t](seed=s).generate().model_dump_json().encode()).hexdigest()[:12] "
        "for t in sorted(R) for s in (7, 42)))"
    )
    digests = set()
    for hash_seed in ("0", "1", "4242"):
        env = {**os.environ, "PYTHONHASHSEED": hash_seed}
        out = subprocess.run(
            [sys.executable, "-c", code], cwd=ROOT, env=env, capture_output=True, text=True, check=True
        ).stdout.strip()
        digests.add(out)
    assert len(digests) == 1, "scenario generation depends on PYTHONHASHSEED"
