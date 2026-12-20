"""
Shortcut probes: does the benchmark leak its labels?
=====================================================

A triage benchmark is only worth training on if the answer has to come from
the investigation. These two agents never investigate. Each looks at one
alert at a time, classifies it from surface features of the alert card, and
submits:

* ``severity`` — the one-line rule "HIGH or CRITICAL means attack".
* ``keyword``  — a bag-of-words verdict over the alert's title, description
  and raw log snippet (everything visible without a single tool call).

If either one scores close to the ground-truth oracle, the labels are
recoverable from surface cues and a policy trained on the task will learn the
cue, not the job. ``tests/test_shortcuts.py`` fails the build when that
happens; ``python shortcuts.py`` prints the full report.

Both rules are fixed and must not be tuned against current scenarios. The
keyword lexicon was written against the scenario text as it stood before the
label-leak fix, so "after" numbers measure the fix rather than re-tuning.
"""

from __future__ import annotations

import argparse
import re
import sys
from dataclasses import dataclass
from typing import Any

from models import AlertClassification

ATTACK = AlertClassification.TRUE_POSITIVE.value
NOT_ATTACK = AlertClassification.FALSE_POSITIVE.value

# Words a SOC analyst reads as "this is fine" / "this is bad". Frozen.
BENIGN_CUES: tuple[str, ...] = (
    "false positive",
    "expected",
    "legitimate",
    "scheduled",
    "maintenance",
    "approved",
    "backup",
    "newsletter",
    "known",
    "benign",
    "batch",
    "automation",
    "rotation",
    "marketing",
    "scanner",
    "vendor",
    "saas",
    "cdn",
    "penetration test",
    "pass",
    "config issue",
    "installer",
    "developer tool",
    "heuristic",
    "timezone",
)
ATTACK_CUES: tuple[str, ...] = (
    "malicious",
    "malware",
    "ransom",
    "encrypt",
    "exfil",
    "c2",
    "command-and-control",
    "beacon",
    "mimikatz",
    "lsass",
    "credential dump",
    "credential",
    "-enc",
    ".exe",
    "fail",
    "tor ",
    "impossible travel",
    "shadow cop",
    "lateral",
    "unauthorized",
    "privilege escalation",
    "suspicious",
    "phishing",
    "exploit",
    "brute",
    "public",
    "disabled",
    "persistence",
)


def _count(text: str, cues: tuple[str, ...]) -> int:
    return sum(1 for cue in cues if cue in text)


def keyword_verdict(alert: dict[str, Any]) -> str:
    text = " ".join(str(alert.get(k) or "") for k in ("title", "description", "raw_log_snippet")).lower()
    text = re.sub(r"\s+", " ", text)
    return ATTACK if _count(text, ATTACK_CUES) > _count(text, BENIGN_CUES) else NOT_ATTACK


def severity_verdict(alert: dict[str, Any]) -> str:
    return ATTACK if str(alert.get("severity", "")).lower() in ("high", "critical") else NOT_ATTACK


class _SurfaceAgent:
    """Classify every alert from its card alone, then end the episode."""

    name = "surface"

    def __init__(self) -> None:
        self._done: set[str] = set()

    def verdict(self, alert: dict[str, Any]) -> str:  # pragma: no cover - abstract
        raise NotImplementedError

    def reset(self, task_id: str, seed: int, mode: str, config: Any) -> None:
        self._done = set()

    def act(self, obs: dict[str, Any]) -> dict[str, Any]:
        role = obs.get("current_role")
        if role in ("tier2",):
            return {"action_type": "phase_complete", "role": role}
        if role == "manager":
            return {"action_type": "submit_investigation", "role": role}
        for alert in obs.get("alert_queue") or []:
            aid = alert["alert_id"]
            if aid in self._done:
                continue
            self._done.add(aid)
            action = {
                "action_type": "classify_alert",
                "alert_id": aid,
                "classification": self.verdict(alert),
                "confidence": 0.9,
            }
            if role:
                action["role"] = role
            return action
        if role == "tier1":
            return {"action_type": "phase_complete", "role": role}
        return {"action_type": "submit_investigation"}


class SeverityRuleAgent(_SurfaceAgent):
    """'HIGH or CRITICAL means attack.' No investigation."""

    name = "severity"

    def verdict(self, alert: dict[str, Any]) -> str:
        return severity_verdict(alert)


class KeywordAgent(_SurfaceAgent):
    """Bag-of-words verdict over the alert card. No investigation."""

    name = "keyword"

    def verdict(self, alert: dict[str, Any]) -> str:
        return keyword_verdict(alert)


# ---------------------------------------------------------------------------
# Leakage measurement
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class LabelAccuracy:
    """Binary attack-vs-not agreement between a policy's calls and ground truth."""

    correct: int
    total: int
    attack_calls: int
    attack_calls_right: int
    attacks: int
    attacks_found: int

    @property
    def accuracy(self) -> float:
        return self.correct / self.total if self.total else 0.0

    @property
    def attack_precision(self) -> float:
        """Share of 'attack' calls that were attacks (the figure surface rules inflate)."""
        return self.attack_calls_right / self.attack_calls if self.attack_calls else 0.0

    @property
    def attack_recall(self) -> float:
        return self.attacks_found / self.attacks if self.attacks else 1.0


def label_accuracy(task_id: str, seed: int, calls: dict[str, str]) -> LabelAccuracy:
    """Score ``calls`` (alert_id -> classification) against the scenario's labels."""
    from scenarios import SCENARIO_REGISTRY

    gt = SCENARIO_REGISTRY[task_id](seed=seed).generate().ground_truth
    correct = attack_calls = attack_calls_right = attacks = attacks_found = 0
    for aid, label in gt.alert_classifications.items():
        is_attack = label == AlertClassification.TRUE_POSITIVE
        said_attack = calls.get(aid) == ATTACK
        attacks += is_attack
        attack_calls += said_attack
        attack_calls_right += said_attack and is_attack
        attacks_found += said_attack and is_attack
        correct += said_attack == is_attack and aid in calls
    return LabelAccuracy(
        correct, len(gt.alert_classifications), attack_calls, attack_calls_right, attacks, attacks_found
    )


def leakage_report(tasks: list[str], seeds: list[int], agents: tuple[str, ...]) -> dict[str, dict[str, dict]]:
    """Per task and agent: mean task score and pooled label accuracy over ``seeds``."""
    from baselines import TEAM_TASKS, make_agent, run_episode

    report: dict[str, dict[str, dict]] = {}
    for task in tasks:
        report[task] = {}
        for name in agents:
            # The solo oracle cannot play team mode; its team counterpart stands in.
            agent_name = "team_oracle" if name == "oracle" and task in TEAM_TASKS else name
            scores, pooled = [], [0, 0, 0, 0, 0, 0]
            for seed in seeds:
                result = run_episode(make_agent(agent_name), task, seed)
                scores.append(result.score)
                acc = label_accuracy(task, seed, result.classifications)
                for i, v in enumerate(
                    (acc.correct, acc.total, acc.attack_calls, acc.attack_calls_right, acc.attacks, acc.attacks_found)
                ):
                    pooled[i] += v
            acc = LabelAccuracy(*pooled)
            report[task][name] = {
                "score": sum(scores) / len(scores),
                "accuracy": acc.accuracy,
                "majority_accuracy": max(acc.attacks, acc.total - acc.attacks) / acc.total if acc.total else 0.0,
                "attack_precision": acc.attack_precision,
                "attack_recall": acc.attack_recall,
            }
    return report


def render(report: dict[str, dict[str, dict]], agents: tuple[str, ...]) -> str:
    head = "| Task | " + " | ".join(f"`{a}` score / acc / atk-prec" for a in agents) + " |"
    lines = [head, "|---|" + "---:|" * len(agents)]
    for task, row in report.items():
        cells = []
        for a in agents:
            r = row.get(a)
            cells.append(
                "n/a" if r is None else f"{r['score']:.3f} / {r['accuracy']:.0%} / {r['attack_precision']:.0%}"
            )
        lines.append(f"| `{task}` | " + " | ".join(cells) + " |")
    return "\n".join(lines)


def parse_seeds(spec: str) -> list[int]:
    """``"1,2,5-8"`` -> ``[1, 2, 5, 6, 7, 8]`` (ranges are inclusive)."""
    seeds: list[int] = []
    for part in spec.split(","):
        lo, sep, hi = part.strip().partition("-")
        seeds.extend(range(int(lo), int(hi) + 1) if sep else [int(lo)])
    return seeds


def main(argv: list[str] | None = None) -> int:
    from baselines import SOLO_TASKS, TEAM_TASKS

    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8")  # type: ignore[attr-defined]
        except (AttributeError, ValueError):
            pass
    parser = argparse.ArgumentParser(description="Measure label leakage via surface-cue shortcut agents.")
    parser.add_argument("--tasks", default=",".join(SOLO_TASKS + TEAM_TASKS))
    parser.add_argument("--seeds", default="42,123,256,789,1024", help="Comma list; ranges like 100-119 allowed")
    args = parser.parse_args(argv)
    agents = ("severity", "keyword", "evidence", "oracle")
    report = leakage_report(args.tasks.split(","), parse_seeds(args.seeds), agents)
    print(render(report, agents))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())


# ---------------------------------------------------------------------------
# Learned card-only probe (upper bound on surface leakage)
# ---------------------------------------------------------------------------


def _card_tokens(alert: dict[str, Any]) -> list[str]:
    """Words, their shapes (aaaa-9999.aaa) and indicator-type markers from the card."""
    text = " ".join(str(alert.get(k) or "") for k in ("title", "description", "raw_log_snippet", "rule_triggered"))
    words = re.findall(r"[A-Za-z0-9_.\-@:/]+", text.lower())
    shapes = [re.sub(r"(.)\1+", r"\1", re.sub(r"[a-z]", "a", re.sub(r"\d", "9", w))) for w in words]
    kinds = [f"ind:{k}:{len(v)}" for k, v in sorted((alert.get("indicators") or {}).items())]
    return words + [f"shape:{s}" for s in shapes] + kinds + [f"sev:{alert.get('severity')}"]


class CardNaiveBayes:
    """Multinomial naive Bayes over card tokens: attack vs. not attack."""

    def __init__(self) -> None:
        self.counts: dict[bool, dict[str, int]] = {True: {}, False: {}}
        self.totals = {True: 0, False: 0}
        self.priors = {True: 0, False: 0}
        self.vocab: set[str] = set()

    def fit(self, alerts: list[dict[str, Any]], labels: list[bool]) -> CardNaiveBayes:
        for alert, y in zip(alerts, labels, strict=True):
            self.priors[y] += 1
            for tok in _card_tokens(alert):
                self.counts[y][tok] = self.counts[y].get(tok, 0) + 1
                self.totals[y] += 1
                self.vocab.add(tok)
        return self

    def predict(self, alert: dict[str, Any]) -> bool:
        import math

        n = sum(self.priors.values()) or 1
        v = len(self.vocab) or 1
        scores = {}
        for y in (True, False):
            s = math.log((self.priors[y] + 1) / (n + 2))
            for tok in _card_tokens(alert):
                if tok in self.vocab:
                    s += math.log((self.counts[y].get(tok, 0) + 1) / (self.totals[y] + v))
            scores[y] = s
        return scores[True] > scores[False]


def learned_probe_accuracy(task_id: str, train_seeds: range, test_seeds: range) -> tuple[float, float]:
    """Train on cards from ``train_seeds``; return (accuracy, majority-class accuracy) on ``test_seeds``."""
    from scenarios import SCENARIO_REGISTRY

    def cards(seeds: range) -> tuple[list[dict[str, Any]], list[bool]]:
        xs, ys = [], []
        for seed in seeds:
            cfg = SCENARIO_REGISTRY[task_id](seed=seed).generate()
            for alert in cfg.alerts:
                xs.append(alert.model_dump(mode="json"))
                ys.append(cfg.ground_truth.alert_classifications[alert.alert_id] == AlertClassification.TRUE_POSITIVE)
        return xs, ys

    xs, ys = cards(train_seeds)
    model = CardNaiveBayes().fit(xs, ys)
    tx, ty = cards(test_seeds)
    acc = sum(model.predict(x) == y for x, y in zip(tx, ty, strict=True)) / len(ty)
    majority = max(sum(ty), len(ty) - sum(ty)) / len(ty)
    return acc, majority
