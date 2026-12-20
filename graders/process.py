"""
Process score: was each verdict backed by evidence gathered before it?
=====================================================================

The outcome graders check *what* the agent concluded. This module checks
*how*: for every alert, which decisive evidence the agent looked at before its
verdict, and whether a changed verdict was backed by new evidence.

The environment records an ordered evidence trail (``EvidenceEvent``); nothing
here reads the observation, so the wire schema is unchanged.

Per alert:

* **informed** (0.5): at least one decisive check before the verdict. A check
  is decisive when it targets this alert's evidence: a log source that holds
  its deciding events, threat intel on one of its indicators, its user or
  host record, or a correlation with an alert on the same attack chain.
* **depth** (0.3): two decisive checks earn full depth. Queue budgets allow
  about two checks per alert, so more is not required.
* **precision** (0.2): decisive log queries over all log queries aimed at the
  alert. Querying every source to be safe costs this share.

An alert whose verdict changed with no decisive check between the two
verdicts scores 0: a revision must come from evidence, not from reward
feedback. Unclassified alerts score 0. The episode score is the mean over the
queue, so doing nothing scores 0.

Only tasks in ``PROCESS_SCORED_TASKS`` blend this in. ``cloud_compromise`` and
``apt_campaign`` are frozen for an external evaluation and are not scored on
process.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

from models import ScenarioConfig

PROCESS_SCORED_TASKS = frozenset(
    {
        "phishing",
        "ransomware",
        "lateral_movement",
        "queue_management",
        "insider_threat",
        "team_phishing_escalation",
        "team_lateral_team",
    }
)
PROCESS_WEIGHT = 0.25  # share of the task score that comes from process

INFORMED_WEIGHT = 0.5
DEPTH_WEIGHT = 0.3
PRECISION_WEIGHT = 0.2
FULL_DEPTH_CHECKS = 2

# Event kinds recorded by the environment.
LOGS = "logs"  # alert_id = queried alert, value = log source
INTEL = "intel"  # value = indicator
USER = "user"  # value = username
ASSET = "asset"  # value = hostname
CORRELATE = "correlate"  # alert_id = one alert, value = the other
VERDICT = "verdict"  # alert_id = classified alert, value = label


@dataclass(frozen=True)
class EvidenceEvent:
    step: int
    kind: str
    alert_id: str | None
    value: str


@dataclass(frozen=True)
class AlertProcess:
    alert_id: str
    score: float
    decisive_checks: int
    precision: float
    unsupported_revision: bool
    checks_after_verdict: int


def _chain_partners(config: ScenarioConfig) -> dict[str, set[str]]:
    gt = config.ground_truth
    chains = list(gt.attack_chain_ids) + ([gt.kill_chain_order] if gt.kill_chain_order else [])
    partners: dict[str, set[str]] = {}
    for chain in chains:
        for aid in chain:
            partners.setdefault(aid, set()).update(a for a in chain if a != aid)
    return partners


def _decisive(event: EvidenceEvent, alert, config: ScenarioConfig, partners: set[str]) -> bool:
    gt = config.ground_truth
    aid = alert.alert_id
    indicators = alert.indicators or {}
    if event.kind == LOGS:
        relevant = {s.value for s in gt.relevant_log_sources.get(aid, [])}
        return event.alert_id == aid and event.value in relevant
    if event.kind == INTEL:
        return any(event.value in values for values in indicators.values())
    if event.kind == USER:
        return event.value in indicators.get("user", [])
    if event.kind == ASSET:
        return event.value in indicators.get("hostname", [])
    if event.kind == CORRELATE:
        other = event.value if event.alert_id == aid else event.alert_id if event.value == aid else None
        return other is not None and other in partners
    return False


def _aimed_at(event: EvidenceEvent, alert, config: ScenarioConfig, partners: set[str]) -> bool:
    """Checks counted in precision's denominator: anything aimed at this alert."""
    if event.kind == LOGS:
        return event.alert_id == alert.alert_id
    return _decisive(event, alert, config, partners)


def score_alert(alert, trail: list[EvidenceEvent], config: ScenarioConfig, partners: set[str]) -> AlertProcess:
    aid = alert.alert_id
    verdicts = [e for e in trail if e.kind == VERDICT and e.alert_id == aid]
    if not verdicts:
        return AlertProcess(aid, 0.0, 0, 0.0, False, 0)
    final = verdicts[-1].step
    checks = [e for e in trail if e.kind != VERDICT]
    before = [e for e in checks if e.step < final]
    decisive = {
        (e.kind, e.alert_id if e.kind == LOGS else None, e.value)
        for e in before
        if _decisive(e, alert, config, partners)
    }
    log_queries = {e.value for e in before if e.kind == LOGS and e.alert_id == aid}
    decisive_logs = {key[2] for key in decisive if key[0] == LOGS}
    precision = len(decisive_logs) / len(log_queries) if log_queries else (1.0 if decisive else 0.0)
    after = sum(1 for e in checks if e.step > final and _aimed_at(e, alert, config, partners))

    unsupported = False
    for prev, cur in zip(verdicts, verdicts[1:], strict=False):
        if prev.value == cur.value:
            continue
        between = [e for e in checks if prev.step < e.step < cur.step]
        if not any(_decisive(e, alert, config, partners) for e in between):
            unsupported = True
            break

    if unsupported or not decisive:
        score = 0.0
    else:
        depth = min(len(decisive), FULL_DEPTH_CHECKS) / FULL_DEPTH_CHECKS
        score = INFORMED_WEIGHT + DEPTH_WEIGHT * depth + PRECISION_WEIGHT * precision
    return AlertProcess(aid, round(score, 4), len(decisive), round(precision, 4), unsupported, after)


def process_score(config: ScenarioConfig, trail: Iterable[EvidenceEvent]) -> tuple[float, dict]:
    """Mean per-alert process score in [0, 1], plus a breakdown."""
    events = sorted(trail, key=lambda e: e.step)
    partners = _chain_partners(config)
    per_alert = [score_alert(a, events, config, partners.get(a.alert_id, set())) for a in config.alerts]
    if not per_alert:
        return 0.0, {}
    n = len(per_alert)
    score = sum(p.score for p in per_alert) / n
    breakdown = {
        "process": round(score, 4),
        "process_informed_share": round(sum(p.decisive_checks > 0 for p in per_alert) / n, 4),
        "process_mean_decisive_checks": round(sum(p.decisive_checks for p in per_alert) / n, 4),
        "process_unsupported_revisions": sum(p.unsupported_revision for p in per_alert),
        "process_checks_after_verdict": sum(p.checks_after_verdict for p in per_alert),
    }
    return score, breakdown


def blend(task_id: str, outcome: float, config: ScenarioConfig, trail: Iterable[EvidenceEvent]) -> tuple[float, dict]:
    """Task score with process blended in, for process-scored tasks only."""
    if task_id not in PROCESS_SCORED_TASKS:
        return outcome, {}
    process, breakdown = process_score(config, trail)
    score = (1 - PROCESS_WEIGHT) * outcome + PROCESS_WEIGHT * process
    return score, {"outcome": round(outcome, 4), **breakdown}
