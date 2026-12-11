"""Team-mode ground truth on top of a catalog-built queue.

Team episodes need three extra answers besides the labels:

* ``required_escalations``: true positives Tier-1 must hand to Tier-2. These
  are the alerts where containment needs Tier-2 tools: credential access,
  lateral movement and the objective (data theft, encryption). Initial-access
  and foothold alerts are TPs too, but Tier-1 response covers them.
* ``required_containments``: the Tier-2 action per escalated alert, derived
  from the detector family (endpoint -> isolate_host, identity ->
  disable_user, network/data with an external IOC -> block_ioc).
* ``expected_manager_flags``: the chain step a hurried Tier-1 is most likely
  to dismiss: the lowest-severity true positive that is not a required
  escalation. The Manager is rewarded for catching it.

None of this is visible to the agent; it only grades the team's decisions.
"""

from __future__ import annotations

from models import ScenarioConfig
from scenarios.catalog import RULES_BY_ID, TP

_TIER2_STAGES = {
    "EDR_LSASS_ACCESS",
    "IAM_PRIV_GROUP_ADD",
    "NET_NEW_REMOTE_SESSION",
    "NET_INTERNAL_SCAN",
    "AUTH_OFF_HOURS",
    "DLP_LARGE_ARCHIVE",
    "NET_LARGE_EGRESS",
    "DLP_CLOUD_UPLOAD",
    "CASB_BULK_DOWNLOAD",
    "EDR_MASS_FILE_MOD",
}
_SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def _containment(rule_id: str, indicators: dict[str, list[str]]) -> list[str]:
    family = RULES_BY_ID[rule_id].family
    if family == "identity":
        return ["disable_user"]
    if family == "endpoint":
        return ["isolate_host"]
    if indicators.get("ip") or indicators.get("domain"):
        return ["block_ioc"]
    return ["isolate_host"]


def add_team_ground_truth(config: ScenarioConfig) -> ScenarioConfig:
    """Return a copy of ``config`` with team escalation/containment/flag answers filled in."""
    gt = config.ground_truth
    alerts = {a.alert_id: a for a in config.alerts}
    tps = [aid for aid, label in gt.alert_classifications.items() if label == TP]
    escalate = [aid for aid in tps if alerts[aid].rule_triggered in _TIER2_STAGES]
    if tps and not escalate:
        # Single-alert team task: a confirmed attack always goes to Tier-2.
        escalate = list(tps)
    containments = {aid: _containment(alerts[aid].rule_triggered, alerts[aid].indicators) for aid in escalate}
    candidates = [aid for aid in tps if aid not in escalate]
    flags = []
    if candidates:
        flags = [min(candidates, key=lambda aid: (_SEVERITY_RANK[alerts[aid].severity.value], aid))]
    new_gt = gt.model_copy(
        update={
            "required_escalations": escalate,
            "required_containments": containments,
            "expected_manager_flags": flags,
        }
    )
    return config.model_copy(update={"ground_truth": new_gt})
