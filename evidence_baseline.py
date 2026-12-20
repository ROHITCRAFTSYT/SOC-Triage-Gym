"""
Evidence-reading baseline: a fair agent that investigates before it decides.
===========================================================================

``EvidenceAgent`` never sees ground truth. It reads only what the environment
returns to any agent: the alert cards and the results of its own tool calls
(log lines, threat intel, user and asset records). It ignores step rewards and
result messages, since those can reflect the label.
``tests/test_evidence_baseline.py`` checks this by inverting every label and
asserting the agent's actions do not change.

Per alert, within the step budget:

1. query the log sources an analyst would open for that detector type
   (``_SOURCES``, keyed by the card's source system),
2. look up the user, and enrich the first external indicator,
3. score the evidence with a frozen cue lexicon (``MALICIOUS_CUES`` and
   ``BENIGN_CUES``) plus the intel verdict,
4. classify: attack if malicious cues win; otherwise authorised activity
   (benign true positive) when the evidence shows an approval, else a false
   positive.

True positives then get an ATT&CK technique and a response action chosen from
the detector type, and attack steps that share a user, host or IP are
correlated in time order. In team mode Tier-1 escalates every attack, Tier-2
contains and closes each escalated alert, and the Manager reviews and submits.

The lexicon is general SOC knowledge (credential theft tools, MFA fatigue,
unmanaged devices, change tickets, approvals), written before looking at any
label. It will not cover every phrasing a scenario uses, and that is the point:
it measures what careful evidence reading can achieve without the answer key.
"""

from __future__ import annotations

import re
from typing import Any

from models import ScenarioConfig

# Detector type (card source system) -> log sources an analyst opens first.
_SOURCES: dict[str, tuple[str, ...]] = {
    "Email Security Gateway": ("email_gateway", "endpoint", "proxy"),
    "EDR": ("endpoint", "auth", "firewall"),
    "Endpoint Protection": ("endpoint", "firewall"),
    "Identity Provider": ("auth", "cloud_trail"),
    "Active Directory": ("auth", "endpoint"),
    "Network Detection": ("ids", "endpoint", "auth"),
    "DNS Security": ("dns", "proxy", "firewall"),
    "Firewall": ("firewall", "endpoint", "proxy"),
    "DLP": ("endpoint", "proxy", "auth"),
    "CASB": ("cloud_trail", "auth"),
}
_DEFAULT_SOURCES = ("endpoint", "auth")

# Detector title keyword -> ATT&CK technique (public ATT&CK mapping).
_TECHNIQUES: tuple[tuple[str, str], ...] = (
    ("attachment", "T1566.001"),
    ("clicked link", "T1566.002"),
    ("powershell", "T1059.001"),
    ("lsass", "T1003.001"),
    ("scheduled task", "T1053.005"),
    ("file modification", "T1486"),
    ("failed sign-in", "T1110.003"),
    ("unusual location", "T1078"),
    ("off-hours", "T1078"),
    ("privileged group", "T1098"),
    ("remote session", "T1021.001"),
    ("port scan", "T1046"),
    ("newly registered", "T1071.001"),
    ("outbound data", "T1041"),
    ("archive", "T1560.001"),
    ("cloud storage", "T1567.002"),
    ("antivirus", "T1204.002"),
)

# Detector type -> (response action, team-mode containment).
_RESPONSES: dict[str, tuple[str, str]] = {
    "Email Security Gateway": ("block_domain", "block_ioc"),
    "EDR": ("isolate_endpoint", "isolate_host"),
    "Endpoint Protection": ("isolate_endpoint", "isolate_host"),
    "Identity Provider": ("disable_account", "disable_user"),
    "Active Directory": ("disable_account", "disable_user"),
    "Network Detection": ("isolate_endpoint", "isolate_host"),
    "DNS Security": ("block_domain", "block_ioc"),
    "Firewall": ("block_ip", "block_ioc"),
    "DLP": ("disable_account", "disable_user"),
    "CASB": ("disable_account", "disable_user"),
}

MALICIOUS_CUES: tuple[str, ...] = (
    "mimikatz",
    "rclone",
    "psexec",
    "procdump64 -ma lsass",
    "comsvcs",
    "minidump",
    "-enc",
    "encodedcommand",
    "frombase64",
    "iex",
    "downloadstring",
    "invoke-",
    "unregistered",
    "unmanaged",
    "token_replay",
    "impossible travel",
    "python-requests",
    "curl/",
    "wget",
    "inboxrule",
    "deletemessage",
    "forwardto",
    "vps",
    "bulletproof",
    "tor exit",
    "push_approved_after",
    "mfa fatigue",
    "unsigned",
    "signed=false",
    "appdata\\local\\temp",
    "\\temp\\",
    "programdata\\",
    "beacon",
    "c2",
    "vssadmin delete",
    "shadowcopy",
    "ransom",
    ".locked",
    "encrypted",
    "personal",
    "removable",
    "usb",
    "resign",
    "notice period",
    "terminated",
    "competitor",
    "staging",
    "exfil",
    "newly registered",
    "domain age",
    "sni=-",
    "lateral",
    "pass-the-hash",
    "ntlm",
    "dcsync",
    "kerberoast",
    "spray",
    "succeeded after",
    "after hours",
    "first seen",
)
BENIGN_CUES: tuple[str, ...] = (
    "approved",
    "authorized",
    "authorised",
    "change ticket",
    "chg",
    "ticket",
    "maintenance window",
    "scheduled maintenance",
    "signed=true",
    "microsoft corporation",
    "compliant",
    "registered laptop",
    "fido2",
    "mfa=passed",
    "vendor",
    "supplier",
    "simulation",
    "phishing test",
    "awareness",
    "training",
    "pentest",
    "penetration test",
    "red team",
    "backup",
    "sync",
    "asset refresh",
    "travel",
    "on-call",
    "sccm",
    "intune",
    "patch",
    "windows update",
    "macros=blocked",
    "child_processes=0",
    "quarantined",
    "known good",
    "allowlist",
    "allow-list",
    "expected",
    "sanctioned",
    "business",
    "it admin",
    "helpdesk",
    "service desk",
    "inventory scan",
    "vulnerability scan",
    "nessus",
    "qualys",
)
AUTHORIZATION_CUES: tuple[str, ...] = (
    "approved",
    "authorized",
    "authorised",
    "change ticket",
    "chg",
    "ticket",
    "simulation",
    "phishing test",
    "awareness",
    "pentest",
    "penetration test",
    "red team",
    "sanctioned",
    "maintenance",
    "backup",
    "sccm",
    "intune",
    "inventory scan",
    "vulnerability scan",
    "nessus",
    "qualys",
    "it admin",
    "helpdesk",
    "service desk",
)
_EXTERNAL_KINDS = ("ip", "domain", "url", "file_hash", "email")
_INTEL_MALICIOUS_SCORE = 70


def _hits(text: str, cues: tuple[str, ...]) -> int:
    return sum(1 for cue in cues if cue in text)


def _is_external(kind: str, value: str) -> bool:
    if kind != "ip":
        return True
    return not re.match(r"^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)", value)


class _AlertCase:
    """What the agent has learned about one alert."""

    def __init__(self, alert: dict[str, Any]) -> None:
        self.alert = alert
        self.text: list[str] = []
        self.intel_score = 0
        self.pending: list[dict[str, Any]] = []
        self.decided = False

    def verdict(self) -> str:
        blob = " ".join(self.text).lower()
        score = _hits(blob, MALICIOUS_CUES) - _hits(blob, BENIGN_CUES) + self.intel_score
        if score > 0:
            return "true_positive"
        return "benign_true_positive" if _hits(blob, AUTHORIZATION_CUES) else "false_positive"


class EvidenceAgent:
    """Fair baseline: investigates each alert, decides from evidence only."""

    name = "evidence"

    def __init__(self) -> None:
        self._cases: dict[str, _AlertCase] = {}
        self._plan: list[dict[str, Any]] = []
        self._current: str | None = None
        self._last: dict[str, Any] | None = None
        self._mode = "tier1_solo"
        self._budget = 0
        self._phase_done: set[str] = set()
        self._order: list[str] = []
        self._followups: list[dict[str, Any]] = []
        self._correlated = False
        self._role_plan: list[dict[str, Any]] = []

    # The config is accepted for interface compatibility and never read.
    def reset(self, task_id: str, seed: int, mode: str, config: ScenarioConfig | None) -> None:
        self.__init__()
        self._mode = mode

    # ------------------------------------------------------------------
    # Observation intake
    # ------------------------------------------------------------------

    def _absorb(self, obs: dict[str, Any]) -> None:
        """Attach the last tool result to the alert it was gathered for."""
        if self._last is None or self._current is None:
            return
        case = self._cases.get(self._current)
        if case is None:
            return
        for entry in obs.get("log_results") or []:
            case.text.append(str(entry.get("raw") or entry.get("message") or ""))
            case.text.append(" ".join(f"{k}={v}" for k, v in (entry.get("details") or {}).items()))
        for intel in obs.get("enrichment_results") or []:
            if intel.get("malicious") and (intel.get("threat_score") or 0) >= _INTEL_MALICIOUS_SCORE:
                case.intel_score += 2
            elif intel.get("malicious"):
                case.intel_score += 1
            case.text.append(" ".join(str(t) for t in intel.get("tags") or []))
            case.text.append(" ".join(str(intel.get(k) or "") for k in ("threat_type", "whois_info")))
        user = obs.get("user_info")
        if user:
            case.text.extend(str(a) for a in user.get("recent_actions") or [])
        asset = obs.get("asset_info")
        if asset:
            case.text.append(str(asset.get("recent_activity_summary") or ""))
            case.text.append(" ".join(str(t) for t in asset.get("tags") or []))
        self._last = None

    # ------------------------------------------------------------------
    # Planning
    # ------------------------------------------------------------------

    def _evidence_steps(self, alert: dict[str, Any], per_alert: int, solo: bool) -> list[dict[str, Any]]:
        aid = alert["alert_id"]
        indicators = alert.get("indicators") or {}
        sources = _SOURCES.get(alert.get("source_system") or "", _DEFAULT_SOURCES)
        steps: list[dict[str, Any]] = [{"action_type": "query_logs", "log_source": sources[0], "query_alert_id": aid}]
        users = indicators.get("user") or []
        if users:
            steps.append({"action_type": "check_user", "username": users[0]})
        external = [(k, v) for k in _EXTERNAL_KINDS for v in indicators.get(k) or [] if _is_external(k, v)]
        if external:
            kind, value = external[0]
            steps.append(
                {"action_type": "enrich_indicator", "indicator": value, "indicator_type": kind, "query_alert_id": aid}
            )
        steps.extend({"action_type": "query_logs", "log_source": s, "query_alert_id": aid} for s in sources[1:])
        return steps[: max(1, per_alert)]

    def _triage_plan(self, alerts: list[dict[str, Any]], budget: int, solo: bool) -> None:
        n = len(alerts) or 1
        # Reserve a classify per alert, ~0.6 follow-up actions per alert for
        # attacks (technique, response or escalation), and the hand-off.
        per_alert = int((budget - n - 0.6 * n - 1) // n)
        self._cases = {a["alert_id"]: _AlertCase(a) for a in alerts}
        for alert in alerts:
            self._cases[alert["alert_id"]].pending = self._evidence_steps(alert, per_alert, solo)
        self._order = [a["alert_id"] for a in alerts]

    # ------------------------------------------------------------------
    # Acting
    # ------------------------------------------------------------------

    def act(self, obs: dict[str, Any]) -> dict[str, Any]:
        self._absorb(obs)
        role = obs.get("current_role")
        if role in ("tier2", "manager"):
            return self._team_followup(obs, role)
        if not self._cases:
            solo = role is None
            budget = int(0.75 * (obs.get("investigation_budget") or 0)) if solo else 38
            self._triage_plan(obs.get("alert_queue") or [], budget, solo)
        return self._with_role(self._tier1_step(), role)

    def _tier1_step(self) -> dict[str, Any]:
        for aid in self._order:
            case = self._cases[aid]
            if case.pending:
                step = case.pending.pop(0)
                self._current, self._last = aid, step
                return step
            if not case.decided:
                case.decided = True
                label = case.verdict()
                if label == "true_positive":
                    self._followups.extend(self._attack_followups(case))
                return {"action_type": "classify_alert", "alert_id": aid, "classification": label, "confidence": 0.7}
        if not self._correlated:
            self._correlated = True
            self._followups = self._correlations() + self._followups
        if self._followups:
            return self._followups.pop(0)
        return {"action_type": "phase_complete" if self._mode == "team" else "submit_investigation"}

    def _attack_followups(self, case: _AlertCase) -> list[dict[str, Any]]:
        alert = case.alert
        aid = alert["alert_id"]
        if self._mode == "team":
            return [
                {
                    "action_type": "escalate_to_tier2",
                    "alert_id": aid,
                    "escalation_severity": "high",
                    "justification": "Evidence indicates malicious activity",
                }
            ]
        title = (alert.get("title") or "").lower()
        steps: list[dict[str, Any]] = []
        technique = next((t for key, t in _TECHNIQUES if key in title), None)
        if technique:
            steps.append({"action_type": "map_technique", "alert_id": aid, "technique_id": technique})
        response = _RESPONSES.get(alert.get("source_system") or "")
        if response:
            steps.append({"action_type": "recommend_action", "alert_id": aid, "response_action": response[0]})
        return steps

    def _correlations(self) -> list[dict[str, Any]]:
        """Link attack verdicts that share a user, host or IP, in time order."""
        if self._mode == "team":
            return []
        attacks = [c.alert for c in self._cases.values() if c.verdict() == "true_positive"]
        attacks.sort(key=lambda a: a.get("timestamp") or "")
        pairs: list[dict[str, Any]] = []
        for a, b in zip(attacks, attacks[1:], strict=False):
            ents_a = {v for k in ("user", "hostname", "ip") for v in (a.get("indicators") or {}).get(k) or []}
            ents_b = {v for k in ("user", "hostname", "ip") for v in (b.get("indicators") or {}).get(k) or []}
            if ents_a & ents_b:
                pairs.append(
                    {"action_type": "correlate_alerts", "alert_id_a": a["alert_id"], "alert_id_b": b["alert_id"]}
                )
        return pairs

    # ------------------------------------------------------------------
    # Team mode: Tier-2 and Manager
    # ------------------------------------------------------------------

    def _team_followup(self, obs: dict[str, Any], role: str) -> dict[str, Any]:
        if role not in self._phase_done:
            self._phase_done.add(role)
            self._role_plan = self._tier2_plan(obs) if role == "tier2" else self._manager_plan(obs)
        if self._role_plan:
            return self._with_role(self._role_plan.pop(0), role)
        final = "phase_complete" if role == "tier2" else "submit_investigation"
        return self._with_role({"action_type": final}, role)

    def _tier2_plan(self, obs: dict[str, Any]) -> list[dict[str, Any]]:
        plan: list[dict[str, Any]] = []
        escalated = {t.get("alert_id") for t in obs.get("tickets") or []}
        for alert in obs.get("alert_queue") or []:
            aid = alert["alert_id"]
            if escalated and aid not in escalated:
                continue
            indicators = alert.get("indicators") or {}
            containment = _RESPONSES.get(alert.get("source_system") or "", ("", "block_ioc"))[1]
            step: dict[str, Any] = {"action_type": containment, "alert_id": aid}
            if containment == "isolate_host":
                step["target_host"] = (indicators.get("hostname") or ["unknown-host"])[0]
            elif containment == "disable_user":
                step["target_user"] = (indicators.get("user") or ["unknown-user"])[0]
            else:
                external = [v for k in ("domain", "ip") for v in indicators.get(k) or [] if _is_external(k, v)]
                if not external:
                    continue
                step["target_ioc"] = external[0]
            plan.append(step)
            plan.append({"action_type": "close_case", "alert_id": aid, "justification": "Contained"})
        return plan

    def _manager_plan(self, obs: dict[str, Any]) -> list[dict[str, Any]]:
        return [
            {"action_type": "review_decision", "ticket_id": t["ticket_id"], "alert_id": t.get("alert_id")}
            for t in obs.get("tickets") or []
            if t.get("ticket_id")
        ]

    def _with_role(self, action: dict[str, Any], role: str | None) -> dict[str, Any]:
        if role:
            action = {**action, "role": role}
        return action
