"""
Team phishing escalation (easy, team mode).
==========================================

One email alert from the catalog's email detectors, played by a team:
Tier-1 triages and decides whether to escalate, Tier-2 contains, the SOC
Manager reviews. The seed decides the detector, the entities and the label.
On a malicious twin the right play is escalate -> contain; on a benign twin
it is to close the case at Tier-1 without escalating.
"""

from models import ScenarioConfig
from scenarios.base import BaseScenario
from scenarios.catalog import single_alert
from scenarios.catalog.rules_endpoint import EMAIL_ATTACHMENT, EMAIL_URL_CLICK
from scenarios.catalog.team import add_team_ground_truth


class TeamPhishingEscalationScenario(BaseScenario):
    """Team-mode phishing: escalate only if the evidence says it is real."""

    MAX_STEPS = 68

    def generate(self) -> ScenarioConfig:
        config = single_alert(
            self,
            task_id="team_phishing_escalation",
            rules=(EMAIL_ATTACHMENT, EMAIL_URL_CLICK),
            p_malicious=0.6,
            max_steps=self.MAX_STEPS,
            description="Team-mode email alert: Tier-1 decides on escalation, Tier-2 contains, Manager reviews.",
        )
        return add_team_ground_truth(config)
