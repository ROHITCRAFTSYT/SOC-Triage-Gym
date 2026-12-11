"""
Phishing triage (easy, single alert).
=====================================

One email alert from the catalog's email detectors (active-content
attachment, or a user clicking a link). The seed decides the detector, the
entities, whether threat intel knows the infrastructure, and the label:

* malicious twin: execution chain on the endpoint, C2 lookups, or a sign-in
  from attacker infrastructure after the click;
* benign twin: a long-standing supplier's invoice opened in Protected View,
  or an internal phishing-simulation campaign.

The card is identical in form for both twins, and severity is noise around
the detector's base level. The verdict is in the logs and directories.

The previous hand-written generator (verdict in the title, severity equal to
the label) is kept in ``scenarios/v1/phishing.py`` because the frozen
``apt_campaign`` task is built from it.
"""

from models import ScenarioConfig
from scenarios.base import BaseScenario
from scenarios.catalog import single_alert
from scenarios.catalog.rules_endpoint import EMAIL_ATTACHMENT, EMAIL_URL_CLICK


class PhishingScenario(BaseScenario):
    """Easy task: single phishing alert triage."""

    MAX_STEPS = 15

    def generate(self) -> ScenarioConfig:
        return single_alert(
            self,
            task_id="phishing",
            rules=(EMAIL_ATTACHMENT, EMAIL_URL_CLICK),
            p_malicious=0.55,
            max_steps=self.MAX_STEPS,
            description="Single email alert. Decide from endpoint, DNS, proxy and sign-in evidence.",
        )
