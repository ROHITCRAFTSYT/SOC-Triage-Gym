"""
Ransomware triage (easy, single alert).
=======================================

One high-rate file-modification alert. The malicious twin renames files to a
ransom extension, deletes shadow copies and drops a note; the benign twin is
a signed backup agent writing to the backup volume inside its policy window.
Both twins show the same card; only the endpoint telemetry, threat intel and
asset record tell them apart.
"""

from models import ScenarioConfig
from scenarios.base import BaseScenario
from scenarios.catalog import single_alert
from scenarios.catalog.rules_endpoint import EDR_MASS_MODIFY


class RansomwareScenario(BaseScenario):
    """Easy task: single endpoint ransomware alert triage."""

    MAX_STEPS = 15

    def generate(self) -> ScenarioConfig:
        return single_alert(
            self,
            task_id="ransomware",
            rules=(EDR_MASS_MODIFY,),
            p_malicious=0.55,
            max_steps=self.MAX_STEPS,
            description="Single file-modification burst. Decide from endpoint telemetry and the asset record.",
        )
