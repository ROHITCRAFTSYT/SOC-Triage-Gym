"""
Insider threat investigation (expert).
======================================

About 30 alerts hiding three chains: two insider paths (off-hours access,
bulk collection, upload to personal storage or removable media) and one
external intrusion, plus 18-23 benign alerts (false positives and
authorised activity) drawn from the same detectors. Insider evidence is mostly in the user directory (HR status,
approvals) and proxy/endpoint logs; the detections themselves look exactly
like the approved data movement that surrounds them.

The v1 generator is in ``scenarios/v1/insider_threat.py`` for ``apt_campaign``.
"""

from models import ScenarioConfig
from scenarios.base import BaseScenario
from scenarios.catalog import QueueSpec, compose


class InsiderThreatScenario(BaseScenario):
    """Expert task: ~30-alert queue with insider and external chains."""

    MAX_STEPS = 80
    SPEC = QueueSpec(chains=(1, 1), chain_length=(3, 4), insider_chains=(2, 2), noise=(18, 23))

    def generate(self) -> ScenarioConfig:
        return compose(
            self,
            task_id="insider_threat",
            spec=self.SPEC,
            max_steps=self.MAX_STEPS,
            description="Thirty alerts; three chains (two insider, one external) among approved look-alike activity.",
        )
