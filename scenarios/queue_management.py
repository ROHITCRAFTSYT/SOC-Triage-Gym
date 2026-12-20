"""
Alert queue management under noise (hard).
==========================================

About 20 alerts: two external attack chains (4-6 true positives in total)
and 12-17 benign alerts, each a false positive or an authorised activity
(benign true positive) depending on its detector. Noise is drawn from the
same detector distribution as the attacks, so a detector name or a severity
level says nothing about the label. Seeds change the attack paths, the noise mix and the timeline.
"""

from models import ScenarioConfig
from scenarios.base import BaseScenario
from scenarios.catalog import QueueSpec, compose


class QueueManagementScenario(BaseScenario):
    """Hard task: ~20-alert mixed queue."""

    MAX_STEPS = 60
    SPEC = QueueSpec(chains=(2, 2), chain_length=(2, 3), noise=(12, 17))

    def generate(self) -> ScenarioConfig:
        return compose(
            self,
            task_id="queue_management",
            spec=self.SPEC,
            max_steps=self.MAX_STEPS,
            description="Mixed queue with two hidden attack chains among look-alike noise.",
        )
