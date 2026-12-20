"""
Team lateral movement (medium, team mode).
=========================================

About eight alerts: one attack path of 4-5 detections and 3-5 benign twins.
Tier-1 triages the queue and escalates the alerts that need Tier-2 tools
(credential access, lateral movement, the objective); Tier-2 contains; the
Manager flags the chain step Tier-1 is most likely to have dismissed. The
seed changes the attack path, the noise and the timeline.
"""

from models import ScenarioConfig
from scenarios.base import BaseScenario
from scenarios.catalog import QueueSpec, compose
from scenarios.catalog.team import add_team_ground_truth


class TeamLateralTeamScenario(BaseScenario):
    """Team-mode lateral movement with look-alike noise."""

    MAX_STEPS = 68
    SPEC = QueueSpec(chains=(1, 1), chain_length=(4, 5), noise=(3, 5), twin_bias=0.8)

    def generate(self) -> ScenarioConfig:
        config = compose(
            self,
            task_id="team_lateral_team",
            spec=self.SPEC,
            max_steps=self.MAX_STEPS,
            description="Team-mode queue: one attack path among look-alikes; escalate, contain, and review.",
        )
        return add_team_ground_truth(config)
