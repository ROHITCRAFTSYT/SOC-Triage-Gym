"""
Lateral movement kill chain (medium).
=====================================

One external attack path of 4-5 detections, kill-chain ordered, mixed with
1-4 benign twins of detectors on the same path. The seed picks the path
(initial access via attachment, link, password spray or a risky sign-in;
foothold, credential access and lateral stages, some skipped; an objective
of exfiltration, ransomware or cloud data theft) and its timing.

Graded on classifying every alert, reconstructing the chain in order,
technique mapping and response. The v1 generator (always the same five
alerts) is in ``scenarios/v1/lateral_movement.py`` for ``apt_campaign``.
"""

from models import ScenarioConfig
from scenarios.base import BaseScenario
from scenarios.catalog import QueueSpec, compose


class LateralMovementScenario(BaseScenario):
    """Medium task: one attack chain plus benign look-alikes."""

    MAX_STEPS = 30
    SPEC = QueueSpec(chains=(1, 1), chain_length=(4, 5), noise=(1, 4), twin_bias=0.8)

    def generate(self) -> ScenarioConfig:
        return compose(
            self,
            task_id="lateral_movement",
            spec=self.SPEC,
            max_steps=self.MAX_STEPS,
            description="One attack chain hidden among look-alike benign detections. Reconstruct it in order.",
        )
