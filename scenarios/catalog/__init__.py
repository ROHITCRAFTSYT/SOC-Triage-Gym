"""
Detection-rule catalog and episode composer.
============================================

``compose()`` builds a whole alert queue from the rule catalog. A seed
changes everything an analyst would notice:

* **attack paths**: which detectors fire for each stage (initial access,
  foothold, credential access, lateral movement, objective), which stages are
  skipped, and how many chains there are;
* **alert mix**: which benign detectors fire as noise (and so how many are
  false positives vs. authorised, benign true positive, activity);
* **timing**: when each chain starts, the gaps between its steps, and where
  the noise lands in between;
* **entities**: users, hosts, attacker infrastructure, and whether threat
  intel knows about that infrastructure yet.

See ``docs/ADDING_A_SCENARIO.md`` for how to add a detector.
"""

from __future__ import annotations

from dataclasses import dataclass

from models import ScenarioConfig
from scenarios.base import BaseScenario
from scenarios.catalog.core import BTP, FP, TP, Actors, Finding, Rule, assemble, build_finding, make_actors
from scenarios.catalog.rules_endpoint import (
    AV_DETECTION,
    EDR_ENCODED_PS,
    EDR_LSASS,
    EDR_MASS_MODIFY,
    EDR_SCHTASK,
    EMAIL_ATTACHMENT,
    EMAIL_URL_CLICK,
)
from scenarios.catalog.rules_identity import AUTH_FAIL_BURST, AUTH_NEW_GEO, AUTH_OFF_HOURS, IAM_PRIV_GROUP
from scenarios.catalog.rules_network import (
    DATA_BULK_DOWNLOAD,
    DLP_ARCHIVE,
    DLP_CLOUD_UPLOAD,
    DNS_NEW_DOMAIN,
    NET_LARGE_OUTBOUND,
    NET_PORT_SCAN,
    NET_REMOTE_SESSION,
)

RULES: tuple[Rule, ...] = (
    EMAIL_ATTACHMENT,
    EMAIL_URL_CLICK,
    EDR_ENCODED_PS,
    EDR_LSASS,
    EDR_SCHTASK,
    EDR_MASS_MODIFY,
    AV_DETECTION,
    AUTH_FAIL_BURST,
    AUTH_NEW_GEO,
    AUTH_OFF_HOURS,
    IAM_PRIV_GROUP,
    NET_REMOTE_SESSION,
    NET_PORT_SCAN,
    DNS_NEW_DOMAIN,
    NET_LARGE_OUTBOUND,
    DLP_ARCHIVE,
    DLP_CLOUD_UPLOAD,
    DATA_BULK_DOWNLOAD,
)
RULES_BY_ID: dict[str, Rule] = {r.rule_id: r for r in RULES}

# Attack-path stages. A path takes one detector per stage it includes.
INITIAL_ACCESS = (EMAIL_ATTACHMENT, EMAIL_URL_CLICK, AUTH_FAIL_BURST, AUTH_NEW_GEO)
FOOTHOLD = (EDR_ENCODED_PS, EDR_SCHTASK, AV_DETECTION, DNS_NEW_DOMAIN)
CREDENTIAL_ACCESS = (EDR_LSASS, IAM_PRIV_GROUP)
LATERAL = (NET_REMOTE_SESSION, NET_PORT_SCAN, AUTH_OFF_HOURS)
OBJECTIVES: tuple[tuple[Rule, ...], ...] = (
    (DLP_ARCHIVE, NET_LARGE_OUTBOUND),
    (EDR_MASS_MODIFY,),
    (DATA_BULK_DOWNLOAD,),
    (DLP_ARCHIVE, DLP_CLOUD_UPLOAD),
)
INSIDER_PATHS: tuple[tuple[Rule, ...], ...] = (
    (AUTH_OFF_HOURS, DLP_ARCHIVE, DLP_CLOUD_UPLOAD),
    (DATA_BULK_DOWNLOAD, DLP_CLOUD_UPLOAD),
    (AUTH_OFF_HOURS, DATA_BULK_DOWNLOAD),
    (IAM_PRIV_GROUP, DLP_ARCHIVE, NET_LARGE_OUTBOUND),
)


def attack_path(s: BaseScenario, length: int) -> list[Rule]:
    """An external-attacker path of about ``length`` detections, stages in kill-chain order."""
    objective = list(s.rng.choice(OBJECTIVES))
    middle_stages = [FOOTHOLD, CREDENTIAL_ACCESS, LATERAL]
    n_middle = max(0, min(3, length - 1 - len(objective)))
    keep = sorted(s.rng.sample(range(3), n_middle))
    return [s.rng.choice(INITIAL_ACCESS)] + [s.rng.choice(middle_stages[i]) for i in keep] + objective


def insider_path(s: BaseScenario) -> list[Rule]:
    return list(s.rng.choice(INSIDER_PATHS))


@dataclass(frozen=True)
class QueueSpec:
    """How many of what. Counts are ranges; the seed picks within them."""

    chains: tuple[int, int]
    chain_length: tuple[int, int]
    noise: tuple[int, int]  # benign alerts; each is an FP or benign TP by its detector
    insider_chains: tuple[int, int] = (0, 0)
    twin_bias: float = 0.6  # share of noise drawn from detectors the attacks used


def _chain(s: BaseScenario, rules: list[Rule], start: float) -> tuple[list[Finding], Actors]:
    actors = make_actors(s)
    t = start
    findings = []
    for rule in rules:
        findings.append(build_finding(s, rule, actors, malicious=True, hours_ago=t))
        t = max(0.05, t - s.rng.uniform(0.2, 3.0))
    return findings, actors


def _draw_paths(s: BaseScenario, spec: QueueSpec) -> list[list[Rule]]:
    """Attack paths for one queue: ``spec.chains`` external, ``spec.insider_chains`` insider."""
    paths = [attack_path(s, s.rng.randint(*spec.chain_length)) for _ in range(s.rng.randint(*spec.chains))]
    paths += [insider_path(s) for _ in range(s.rng.randint(*spec.insider_chains))]
    return paths


def compose(
    s: BaseScenario,
    task_id: str,
    spec: QueueSpec,
    max_steps: int,
    description: str,
    paths: list[list[Rule]] | None = None,
) -> ScenarioConfig:
    """Build a full queue: attack chains plus benign twins as noise."""
    rng = s.rng
    findings: list[Finding] = []
    chains: list[list[str]] = []
    hosts: dict[str, tuple[str, str]] = {}

    def remember(actors: Actors) -> None:
        hosts.setdefault(actors.host, (actors.host_ip, actors.user))
        hosts.setdefault(actors.server, (actors.server_ip, actors.admin))

    if paths is None:
        paths = _draw_paths(s, spec)
    for path in paths:
        chain_findings, actors = _chain(s, path, start=rng.uniform(4.0, 30.0))
        remember(actors)
        findings.extend(chain_findings)
        chains.append([f.alert_id for f in chain_findings])

    # Noise must follow the same detector distribution as the attacks, or the
    # detector name alone shifts the odds (a learned card probe found +11
    # points when noise was drawn uniformly). So a noise alert is the benign
    # twin of either a detector this episode's attack used or a detector on a
    # decoy path drawn exactly like an attack path. Its label (FP or benign
    # TP) is the twin's own.
    used = [f.rule for f in findings]
    decoys = [rule for path in _draw_paths(s, spec) for rule in path] or list(RULES)
    for _ in range(rng.randint(*spec.noise)):
        rule = rng.choice(used) if used and rng.random() < spec.twin_bias else rng.choice(decoys)
        actors = make_actors(s)
        remember(actors)
        findings.append(build_finding(s, rule, actors, malicious=False, hours_ago=rng.uniform(0.1, 34.0)))

    return assemble(
        s,
        task_id=task_id,
        scenario_id=f"{task_id}-{s.seed}",
        description=description,
        max_steps=max_steps,
        findings=findings,
        hosts=hosts,
        chains=chains,
        # Single-chain tasks are graded on reconstructing the chain in order.
        kill_chain=chains[0] if len(chains) == 1 else None,
    )


def single_alert(
    s: BaseScenario,
    task_id: str,
    rules: tuple[Rule, ...],
    p_malicious: float,
    max_steps: int,
    description: str,
) -> ScenarioConfig:
    """One alert from ``rules``; its label is a coin flip the card does not reveal."""
    rule = s.rng.choice(rules)
    actors = make_actors(s)
    malicious = s.rng.random() < p_malicious
    finding = build_finding(s, rule, actors, malicious=malicious, hours_ago=s.rng.uniform(0.2, 6.0))
    hosts = {actors.host: (actors.host_ip, actors.user), actors.server: (actors.server_ip, actors.admin)}
    return assemble(s, task_id, f"{task_id}-{s.seed}", description, max_steps, [finding], hosts, chains=[])


__all__ = [
    "RULES",
    "RULES_BY_ID",
    "QueueSpec",
    "TP",
    "FP",
    "BTP",
    "attack_path",
    "insider_path",
    "compose",
    "single_alert",
]
