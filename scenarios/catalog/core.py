"""
Detection-rule catalog: core types and scenario assembly.
=========================================================

Why this exists
---------------
The v1 generators wrote each alert by hand with its verdict baked into the
card: benign alerts were titled "... — Known False Positive", their
descriptions said "IT ticket open, not an attack", and severity tracked the
label (HIGH/CRITICAL == attack). A one-line severity rule matched the oracle's
labels on whole tasks, and seeds only changed IDs and IPs.

The catalog fixes that structurally:

* A :class:`Rule` is a detector. Every rule has a **malicious twin** and a
  **benign twin** built from the same card template, so the title, the rule
  id, the card text and the base severity are identical for both labels.
* Severity is the rule's base severity plus seeded noise, never a function of
  the label.
* The card states only what fired and on which entities. Everything that
  decides the verdict (process lineage, signer, a change ticket, travel
  records, threat intel, follow-on activity) lives in logs, enrichment and
  the asset/user directories, where the agent has to go and look.
* Threat intel is imperfect on purpose: some attacker infrastructure is too
  fresh to be in any feed, and some benign infrastructure (shared hosting,
  VPN exits) carries stale low-confidence hits. Enrichment alone does not
  settle a case; the logs do.
* Each relevant log source also carries background events for the same
  entities, so the evidence has to be read, not just counted.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field

from models import (
    AlertClassification,
    AlertMeta,
    AlertSeverity,
    AssetInfo,
    EnrichmentResult,
    GroundTruth,
    IndicatorType,
    LogEntry,
    LogSource,
    ResponseActionType,
    ScenarioConfig,
    UserInfo,
)
from scenarios.base import BaseScenario

TP = AlertClassification.TRUE_POSITIVE
FP = AlertClassification.FALSE_POSITIVE
BTP = AlertClassification.BENIGN_TRUE_POSITIVE

_SEVERITY_LADDER: tuple[AlertSeverity, ...] = (
    AlertSeverity.INFO,
    AlertSeverity.LOW,
    AlertSeverity.MEDIUM,
    AlertSeverity.HIGH,
    AlertSeverity.CRITICAL,
)
# Probability a rule's severity is shifted one level up or down for a given
# alert (e.g. asset criticality, tuning). Applied identically to every label.
SEVERITY_NOISE = 0.45


@dataclass
class Actors:
    """Entities shared by every alert in one attack chain (or one noise alert)."""

    user: str
    host: str
    host_ip: str
    dept: str
    server: str
    server_ip: str
    attacker_ip: str
    attacker_domain: str
    c2_ip: str
    c2_domain: str
    admin: str


@dataclass
class Finding:
    """One alert plus all the evidence a tool call can surface about it."""

    rule: Rule
    label: AlertClassification
    alert_id: str
    hours_ago: float
    entities: dict[str, list[str]]
    observable: str
    snippet: dict[str, str]
    logs: dict[LogSource, list[LogEntry]] = field(default_factory=dict)
    enrichment: dict[str, EnrichmentResult] = field(default_factory=dict)
    user_facts: dict[str, list[str]] = field(default_factory=dict)
    asset_facts: dict[str, str] = field(default_factory=dict)
    techniques: list[str] = field(default_factory=list)
    responses: list[ResponseActionType] = field(default_factory=list)
    relevant_sources: list[LogSource] = field(default_factory=list)

    def add_log(self, entry: LogEntry) -> None:
        self.logs.setdefault(entry.source, []).append(entry)


Builder = Callable[["BaseScenario", Actors, "Finding", bool], None]


@dataclass(frozen=True)
class Rule:
    """A detector. ``build`` fills a Finding for either twin."""

    rule_id: str
    title: str
    source_system: str
    base_severity: AlertSeverity
    family: str
    benign_label: AlertClassification
    build: Builder

    def card_severity(self, scenario: BaseScenario) -> AlertSeverity:
        idx = _SEVERITY_LADDER.index(self.base_severity)
        roll = scenario.rng.random()
        if roll < SEVERITY_NOISE / 2:
            idx -= 1
        elif roll < SEVERITY_NOISE:
            idx += 1
        return _SEVERITY_LADDER[max(1, min(len(_SEVERITY_LADDER) - 1, idx))]


# ---------------------------------------------------------------------------
# Entity helpers
# ---------------------------------------------------------------------------


_DOMAIN_WORDS = (
    "cloud",
    "sync",
    "portal",
    "secure",
    "docs",
    "share",
    "pay",
    "vendor",
    "files",
    "connect",
    "office",
    "account",
    "hub",
    "assets",
    "data",
    "link",
    "team",
    "drive",
    "mail",
    "app",
)
_DOMAIN_BRANDS = ("northwind", "contoso", "fabrikam", "tailspin", "litware", "adatum", "proseware", "wingtip")


def plausible_domain(s: BaseScenario) -> str:
    """A believable domain. Attackers and new SaaS vendors draw from the same distribution,
    so the name itself never decides the case."""
    brand = s.rng.choice(_DOMAIN_BRANDS)
    word = s.rng.choice(_DOMAIN_WORDS)
    tld = s.rng.choice(("com", "net", "io", "co", "app"))
    return s.rng.choice((f"{brand}-{word}.{tld}", f"{word}{brand}.{tld}", f"{brand}{word}.{tld}"))


def any_source_ip(s: BaseScenario, actors: Actors, malicious_ip: str) -> str:
    """Source address drawn from one mix for both twins: internal host or an internet address."""
    if s.rng.random() < 0.5:
        return actors.host_ip
    return malicious_ip


def make_actors(s: BaseScenario) -> Actors:
    return Actors(
        user=s._username(),
        host=s._hostname(s.rng.choice(["WS", "LAPTOP", "WORKSTATION"])),
        host_ip=s._private_ip(),
        dept=s._department(),
        server=s._hostname(s.rng.choice(["SRV", "FS", "APP", "DB"])),
        server_ip=s._private_ip(),
        attacker_ip=s._public_ip(),
        attacker_domain=plausible_domain(s),
        c2_ip=s._public_ip(),
        c2_domain=plausible_domain(s),
        admin=s._username(),
    )


def intel(
    s: BaseScenario,
    finding: Finding,
    value: str,
    kind: IndicatorType,
    malicious: bool,
    threat_type: str | None = None,
    tags: list[str] | None = None,
    geo: str | None = None,
    whois: str | None = None,
    malware: list[str] | None = None,
    known: bool = True,
) -> None:
    """Record what threat intel says about ``value``.

    ``known=False`` leaves the indicator out of the intel DB (the enrichment
    tool then reports it unknown/clean), modelling infrastructure too fresh to
    be in any feed.
    """
    if not known:
        return
    if malicious:
        conf = round(s.rng.uniform(0.6, 0.95), 2)
        score = s.rng.randint(55, 95)
    else:
        conf = round(s.rng.uniform(0.6, 0.98), 2)
        score = s.rng.randint(0, 15)
    finding.enrichment[value] = s._make_enrichment_result(
        value,
        kind,
        malicious=malicious,
        confidence=conf,
        threat_score=score,
        threat_type=threat_type,
        geo=geo,
        tags=tags,
        malware=malware,
        whois=whois,
    )


def noisy_intel(s: BaseScenario, finding: Finding, value: str, kind: IndicatorType) -> None:
    """Benign infrastructure that still trips a stale, low-confidence feed entry."""
    finding.enrichment[value] = s._make_enrichment_result(
        value,
        kind,
        malicious=True,
        confidence=round(s.rng.uniform(0.2, 0.4), 2),
        threat_score=s.rng.randint(30, 50),
        threat_type="suspicious",
        tags=s.rng.choice([["shared-hosting"], ["vpn-exit", "anonymizer"], ["historical", "expired-listing"]]),
        whois="Large shared hosting provider; thousands of tenants on this range.",
    )


def log(
    s: BaseScenario,
    source: LogSource,
    event_type: str,
    hours_ago: float,
    raw: str,
    **fields: object,
) -> LogEntry:
    """A log entry with a realistic raw line. Severity is left to the reader."""
    details = fields.pop("details", {}) or {}
    entry = s._make_log_entry(source, event_type, hours_ago=max(0.01, hours_ago), details=details, **fields)  # type: ignore[arg-type]
    return entry.model_copy(update={"raw": raw})


# ---------------------------------------------------------------------------
# Background noise: normal activity for the same entities
# ---------------------------------------------------------------------------

_BACKGROUND: dict[LogSource, list[tuple[str, str]]] = {
    LogSource.AUTH: [
        ("logon_success", "EventID=4624 LogonType=3 TargetUserName={user} WorkstationName={host} Status=0x0"),
        ("kerberos_tgs", "EventID=4769 TargetUserName={user} ServiceName=cifs/{server} TicketEncryption=0x12"),
        ("logon_success", "EventID=4624 LogonType=2 TargetUserName={user} WorkstationName={host} Status=0x0"),
    ],
    LogSource.ENDPOINT: [
        (
            "process_created",
            "Sysmon EventID=1 Image=C:\\Program Files\\Microsoft Office\\root\\Office16\\OUTLOOK.EXE User={user} Host={host}",
        ),
        ("process_created", "Sysmon EventID=1 Image=C:\\Windows\\System32\\svchost.exe -k netsvcs Host={host}"),
        (
            "process_created",
            "Sysmon EventID=1 Image=C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe User={user}",
        ),
    ],
    LogSource.DNS: [
        ("dns_query", "zeek dns query=outlook.office365.com qtype=A rcode=NOERROR src={host_ip}"),
        ("dns_query", "zeek dns query=teams.microsoft.com qtype=A rcode=NOERROR src={host_ip}"),
        ("dns_query", "zeek dns query=www.google.com qtype=AAAA rcode=NOERROR src={host_ip}"),
    ],
    LogSource.FIREWALL: [
        ("outbound_connection", "zeek conn {host_ip} -> 52.96.0.10:443 tcp ssl orig_bytes=4211 resp_bytes=18822"),
        ("outbound_connection", "zeek conn {host_ip} -> 142.250.72.14:443 tcp ssl orig_bytes=1801 resp_bytes=40112"),
    ],
    LogSource.PROXY: [
        ("http_request", "proxy user={user} GET https://login.microsoftonline.com/ 200 category=business"),
        ("http_request", "proxy user={user} GET https://www.linkedin.com/feed 200 category=social"),
    ],
    LogSource.EMAIL_GATEWAY: [
        ("email_received", "MTA from=noreply@github.com to={user}@acmecorp.com spf=pass dkim=pass verdict=deliver"),
        ("email_received", "MTA from=hr@acmecorp.com to={user}@acmecorp.com spf=pass dkim=pass verdict=deliver"),
    ],
    LogSource.IDS: [
        ("signature_match", "suricata alert sid=2013028 msg='ET POLICY curl User-Agent Outbound' src={host_ip}"),
    ],
    LogSource.CLOUD_TRAIL: [
        ("api_call", "cloudtrail eventName=GetObject userIdentity={user} sourceIPAddress={host_ip} errorCode=-"),
    ],
}


def add_background(s: BaseScenario, finding: Finding, actors: Actors) -> None:
    """Sprinkle 1-2 normal events into every source this alert's evidence touches."""
    # dict.fromkeys, not a set: set order follows str hashing, which changes
    # per process (PYTHONHASHSEED), and the rng draws below must not.
    for source in dict.fromkeys([*finding.relevant_sources, *finding.logs]):
        pool = _BACKGROUND.get(source, [])
        for _ in range(s.rng.randint(1, 2)):
            if not pool:
                break
            event_type, template = s.rng.choice(pool)
            raw = template.format(user=actors.user, host=actors.host, host_ip=actors.host_ip, server=actors.server)
            finding.add_log(
                log(
                    s,
                    source,
                    event_type,
                    finding.hours_ago + s.rng.uniform(-0.6, 0.6),
                    raw,
                    user=actors.user,
                    hostname=actors.host,
                    src_ip=actors.host_ip,
                    action="allowed",
                )
            )


# ---------------------------------------------------------------------------
# Building and assembling
# ---------------------------------------------------------------------------


def build_finding(
    s: BaseScenario,
    rule: Rule,
    actors: Actors,
    malicious: bool,
    hours_ago: float,
    background: bool = True,
) -> Finding:
    finding = Finding(
        rule=rule,
        label=TP if malicious else rule.benign_label,
        alert_id=s._alert_id(rule.family.upper()[:3]),
        hours_ago=round(hours_ago, 3),
        entities={},
        observable="",
        snippet={},
    )
    rule.build(s, actors, finding, malicious)
    if not malicious:
        finding.techniques = []
        finding.responses = [ResponseActionType.NO_ACTION]
    for entries in finding.logs.values():
        entries.sort(key=lambda e: e.timestamp)
    if background:
        add_background(s, finding, actors)
        for entries in finding.logs.values():
            entries.sort(key=lambda e: e.timestamp)
    return finding


def card(s: BaseScenario, finding: Finding) -> AlertMeta:
    """The alert as the SIEM shows it: what fired, on what. No verdict."""
    rule = finding.rule
    snippet = f"RULE={rule.rule_id} " + " ".join(f"{k}={v}" for k, v in finding.snippet.items())
    return AlertMeta(
        alert_id=finding.alert_id,
        title=rule.title,
        description=f"{rule.title}: {finding.observable}",
        severity=rule.card_severity(s),
        source_system=rule.source_system,
        timestamp=s._timestamp(hours_ago=finding.hours_ago),
        rule_triggered=rule.rule_id,
        indicators={k: list(v) for k, v in finding.entities.items() if v},
        raw_log_snippet=snippet.strip(),
    )


def _user_record(s: BaseScenario, username: str, facts: list[str]) -> UserInfo:
    privileged = username.startswith(("adm", "svc")) or s.rng.random() < 0.15
    user = s._make_user(
        username,
        role=s.rng.choice(["Analyst", "Engineer", "Account Manager", "Coordinator", "Specialist", "Administrator"]),
        department=s._department(),
        # UEBA risk is noisy and label-independent: it rises on every alert.
        risk_score=round(s.rng.uniform(0.1, 0.7), 2),
        is_privileged=privileged,
        access_level="admin" if privileged else "standard",
    )
    return user.model_copy(update={"recent_actions": list(facts)})


def _asset_record(s: BaseScenario, hostname: str, ip: str, owner: str, summary: str) -> AssetInfo:
    kind = "server" if hostname.split("-")[0] in ("SRV", "FS", "APP", "DB", "DC") else "workstation"
    asset = s._make_asset(
        hostname,
        kind,
        owner,
        s._department(),
        ip,
        criticality=s.rng.choice(["low", "medium", "high"]) if kind == "workstation" else "high",
        os="Windows Server 2022" if kind == "server" else "Windows 11",
    )
    return asset.model_copy(update={"recent_activity_summary": summary or asset.recent_activity_summary})


def assemble(
    s: BaseScenario,
    task_id: str,
    scenario_id: str,
    description: str,
    max_steps: int,
    findings: list[Finding],
    hosts: dict[str, tuple[str, str]],
    chains: list[list[str]],
    kill_chain: list[str] | None = None,
) -> ScenarioConfig:
    """Turn findings into a ScenarioConfig. Alerts are listed newest first, as a SIEM queue is."""
    ordered = sorted(findings, key=lambda f: f.hours_ago)
    alerts = [card(s, f) for f in ordered]
    by_id = {f.alert_id: f for f in ordered}
    if any(by_id[a].label != TP for chain in chains for a in chain):
        raise ValueError("attack chains may only contain true positives")

    log_db = s._empty_log_db([f.alert_id for f in ordered])
    enrichment: dict[str, EnrichmentResult] = {}
    user_facts: dict[str, list[str]] = {}
    asset_facts: dict[str, list[str]] = {}
    for f in ordered:
        for source, entries in f.logs.items():
            log_db[source.value][f.alert_id] = list(entries)
        enrichment.update(f.enrichment)
        for user, facts in f.user_facts.items():
            user_facts.setdefault(user, []).extend(facts)
        for host, fact in f.asset_facts.items():
            asset_facts.setdefault(host, []).append(fact)
        for user in f.entities.get("user", []):
            user_facts.setdefault(user, [])

    user_db = {u: _user_record(s, u, facts) for u, facts in sorted(user_facts.items())}
    asset_db = {
        h: _asset_record(s, h, ip, owner, "; ".join(asset_facts.get(h, []))) for h, (ip, owner) in sorted(hosts.items())
    }

    gt = GroundTruth(
        alert_classifications={f.alert_id: f.label for f in ordered},
        true_positive_ids=[f.alert_id for f in ordered if f.label == TP],
        false_positive_ids=[f.alert_id for f in ordered if f.label == FP],
        benign_tp_ids=[f.alert_id for f in ordered if f.label == BTP],
        expected_techniques={f.alert_id: list(f.techniques) for f in ordered if f.label == TP and f.techniques},
        expected_response_actions={f.alert_id: list(f.responses) for f in ordered},
        relevant_log_sources={f.alert_id: list(dict.fromkeys(f.relevant_sources)) for f in ordered},
        relevant_indicators={f.alert_id: [v for vals in f.entities.values() for v in vals] for f in ordered},
        attack_chain_ids=[list(c) for c in chains],
        kill_chain_order=list(kill_chain) if kill_chain else None,
    )
    return ScenarioConfig(
        scenario_id=scenario_id,
        task_id=task_id,
        seed=s.seed,
        description=description,
        max_steps=max_steps,
        alerts=alerts,
        enrichment_db=enrichment,
        log_db=log_db,
        asset_db=asset_db,
        user_db=user_db,
        ground_truth=gt,
    )
