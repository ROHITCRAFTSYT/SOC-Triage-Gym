"""
Dialects: rewrite a scenario's surface without touching its meaning.
====================================================================

A dialect is a JSON document that says how a different organisation would
write the same incident: its naming conventions for users and hosts, its
email domain, what its detectors are called, and how its log pipeline
formats events. Applying one to a generated ``ScenarioConfig``:

* renames every user and host consistently, everywhere they appear (cards,
  logs, directories, intel, ground truth), so the case still adds up;
* rewrites detector titles, rule ids, source-system names and log phrasing in
  free-text fields only;
* never touches alert ids, labels, severities, log-source names, event
  types, indicator types, techniques or response actions.

Every rewrite is a string-level map applied identically to both twins of a
detector, so a dialect cannot correlate surface text with the label.
``apply_dialect`` re-validates the result and checks that ids and labels
are unchanged.

Dialect JSON (all keys optional except ``name``)::

    {
      "name": "northwind",
      "email_domain": "northwind.example",          # replaces acmecorp.com
      "user_scheme": "first_initial_last",          # see USER_SCHEMES
      "host_scheme": "{site}-{kind}{num:04d}",      # fields: site, kind, num
      "site": "LON",
      "host_kinds": {"WS": "LT", "SRV": "SV"},      # prefix -> new kind
      "titles": {"Burst of Failed Sign-ins": "Authentication failure spike"},
      "rule_ids": {"AUTH_FAILED_BURST": "IDP-0042"},
      "source_systems": {"Identity Provider": "Okta"},
      "text": [["EventID=4625", "winlog.event_id=4625"]]   # regex, replacement
    }
"""

from __future__ import annotations

import re
from collections.abc import Callable
from typing import Any

from models import ScenarioConfig
from scenarios import assert_valid

ORIGINAL_EMAIL_DOMAIN = "acmecorp.com"

# Field names whose string values are free text: phrasing rewrites apply here.
FREE_TEXT_KEYS = frozenset(
    {
        "title",
        "description",
        "raw_log_snippet",
        "raw",
        "whois_info",
        "recent_activity_summary",
        "recent_actions",
        "display_name",
    }
)
# Field names whose values are identifiers or enums: never rewritten.
PROTECTED_KEYS = frozenset(
    {
        "alert_id",
        "related_alert_ids",
        "classification",
        "task_id",
        "scenario_id",
        "severity",
        "source",
        "event_type",
        "indicator_type",
        "action",
        "timestamp",
        "first_seen",
        "last_seen",
        "last_login",
        "last_scan",
        "asset_id",
        "criticality",
        "access_level",
        "patch_status",
        "asset_type",
    }
)


def _first_initial_last(first: str, last: str) -> str:
    return f"{first[0]}{last}"


def _last_first_initial(first: str, last: str) -> str:
    return f"{last}.{first[0]}"


def _first_underscore_last(first: str, last: str) -> str:
    return f"{first}_{last}"


USER_SCHEMES: dict[str, Callable[[str, str], str]] = {
    "first_initial_last": _first_initial_last,
    "last_first_initial": _last_first_initial,
    "first_underscore_last": _first_underscore_last,
}

_PERSON = re.compile(r"^([a-z]+)\.([a-z]+)$")
_HOST = re.compile(r"^([A-Z]+)-(\d+)$")


class DialectError(ValueError):
    """A dialect is malformed, or applying it broke the scenario."""


def _entity_map(config: ScenarioConfig, dialect: dict[str, Any]) -> dict[str, str]:
    """Old -> new name for every user and host the scenario knows about."""
    users = set(config.user_db)
    hosts = set(config.asset_db)
    for alert in config.alerts:
        users.update(alert.indicators.get("user", []))
        hosts.update(alert.indicators.get("hostname", []))

    mapping: dict[str, str] = {}
    taken: set[str] = set()

    def claim(old: str, new: str) -> None:
        candidate, n = new, 2
        while candidate in taken or (candidate != old and candidate in users | hosts):
            candidate, n = f"{new}{n}", n + 1
        taken.add(candidate)
        mapping[old] = candidate

    scheme = dialect.get("user_scheme")
    if scheme:
        if scheme not in USER_SCHEMES:
            raise DialectError(f"unknown user_scheme {scheme!r}; valid: {sorted(USER_SCHEMES)}")
        for user in sorted(users):
            m = _PERSON.match(user)
            if m:
                claim(user, USER_SCHEMES[scheme](m.group(1), m.group(2)))

    host_scheme = dialect.get("host_scheme")
    if host_scheme:
        kinds = dialect.get("host_kinds", {})
        for host in sorted(hosts):
            m = _HOST.match(host)
            if m:
                kind = kinds.get(m.group(1), m.group(1))
                claim(host, host_scheme.format(site=dialect.get("site", "HQ"), kind=kind, num=int(m.group(2))))
    return mapping


def _alternation(words: dict[str, str]) -> re.Pattern[str] | None:
    if not words:
        return None
    alts = "|".join(re.escape(w) for w in sorted(words, key=len, reverse=True))
    return re.compile(rf"(?<![\w.@-])(?:{alts})(?![\w-])")


class _Rewriter:
    def __init__(self, config: ScenarioConfig, dialect: dict[str, Any]) -> None:
        if not isinstance(dialect.get("name"), str):
            raise DialectError("dialect needs a string 'name'")
        self.entities = _entity_map(config, dialect)
        self.entity_re = _alternation(self.entities)
        self.titles: dict[str, str] = dialect.get("titles", {})
        self.rule_ids: dict[str, str] = dialect.get("rule_ids", {})
        self.rule_re = _alternation(self.rule_ids)
        self.sources: dict[str, str] = dialect.get("source_systems", {})
        self.text = [(re.compile(p), r) for p, r in dialect.get("text", [])]
        domain = dialect.get("email_domain")
        self.domain = (re.compile(re.escape(ORIGINAL_EMAIL_DOMAIN)), domain) if domain else None

    def entity(self, value: str) -> str:
        if self.entity_re is None:
            return value
        return self.entity_re.sub(lambda m: self.entities[m.group(0)], value)

    def free_text(self, value: str) -> str:
        for old in sorted(self.titles, key=len, reverse=True):
            value = value.replace(old, self.titles[old])
        if self.rule_re is not None:
            value = self.rule_re.sub(lambda m: self.rule_ids[m.group(0)], value)
        for pattern, repl in self.text:
            value = pattern.sub(repl, value)
        return value

    def walk(self, node: Any, key: str | None = None) -> Any:
        if isinstance(node, dict):
            return {self.entities.get(k, k) if isinstance(k, str) else k: self.walk(v, k) for k, v in node.items()}
        if isinstance(node, list):
            return [self.walk(v, key) for v in node]
        if not isinstance(node, str) or key in PROTECTED_KEYS:
            return node
        if key == "rule_triggered":
            return self.rule_ids.get(node, node)
        if key == "source_system":
            return self.sources.get(node, node)
        value = self.entity(node)
        if self.domain is not None:
            value = self.domain[0].sub(self.domain[1], value)
        if key in FREE_TEXT_KEYS:
            value = self.free_text(value)
        return value


def apply_dialect(config: ScenarioConfig, dialect: dict[str, Any]) -> ScenarioConfig:
    """Return a rewritten copy of ``config``. Raises ``DialectError`` if anything that decides the grade moved."""
    rewriter = _Rewriter(config, dialect)
    data = rewriter.walk(config.model_dump(mode="json"))
    try:
        out = ScenarioConfig.model_validate(data)
        assert_valid(out)
    except ValueError as exc:
        raise DialectError(f"dialect {dialect['name']!r} broke {config.scenario_id}: {exc}") from exc

    before = {a.alert_id: a.severity for a in config.alerts}
    after = {a.alert_id: a.severity for a in out.alerts}
    if before != after:
        raise DialectError("alert ids or severities changed")
    if out.ground_truth.alert_classifications != config.ground_truth.alert_classifications:
        raise DialectError("labels changed")
    return out
