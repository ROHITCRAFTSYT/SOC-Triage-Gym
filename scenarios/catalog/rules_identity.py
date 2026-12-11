"""Identity detectors (sign-ins, lockouts, privilege changes), each with twins."""

from __future__ import annotations

from models import AlertSeverity, IndicatorType, LogSource, ResponseActionType
from scenarios.base import BaseScenario
from scenarios.catalog.core import BTP, FP, Actors, Finding, Rule, any_source_ip, intel, log, noisy_intel

R = ResponseActionType
_CITIES = ["Lagos, NG", "Sao Paulo, BR", "Bucharest, RO", "Singapore, SG", "London, GB", "Frankfurt, DE", "Toronto, CA"]


def _fail_burst(s: BaseScenario, a: Actors, f: Finding, mal: bool) -> None:
    fails = s.rng.randint(40, 900)
    src = any_source_ip(s, a, a.attacker_ip if mal else s._public_ip())
    account = a.user if s.rng.random() < 0.5 else f"svc_{s.rng.choice(['report', 'sync', 'etl', 'scan'])}"
    t = f.hours_ago
    f.entities = {"ip": [src], "user": [account]}
    f.observable = f"{fails} failed sign-ins for {account} from {src} in 10 minutes."
    f.snippet = {"USER": account, "SRC": src, "FAILURES": str(fails), "WINDOW": "600s"}
    f.relevant_sources = [LogSource.AUTH]
    if mal:
        f.add_log(
            log(
                s,
                LogSource.AUTH,
                "logon_failure",
                t + 0.15,
                f"EventID=4625 TargetUserName=* (37 distinct accounts) IpAddress={src} Status=0xC000006A FailureReason=bad_password",
                src_ip=src,
                action="failure",
                details={"distinct_accounts": 37, "pattern": "one password, many users"},
            )
        )
        f.add_log(
            log(
                s,
                LogSource.AUTH,
                "logon_success",
                t - 0.02,
                f"EventID=4624 LogonType=10 TargetUserName={account} IpAddress={src} after {fails} failures; first logon from this ASN",
                src_ip=src,
                user=account,
                action="success",
                details={"first_seen_asn": True},
            )
        )
        if not src.startswith("10."):
            intel(
                s,
                f,
                src,
                IndicatorType.IP,
                True,
                "brute-force",
                ["tor-exit", "password-spray"],
                geo=s.rng.choice(_CITIES),
                known=s.rng.random() < 0.6,
            )
        f.techniques = ["T1110.003", "T1078"]
        f.responses = [R.BLOCK_IP, R.RESET_PASSWORD, R.REVOKE_SESSIONS]
    else:
        f.add_log(
            log(
                s,
                LogSource.AUTH,
                "logon_failure",
                t,
                f"EventID=4625 TargetUserName={account} IpAddress={src} Status=0xC000006D SubStatus=0xC0000071 (password expired) "
                f"Process=scheduled job retrying every 30s",
                src_ip=src,
                user=account,
                action="failure",
                details={"distinct_accounts": 1, "sub_status": "password_expired"},
            )
        )
        f.user_facts[account] = [
            f"Password expired {s.rng.randint(1, 6)}h ago; helpdesk ticket INC-{s.rng.randint(10000, 99999)} open"
        ]


AUTH_FAIL_BURST = Rule(
    "AUTH_FAILED_BURST",
    "Burst of Failed Sign-ins",
    "Identity Provider",
    AlertSeverity.MEDIUM,
    "identity",
    FP,
    _fail_burst,
)


def _new_geo(s: BaseScenario, a: Actors, f: Finding, mal: bool) -> None:
    city = s.rng.choice(_CITIES)
    src = a.attacker_ip if mal else s._public_ip()
    t = f.hours_ago
    f.entities = {"ip": [src], "user": [a.user]}
    f.observable = f"{a.user} signed in from {city} ({src}), a location not seen for this account in 90 days."
    f.snippet = {"USER": a.user, "SRC": src, "GEO": city.replace(" ", "")}
    f.relevant_sources = [LogSource.AUTH, LogSource.CLOUD_TRAIL]
    if mal:
        f.add_log(
            log(
                s,
                LogSource.AUTH,
                "logon_success",
                t,
                f"AzureAD SignIn user={a.user} ip={src} geo='{city}' device=unregistered ua='python-requests/2.31' mfa=push_approved_after_7_prompts",
                user=a.user,
                src_ip=src,
                action="success",
                details={"mfa_prompts": 7, "device": "unregistered"},
            )
        )
        f.add_log(
            log(
                s,
                LogSource.AUTH,
                "logon_success",
                t + 0.4,
                f"AzureAD SignIn user={a.user} ip={a.host_ip} geo='Chicago, US' device=compliant (impossible travel: 7,000 km in 24 min)",
                user=a.user,
                src_ip=a.host_ip,
                action="success",
                details={"device": "compliant"},
            )
        )
        f.add_log(
            log(
                s,
                LogSource.CLOUD_TRAIL,
                "inbox_rule_created",
                t - 0.1,
                f"O365 New-InboxRule user={a.user} ip={src} name='.' MoveToFolder=RSS DeleteMessage=true",
                user=a.user,
                src_ip=src,
                action="create",
                details={"rule": "hide replies"},
            )
        )
        intel(
            s, f, src, IndicatorType.IP, True, "anonymizer", ["residential-proxy"], geo=city, known=s.rng.random() < 0.5
        )
        f.techniques = ["T1078.004", "T1621", "T1564.008"]
        f.responses = [R.REVOKE_SESSIONS, R.RESET_PASSWORD, R.DISABLE_ACCOUNT]
    else:
        f.add_log(
            log(
                s,
                LogSource.AUTH,
                "logon_success",
                t,
                f"AzureAD SignIn user={a.user} ip={src} geo='{city}' device=compliant(registered laptop) mfa=fido2 ua=Edge/120",
                user=a.user,
                src_ip=src,
                action="success",
                details={"device": "compliant", "mfa": "fido2"},
            )
        )
        if s.rng.random() < 0.4:
            noisy_intel(s, f, src, IndicatorType.IP)
        else:
            intel(s, f, src, IndicatorType.IP, False, tags=["hotel-wifi"], geo=city)
        f.user_facts[a.user] = [f"Travel booking: {city}, this week (approved by manager)"]


AUTH_NEW_GEO = Rule(
    "AUTH_NEW_LOCATION",
    "Sign-in from Unusual Location",
    "Identity Provider",
    AlertSeverity.MEDIUM,
    "identity",
    FP,
    _new_geo,
)


def _off_hours(s: BaseScenario, a: Actors, f: Finding, mal: bool) -> None:
    hour = s.rng.choice(["02:14", "03:41", "04:05", "23:52", "01:30"])
    t = f.hours_ago
    f.entities = {"user": [a.user], "hostname": [a.server]}
    f.observable = (
        f"interactive sign-in by {a.user} to {a.server} at {hour} local time, outside the account's usual hours."
    )
    f.snippet = {"USER": a.user, "DST": a.server, "LOCAL_TIME": hour, "LOGON_TYPE": "10"}
    f.relevant_sources = [LogSource.AUTH, LogSource.ENDPOINT]
    if mal:
        f.add_log(
            log(
                s,
                LogSource.AUTH,
                "logon_success",
                t,
                f"EventID=4624 LogonType=10 TargetUserName={a.user} WorkstationName={a.server} IpAddress=VPN-pool device=unmanaged first_logon_to_host=true",
                user=a.user,
                hostname=a.server,
                action="success",
                details={"first_logon_to_host": True, "device": "unmanaged"},
            )
        )
        f.add_log(
            log(
                s,
                LogSource.ENDPOINT,
                "process_created",
                t - 0.2,
                f"Sysmon EventID=1 Host={a.server} User={a.user} Image=C:\\Windows\\System32\\robocopy.exe CommandLine='robocopy \\\\{a.server}\\HR C:\\Users\\{a.user}\\x /E'",
                hostname=a.server,
                user=a.user,
                action="execute",
                details={"bulk_copy": True},
            )
        )
        f.techniques = ["T1078", "T1039"]
        f.responses = [R.DISABLE_ACCOUNT, R.REVOKE_SESSIONS]
    else:
        f.add_log(
            log(
                s,
                LogSource.AUTH,
                "logon_success",
                t,
                f"EventID=4624 LogonType=10 TargetUserName={a.user} WorkstationName={a.server} IpAddress=VPN-pool device=managed first_logon_to_host=false",
                user=a.user,
                hostname=a.server,
                action="success",
                details={"first_logon_to_host": False, "device": "managed"},
            )
        )
        f.user_facts[a.user] = [
            s.rng.choice(
                [
                    "Contractor based in UTC+8; usual hours 01:00-10:00 HQ time",
                    "On-call rotation this week (PagerDuty schedule: ops-primary)",
                ]
            )
        ]


AUTH_OFF_HOURS = Rule(
    "AUTH_OFF_HOURS",
    "Off-Hours Interactive Sign-in",
    "Identity Provider",
    AlertSeverity.LOW,
    "identity",
    FP,
    _off_hours,
)


def _priv_group(s: BaseScenario, a: Actors, f: Finding, mal: bool) -> None:
    group = s.rng.choice(["Domain Admins", "Enterprise Admins", "Server Operators", "Backup Operators"])
    actor = a.user if mal else a.admin
    t = f.hours_ago
    target = s._username() if s.rng.random() < 0.5 else a.user
    f.entities = {"user": [actor, target]}
    f.observable = f"{actor} added {target} to '{group}'."
    f.snippet = {"ACTOR": actor, "MEMBER": target, "GROUP": group.replace(" ", "")}
    f.relevant_sources = [LogSource.AUTH]
    ticket = f"RITM{s.rng.randint(100000, 999999)}"
    if mal:
        f.add_log(
            log(
                s,
                LogSource.AUTH,
                "group_member_added",
                t,
                f"EventID=4728 SubjectUserName={actor} MemberName={target} Group='{group}' SubjectLogonId from {a.host} (not an admin workstation)",
                user=actor,
                hostname=a.host,
                action="modify",
                details={"ticket": None, "source_is_paw": False},
            )
        )
        f.add_log(
            log(
                s,
                LogSource.AUTH,
                "logon_success",
                t - 0.1,
                f"EventID=4624 LogonType=3 TargetUserName={target} WorkstationName=DC-01 minutes after group change",
                user=target,
                hostname="DC-01",
                action="success",
            )
        )
        f.techniques = ["T1098", "T1078.002"]
        f.responses = [R.DISABLE_ACCOUNT, R.RESET_PASSWORD, R.REVOKE_SESSIONS]
    else:
        f.add_log(
            log(
                s,
                LogSource.AUTH,
                "group_member_added",
                t,
                f"EventID=4728 SubjectUserName={actor} MemberName={target} Group='{group}' from PAW-0{s.rng.randint(1, 4)} ticket={ticket}",
                user=actor,
                action="modify",
                details={"ticket": ticket, "source_is_paw": True},
            )
        )
        f.user_facts[actor] = [f"Approved access request {ticket}: grant {target} '{group}' for 14 days"]


IAM_PRIV_GROUP = Rule(
    "IAM_PRIV_GROUP_ADD",
    "Account Added to Privileged Group",
    "Active Directory",
    AlertSeverity.HIGH,
    "identity",
    BTP,
    _priv_group,
)
