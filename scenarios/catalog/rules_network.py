"""Network and data-movement detectors, each with twins."""

from __future__ import annotations

from models import AlertSeverity, IndicatorType, LogSource, ResponseActionType
from scenarios.base import BaseScenario
from scenarios.catalog.core import (
    BTP,
    FP,
    Actors,
    Finding,
    Rule,
    any_source_ip,
    intel,
    log,
    noisy_intel,
    plausible_domain,
)

R = ResponseActionType


def _remote_session(s: BaseScenario, a: Actors, f: Finding, mal: bool) -> None:
    proto = s.rng.choice(["RDP", "SMB", "WinRM"])
    port = {"RDP": 3389, "SMB": 445, "WinRM": 5985}[proto]
    account = a.admin if s.rng.random() < 0.5 else a.user
    t = f.hours_ago
    f.entities = {"user": [account], "hostname": [a.host, a.server], "ip": [a.host_ip, a.server_ip]}
    f.observable = f"{account} opened a {proto} session from {a.host} to {a.server}, a pair not seen in 30 days."
    f.snippet = {"USER": account, "SRC": a.host_ip, "DST": a.server_ip, "PORT": str(port)}
    f.relevant_sources = [LogSource.AUTH, LogSource.ENDPOINT]
    if mal:
        f.add_log(
            log(
                s,
                LogSource.AUTH,
                "logon_success",
                t,
                f"EventID=4624 LogonType={10 if proto == 'RDP' else 3} TargetUserName={account} IpAddress={a.host_ip} Workstation={a.server} AuthPackage=NTLM",
                user=account,
                src_ip=a.host_ip,
                hostname=a.server,
                action="success",
                details={"auth": "NTLM", "ticket": None},
            )
        )
        f.add_log(
            log(
                s,
                LogSource.ENDPOINT,
                "process_created",
                t - 0.05,
                f"Sysmon EventID=1 Host={a.server} User={account} Image=cmd.exe CommandLine='net group \"Domain Admins\" /domain & nltest /dclist:'",
                hostname=a.server,
                user=account,
                action="execute",
                details={"recon": True},
            )
        )
        f.techniques = ["T1021.001" if proto == "RDP" else "T1021.002" if proto == "SMB" else "T1021.006", "T1087.002"]
        f.responses = [R.ISOLATE_ENDPOINT, R.DISABLE_ACCOUNT, R.RESET_PASSWORD]
    else:
        ticket = f"INC-{s.rng.randint(10000, 99999)}"
        f.add_log(
            log(
                s,
                LogSource.AUTH,
                "logon_success",
                t,
                f"EventID=4624 LogonType={10 if proto == 'RDP' else 3} TargetUserName={account} IpAddress={a.host_ip} Workstation={a.server} AuthPackage=Kerberos",
                user=account,
                src_ip=a.host_ip,
                hostname=a.server,
                action="success",
                details={"auth": "Kerberos"},
            )
        )
        f.add_log(
            log(
                s,
                LogSource.ENDPOINT,
                "process_created",
                t - 0.05,
                f"Sysmon EventID=1 Host={a.server} User={account} Image=services.msc / eventvwr.msc (support session for {ticket})",
                hostname=a.server,
                user=account,
                action="execute",
                details={"ticket": ticket},
            )
        )
        f.user_facts[account] = [f"Assigned helpdesk ticket {ticket}: application errors on {a.server}"]


NET_REMOTE_SESSION = Rule(
    "NET_NEW_REMOTE_SESSION",
    "Remote Session to Host Not Seen Before",
    "Network Detection",
    AlertSeverity.HIGH,
    "network",
    BTP,
    _remote_session,
)


def _port_scan(s: BaseScenario, a: Actors, f: Finding, mal: bool) -> None:
    ports = s.rng.choice(["1-1024", "22,445,3389,5985", "1-65535"])
    t = f.hours_ago
    f.entities = {"ip": [a.host_ip], "hostname": [a.host]}
    f.observable = f"{a.host} ({a.host_ip}) probed {s.rng.randint(40, 250)} internal hosts on ports {ports}."
    f.snippet = {"SRC": a.host_ip, "PORTS": ports, "TARGETS": "10.0.0.0/8"}
    f.relevant_sources = [LogSource.IDS, LogSource.ENDPOINT]
    if mal:
        f.add_log(
            log(
                s,
                LogSource.ENDPOINT,
                "process_created",
                t,
                f"Sysmon EventID=1 Host={a.host} User={a.user} Image=C:\\Users\\{a.user}\\AppData\\Local\\Temp\\advscan.exe",
                hostname=a.host,
                user=a.user,
                action="execute",
                details={"signed": False},
            )
        )
        f.add_log(
            log(
                s,
                LogSource.IDS,
                "signature_match",
                t,
                f"suricata alert sid=2010937 msg='ET SCAN Suspicious inbound to mySQL/MSSQL/SMB' src={a.host_ip}",
                src_ip=a.host_ip,
                details={"signature": "ET SCAN"},
            )
        )
        f.techniques = ["T1046"]
        f.responses = [R.ISOLATE_ENDPOINT]
    else:
        f.add_log(
            log(
                s,
                LogSource.IDS,
                "signature_match",
                t,
                f"suricata alert sid=2010937 msg='ET SCAN Suspicious inbound to mySQL/MSSQL/SMB' src={a.host_ip}",
                src_ip=a.host_ip,
                details={"signature": "ET SCAN"},
            )
        )
        f.asset_facts[a.host] = (
            "Asset role: vulnerability scanner (Nessus); weekly authenticated scan window Tue 01:00-05:00"
        )


NET_PORT_SCAN = Rule(
    "NET_INTERNAL_SCAN",
    "Internal Port Scan",
    "Network Detection",
    AlertSeverity.MEDIUM,
    "network",
    BTP,
    _port_scan,
)


def _new_domain(s: BaseScenario, a: Actors, f: Finding, mal: bool) -> None:
    domain = a.c2_domain if mal else plausible_domain(s)
    answer = a.c2_ip if mal else s._public_ip()
    t = f.hours_ago
    f.entities = {"domain": [domain], "ip": [answer], "hostname": [a.host]}
    f.observable = f"{a.host} resolved {domain}, registered {s.rng.randint(2, 25)} days ago."
    f.snippet = {"HOST": a.host, "QUERY": domain, "ANSWER": answer}
    f.relevant_sources = [LogSource.DNS, LogSource.PROXY, LogSource.FIREWALL]
    if mal:
        f.add_log(
            log(
                s,
                LogSource.DNS,
                "dns_query",
                t,
                f"zeek dns query={domain} answer={answer} src={a.host_ip} count=288/24h interval=300s jitter=4%",
                src_ip=a.host_ip,
                details={"query": domain, "periodic": True},
            )
        )
        f.add_log(
            log(
                s,
                LogSource.FIREWALL,
                "outbound_connection",
                t - 0.01,
                f"zeek conn {a.host_ip} -> {answer}:443 tcp ssl sni={domain} cert_issuer='Let\\'s Encrypt' orig_bytes=320 resp_bytes=118",
                src_ip=a.host_ip,
                dst_ip=answer,
                action="allowed",
                details={"small_symmetric_payloads": True},
            )
        )
        intel(s, f, domain, IndicatorType.DOMAIN, True, "c2", ["beacon"], known=s.rng.random() < 0.4)
        f.techniques = ["T1071.001", "T1573"]
        f.responses = [R.BLOCK_DOMAIN, R.BLOCK_IP, R.ISOLATE_ENDPOINT]
    else:
        f.add_log(
            log(
                s,
                LogSource.PROXY,
                "http_request",
                t,
                f"proxy user={a.user} GET https://{domain}/workspace 200 category=collaboration referer=sso.acmecorp.com",
                user=a.user,
                action="allowed",
                details={"category": "collaboration", "sso_referer": True},
            )
        )
        f.add_log(
            log(
                s,
                LogSource.DNS,
                "dns_query",
                t,
                f"zeek dns query={domain} answer={answer} src={a.host_ip} count=14/24h interval=irregular",
                src_ip=a.host_ip,
                details={"query": domain, "periodic": False},
            )
        )
        intel(
            s,
            f,
            domain,
            IndicatorType.DOMAIN,
            False,
            tags=["saas", "newly-registered"],
            whois="Registrant org matches an approved SaaS vendor.",
        )
        f.user_facts[a.user] = ["Team onboarded to a new collaboration SaaS last week (procurement PO approved)"]


DNS_NEW_DOMAIN = Rule(
    "DNS_NEWLY_REGISTERED",
    "DNS Query to Newly Registered Domain",
    "DNS Security",
    AlertSeverity.LOW,
    "network",
    FP,
    _new_domain,
)


def _large_outbound(s: BaseScenario, a: Actors, f: Finding, mal: bool) -> None:
    gb = round(s.rng.uniform(1.2, 9.5), 1)
    dst = a.attacker_ip if mal else s._public_ip()
    src_host, src_ip = (a.server, a.server_ip)
    t = f.hours_ago
    f.entities = {"ip": [src_ip, dst], "hostname": [src_host]}
    f.observable = f"{src_host} sent {gb} GB to {dst}:443 over {s.rng.randint(20, 90)} minutes."
    f.snippet = {"SRC": src_ip, "DST": dst, "BYTES_OUT": str(int(gb * 1e9)), "PORT": "443"}
    f.relevant_sources = [LogSource.FIREWALL, LogSource.PROXY, LogSource.ENDPOINT]
    if mal:
        f.add_log(
            log(
                s,
                LogSource.FIREWALL,
                "outbound_connection",
                t,
                f"zeek conn {src_ip} -> {dst}:443 tcp ssl sni=- orig_bytes={int(gb * 1e9)} resp_bytes=40122 asn=VPS-hosting",
                src_ip=src_ip,
                dst_ip=dst,
                action="allowed",
                details={"sni": None, "asn_type": "vps"},
            )
        )
        f.add_log(
            log(
                s,
                LogSource.ENDPOINT,
                "process_created",
                t + 0.1,
                f"Sysmon EventID=1 Host={src_host} Image=C:\\ProgramData\\rclone.exe CommandLine='rclone copy D:\\staging remote:bkp --transfers 16'",
                hostname=src_host,
                action="execute",
                details={"tool": "rclone"},
            )
        )
        intel(s, f, dst, IndicatorType.IP, True, "exfiltration", ["vps"], known=s.rng.random() < 0.4)
        f.techniques = ["T1048", "T1567"]
        f.responses = [R.BLOCK_IP, R.ISOLATE_ENDPOINT]
    else:
        f.add_log(
            log(
                s,
                LogSource.FIREWALL,
                "outbound_connection",
                t,
                f"zeek conn {src_ip} -> {dst}:443 tcp ssl sni=backup.{s.rng.choice(['veeamcloud', 'druva', 'backblazeb2'])}.com orig_bytes={int(gb * 1e9)}",
                src_ip=src_ip,
                dst_ip=dst,
                action="allowed",
                details={"sni": "backup provider", "asn_type": "cloud"},
            )
        )
        f.add_log(
            log(
                s,
                LogSource.ENDPOINT,
                "process_created",
                t + 0.1,
                f"Sysmon EventID=1 Host={src_host} User=svc_backup Image=C:\\Program Files\\BackupAgent\\agent.exe Signed=true",
                hostname=src_host,
                user="svc_backup",
                action="execute",
                details={"signed": True},
            )
        )
        if s.rng.random() < 0.3:
            noisy_intel(s, f, dst, IndicatorType.IP)
        f.asset_facts[src_host] = (
            "Offsite backup job OFFSITE-NIGHTLY runs 00:30-02:00 to contracted cloud backup provider"
        )


NET_LARGE_OUTBOUND = Rule(
    "NET_LARGE_EGRESS",
    "Large Outbound Data Transfer",
    "Firewall",
    AlertSeverity.HIGH,
    "network",
    BTP,
    _large_outbound,
)


def _archive(s: BaseScenario, a: Actors, f: Finding, mal: bool) -> None:
    size = round(s.rng.uniform(0.8, 6.0), 1)
    name = s.rng.choice(["backup_q{q}.zip", "archive_{q}.7z", "export_{q}.rar", "data_{q}.zip"]).format(
        q=s.rng.randint(1, 4)
    )
    account = s.rng.choice([a.user, "svc_backup", "svc_fileops"])
    t = f.hours_ago
    f.entities = {"user": [account], "hostname": [a.server]}
    f.observable = f"{account} created a {size} GB archive '{name}' on {a.server}."
    f.snippet = {"HOST": a.server, "USER": account, "FILE": name, "SIZE_GB": str(size)}
    f.relevant_sources = [LogSource.ENDPOINT, LogSource.AUTH]
    if mal:
        f.add_log(
            log(
                s,
                LogSource.ENDPOINT,
                "file_created",
                t,
                f"Sysmon EventID=11 Host={a.server} User={account} Image=7z.exe TargetFilename=C:\\Windows\\Temp\\{name} "
                f"sources='\\\\{a.server}\\Finance','\\\\{a.server}\\HR','\\\\{a.server}\\Legal' password_protected=true",
                hostname=a.server,
                user=account,
                action="write",
                details={"departments": 3, "password_protected": True},
            )
        )
        f.techniques = ["T1560.001", "T1074.001"]
        f.responses = [R.DISABLE_ACCOUNT, R.ISOLATE_ENDPOINT]
    else:
        f.add_log(
            log(
                s,
                LogSource.ENDPOINT,
                "file_created",
                t,
                f"Sysmon EventID=11 Host={a.server} User={account} Image=7z.exe TargetFilename=E:\\Archive\\{name} "
                f"sources='\\\\{a.server}\\Projects\\Closed' job=quarterly-archive",
                hostname=a.server,
                user=account,
                action="write",
                details={"departments": 1, "job": "quarterly-archive"},
            )
        )
        f.asset_facts[a.server] = "Records-retention job: closed projects archived to E:\\Archive each quarter"


DLP_ARCHIVE = Rule(
    "DLP_LARGE_ARCHIVE",
    "Large Archive Created on File Server",
    "DLP",
    AlertSeverity.MEDIUM,
    "data",
    BTP,
    _archive,
)


def _cloud_upload(s: BaseScenario, a: Actors, f: Finding, mal: bool) -> None:
    service = s.rng.choice(["mega.nz", "dropbox.com", "drive.google.com", "wetransfer.com"])
    mb = s.rng.randint(150, 4000)
    t = f.hours_ago
    f.entities = {"user": [a.user], "domain": [service], "hostname": [a.host]}
    f.observable = f"{a.user} uploaded {mb} MB from {a.host} to {service}."
    f.snippet = {"USER": a.user, "DEST": service, "MB": str(mb)}
    f.relevant_sources = [LogSource.PROXY, LogSource.ENDPOINT]
    if mal:
        f.add_log(
            log(
                s,
                LogSource.PROXY,
                "http_request",
                t,
                f"proxy user={a.user} PUT https://{service}/upload bytes_out={mb * 1_000_000} account=personal files='customer_list*.xlsx, pricing*.pdf'",
                user=a.user,
                action="allowed",
                details={"account_type": "personal"},
            )
        )
        f.add_log(
            log(
                s,
                LogSource.ENDPOINT,
                "usb_mount",
                t + 1.5,
                f"Host={a.host} User={a.user} USB mass storage mounted VID=0781 serial=unregistered",
                hostname=a.host,
                user=a.user,
                action="mount",
                details={"registered": False},
            )
        )
        f.user_facts[a.user] = ["HR: resignation submitted 6 days ago; joining a competitor"]
        f.techniques = ["T1567.002", "T1052.001"]
        f.responses = [R.DISABLE_ACCOUNT, R.REVOKE_SESSIONS]
    else:
        f.add_log(
            log(
                s,
                LogSource.PROXY,
                "http_request",
                t,
                f"proxy user={a.user} PUT https://{service}/upload bytes_out={mb * 1_000_000} account=corporate-tenant files='campaign_assets*.mp4'",
                user=a.user,
                action="allowed",
                details={"account_type": "corporate"},
            )
        )
        f.user_facts[a.user] = [
            f"Approved external share EXT-{s.rng.randint(100, 999)} with agency partner for campaign assets"
        ]


DLP_CLOUD_UPLOAD = Rule(
    "DLP_CLOUD_UPLOAD",
    "Upload to External Cloud Storage",
    "DLP",
    AlertSeverity.MEDIUM,
    "data",
    BTP,
    _cloud_upload,
)


def _bulk_download(s: BaseScenario, a: Actors, f: Finding, mal: bool) -> None:
    files = s.rng.randint(800, 6000)
    src = any_source_ip(s, a, a.attacker_ip if mal else s._public_ip())
    t = f.hours_ago
    f.entities = {"user": [a.user], "ip": [src]}
    f.observable = f"{a.user} downloaded {files} files from SharePoint in 10 minutes from {src}."
    f.snippet = {"USER": a.user, "APP": "SharePoint", "FILES": str(files), "SRC": src}
    f.relevant_sources = [LogSource.CLOUD_TRAIL, LogSource.AUTH]
    if mal:
        f.add_log(
            log(
                s,
                LogSource.CLOUD_TRAIL,
                "file_download",
                t,
                f"O365 FileDownloaded user={a.user} ip={src} ua='rclone/v1.65' sites=12 files={files}",
                user=a.user,
                src_ip=src,
                action="download",
                details={"user_agent": "rclone", "sites": 12},
            )
        )
        f.add_log(
            log(
                s,
                LogSource.AUTH,
                "logon_success",
                t + 0.2,
                f"AzureAD SignIn user={a.user} ip={src} device=unregistered app=SharePoint mfa=token_replay",
                user=a.user,
                src_ip=src,
                action="success",
                details={"device": "unregistered"},
            )
        )
        if not src.startswith("10."):
            intel(s, f, src, IndicatorType.IP, True, "anonymizer", ["residential-proxy"], known=s.rng.random() < 0.5)
        f.techniques = ["T1530", "T1213.002"]
        f.responses = [R.REVOKE_SESSIONS, R.DISABLE_ACCOUNT, R.BLOCK_IP]
    else:
        f.add_log(
            log(
                s,
                LogSource.CLOUD_TRAIL,
                "file_download",
                t,
                f"O365 FileSyncDownloadedFull user={a.user} ip={src} ua='Microsoft SkyDriveSync 24.1' sites=1 files={files}",
                user=a.user,
                src_ip=src,
                action="download",
                details={"user_agent": "OneDrive sync", "sites": 1},
            )
        )
        f.user_facts[a.user] = ["Laptop replaced yesterday (asset refresh); OneDrive re-sync in progress"]


DATA_BULK_DOWNLOAD = Rule(
    "CASB_BULK_DOWNLOAD",
    "Mass File Download from Cloud Storage",
    "CASB",
    AlertSeverity.HIGH,
    "data",
    FP,
    _bulk_download,
)
