import csv
import json
import re
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from xml.etree import ElementTree

from models import AnalysisResult, Finding, LogRecord


SSH_FAILED = re.compile(
    r"Failed password for (?:(?:invalid user )?)(\S+) from ([0-9a-fA-F:.]+)",
    re.I,
)
SSH_ACCEPTED = re.compile(
    r"Accepted \S+ for (\S+) from ([0-9a-fA-F:.]+)",
    re.I,
)
STATUS_CODE = re.compile(r"\"(?:GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS) [^\"]+\" (\d{3})")
APACHE_ACCESS = re.compile(
    r'^(?P<ip>\S+) \S+ (?P<user>\S+) \[(?P<timestamp>[^\]]+)\] '
    r'"(?:\S+) [^"]*" (?P<status>\d{3})',
)
PAM_FAILED = re.compile(
    r"pam_unix\([^)]*\): authentication failure;",
    re.I,
)
SUDO_EVENT = re.compile(
    r"sudo(?:\[\d+\])?:\s+(?P<user>\S+)\s*:.*COMMAND=(?P<command>.*)",
    re.I,
)


def parse_timestamp(value):
    if value is None or value == "":
        return datetime.now(timezone.utc)
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(value, tz=timezone.utc)

    text = str(value).strip()
    for candidate in (
        text.replace("Z", "+00:00"),
        text,
    ):
        try:
            parsed = datetime.fromisoformat(candidate)
            return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
        except ValueError:
            pass

    for pattern in (
        "%Y-%m-%d %H:%M:%S",
        "%b %d %H:%M:%S",
        "%d/%b/%Y:%H:%M:%S",
        "%d/%b/%Y:%H:%M:%S %z",
    ):
        try:
            if pattern == "%b %d %H:%M:%S":
                parsed = datetime.strptime(
                    f"{datetime.now().year} {text}",
                    "%Y %b %d %H:%M:%S",
                )
            else:
                parsed = datetime.strptime(text, pattern)
            if parsed.year == 1900:
                parsed = parsed.replace(year=datetime.now().year)
            return parsed.replace(tzinfo=timezone.utc)
        except ValueError:
            pass

    raise ValueError(f"unsupported timestamp: {value}")


def normalize_keys(data):
    return {str(key).lower().strip().replace("-", "_").replace(" ", "_"): value
            for key, value in data.items()}


def flatten_windows_event(data):
    flattened = dict(data)
    event_data = data.get("EventData") or data.get("event_data") or {}
    if isinstance(event_data, dict):
        flattened.update(event_data)
    elif isinstance(event_data, list):
        for item in event_data:
            if isinstance(item, dict):
                flattened.update(item)
    system = data.get("System") or data.get("system") or {}
    if isinstance(system, dict):
        flattened.update(system)
        execution = system.get("Execution") or {}
        if isinstance(execution, dict):
            flattened.update(execution)
    return flattened


def record_from_mapping(data, raw=None):
    data = flatten_windows_event(data)
    data = normalize_keys(data)
    timestamp = (data.get("timestamp") or data.get("time") or data.get("timecreated")
                 or data.get("date") or data.get("@timestamp"))
    source_ip = str(data.get("source_ip") or data.get("src_ip") or data.get("ip") or
                    data.get("client_ip") or data.get("remote_addr") or
                    data.get("ipaddress") or data.get("workstation_name") or "")
    username = str(data.get("username") or data.get("user") or data.get("account") or
                   data.get("targetusername") or data.get("subjectusername") or "")
    action = str(data.get("action") or data.get("event") or data.get("method") or
                data.get("task") or "")
    result = str(data.get("result") or data.get("status") or data.get("outcome") or "")
    status_code = str(data.get("status_code") or data.get("http_status") or "")
    process = str(data.get("process") or data.get("process_name") or data.get("command") or
                  data.get("processid") or data.get("commandline") or "")

    raw_text = raw if raw is not None else json.dumps(data, ensure_ascii=False)
    record = LogRecord(
        timestamp=parse_timestamp(timestamp),
        source_ip=source_ip,
        username=username,
        action=action,
        result=result,
        status_code=status_code,
        process=process,
        raw=raw_text,
        extra=data,
    )

    failed = SSH_FAILED.search(raw_text)
    accepted = SSH_ACCEPTED.search(raw_text)
    status_match = STATUS_CODE.search(raw_text)
    if failed:
        record.username = failed.group(1)
        record.source_ip = failed.group(2)
        record.action = "login"
        record.result = "failed"
    elif accepted:
        record.username = accepted.group(1)
        record.source_ip = accepted.group(2)
        record.action = "login"
        record.result = "success"
    if status_match:
        record.status_code = status_match.group(1)

    apache = APACHE_ACCESS.match(raw_text)
    if apache:
        record.source_ip = apache.group("ip")
        record.username = apache.group("user") if apache.group("user") != "-" else ""
        record.timestamp = parse_timestamp(apache.group("timestamp"))
        record.status_code = apache.group("status")
        record.action = "web_request"

    pam_failed = PAM_FAILED.search(raw_text)
    if pam_failed:
        rhost_match = re.search(r"\brhost=(\S+)", raw_text, re.I)
        user_match = re.search(r"\buser=(\S+)", raw_text, re.I)
        record.source_ip = rhost_match.group(1) if rhost_match else ""
        record.username = user_match.group(1) if user_match else ""
        record.action = "login"
        record.result = "failed"

    sudo_event = SUDO_EVENT.search(raw_text)
    if sudo_event:
        record.username = sudo_event.group("user")
        record.action = "sudo"
        record.result = "success"
        record.process = sudo_event.group("command")

    event_id = str(data.get("event_id") or data.get("eventid") or "")
    if event_id in ("4625", "4771", "4776"):
        record.action = "login"
        record.result = "failed"
    elif event_id == "4624":
        record.action = "login"
        record.result = "success"
    elif event_id == "4672":
        record.action = "privilege_change"
        record.result = "success"
    elif event_id == "4688":
        record.action = "process"
        record.result = "success"
    elif event_id in ("4720", "4722", "4723", "4724", "4725", "4726",
                      "4738", "4740", "4756", "4767"):
        record.action = "account_change"
        record.result = "success"

    return record


def parse_text(text):
    records = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        timestamp_match = re.match(r"(\d{4}-\d{2}-\d{2}T\S+|\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}|\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})", line)
        timestamp = timestamp_match.group(1) if timestamp_match else None
        records.append(record_from_mapping({"timestamp": timestamp}, line))
    return records


def parse_windows_events_xml(xml_text):
    if not xml_text.strip():
        return []

    xml_text = re.sub(r"<\?xml[^>]*\?>", "", xml_text)
    namespace = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
    try:
        root = ElementTree.fromstring(xml_text)
    except ElementTree.ParseError:
        root = ElementTree.fromstring(f"<Events>{xml_text}</Events>")
    if root.tag == f"{{{namespace['e']}}}Event":
        events = [root]
    else:
        events = root.findall(".//e:Event", namespace)
    records = []

    for event in events:
        system = event.find("e:System", namespace)
        if system is None:
            continue

        def find_text(path):
            node = system.find(path, namespace)
            return node.text if node is not None else ""

        time_created = system.find("e:TimeCreated", namespace)
        data = {
            "TimeCreated": time_created.attrib.get("SystemTime", "") if time_created is not None else "",
            "EventID": find_text("e:EventID"),
        }
        event_data = event.find("e:EventData", namespace)
        if event_data is not None:
            for item in event_data.findall("e:Data", namespace):
                name = item.attrib.get("Name")
                if name and name.lower().replace("-", "_").replace(" ", "_") not in {
                    "timestamp",
                    "time",
                    "timecreated",
                    "date",
                    "@timestamp",
                    "eventid",
                    "event_id",
                }:
                    data[name] = item.text or ""

        records.append(record_from_mapping(data, ElementTree.tostring(event, encoding="unicode")))
    return records


def load_evtx(path):
    try:
        from Evtx.Evtx import Evtx
    except ImportError as exc:
        raise ValueError(
            "native .evtx support requires the python_evtx package "
            "(pip install -r requirements.txt)"
        ) from exc

    records = []
    with Evtx(str(path)) as archive:
        for record in archive.records():
            records.extend(parse_windows_events_xml(record.xml()))
    return records


def load_records(path):
    suffix = path.suffix.lower()
    if suffix == ".evtx":
        return load_evtx(path)
    text = path.read_text(encoding="utf-8", errors="replace")
    if suffix == ".csv":
        with path.open("r", encoding="utf-8-sig", newline="", errors="replace") as handle:
            return [record_from_mapping(row) for row in csv.DictReader(handle)]
    if suffix == ".json":
        data = json.loads(text)
        items = data if isinstance(data, list) else [data]
        return [record_from_mapping(item) for item in items]
    if suffix in (".jsonl", ".ndjson"):
        records = []
        for line in text.splitlines():
            if line.strip():
                item = json.loads(line)
                records.append(record_from_mapping(item, line))
        return records
    return parse_text(text)


def within_window(records, window):
    if not records:
        return []
    ordered = sorted(records, key=lambda record: record.timestamp)
    return [record for record in ordered
            if ordered[-1].timestamp - record.timestamp <= timedelta(minutes=window)]


def analyze_records(records, brute_force_threshold=5, web_error_threshold=20,
                    window_minutes=10):
    findings = []
    failure_groups = defaultdict(list)
    account_ips = defaultdict(set)
    off_hours = []
    web_errors = defaultdict(list)
    privilege_events = []
    suspicious_processes = []

    for record in records:
        text = record.raw.lower()
        result = record.result.lower()
        action = record.action.lower()

        if record.source_ip and record.result and ("fail" in result or "denied" in result):
            failure_groups[(record.source_ip, record.username)].append(record)
        if record.username and result in ("success", "accepted", "allowed", "ok"):
            account_ips[record.username].add(record.source_ip)
            hour = record.timestamp.hour
            if hour < 6 or hour >= 22:
                off_hours.append(record)
        if record.status_code in ("404", "401", "403") and record.source_ip:
            web_errors[record.source_ip].append(record)

        privilege_terms = (
            "sudo",
            "privilege",
            "privileged",
            "added to group",
            "group membership",
            "role assigned",
            "user created",
        )
        if action in ("sudo", "admin", "privilege_change") or \
                any(term in text for term in privilege_terms):
            privilege_events.append(record)

        process_text = f"{record.process} {record.raw}".lower()
        temp_locations = ("\\temp\\", "/tmp/", "\\appdata\\local\\temp\\")
        if any(location in process_text for location in temp_locations) or \
                ("powershell" in process_text and "-enc" in process_text):
            suspicious_processes.append(record)

    for (source_ip, username), failures in failure_groups.items():
        recent = within_window(failures, window_minutes)
        if len(recent) >= brute_force_threshold:
            label = f" from {source_ip}" if source_ip else ""
            findings.append(Finding(
                severity="high",
                title="Possible brute-force attack",
                description=f"{len(recent)} failed logins{label} in {window_minutes} minutes"
                            + (f" against {username}" if username else ""),
                evidence=[record.raw for record in recent[-5:]],
                count=len(recent),
            ))

    for username, ips in account_ips.items():
        ips = {ip for ip in ips if ip}
        if len(ips) >= 2:
            findings.append(Finding(
                severity="medium",
                title="Account used from multiple IP addresses",
                description=f"Account {username} had successful activity from {len(ips)} source IPs",
                evidence=sorted(ips),
                count=len(ips),
            ))

    if off_hours:
        findings.append(Finding(
            severity="low",
            title="Login outside normal hours",
            description=f"{len(off_hours)} successful login(s) occurred between 22:00 and 06:00",
            evidence=[record.raw for record in off_hours[-5:]],
            count=len(off_hours),
        ))

    for source_ip, errors in web_errors.items():
        if len(errors) >= web_error_threshold:
            findings.append(Finding(
                severity="medium",
                title="Possible web scanning or enumeration",
                description=f"{len(errors)} suspicious HTTP responses originated from {source_ip}",
                evidence=[record.raw for record in errors[-5:]],
                count=len(errors),
            ))

    if privilege_events:
        findings.append(Finding(
            severity="high",
            title="Privilege or account change activity",
            description=f"{len(privilege_events)} event(s) mention privileged access or account changes",
            evidence=[record.raw for record in privilege_events[-5:]],
            count=len(privilege_events),
        ))

    if suspicious_processes:
        findings.append(Finding(
            severity="critical",
            title="Suspicious process execution",
            description=f"{len(suspicious_processes)} process event(s) use temporary paths or encoded PowerShell",
            evidence=[record.raw for record in suspicious_processes[-5:]],
            count=len(suspicious_processes),
        ))

    return findings


def analyze_file(path, brute_force_threshold=5, web_error_threshold=20,
                 window_minutes=10):
    path = Path(path)
    records = load_records(path)
    findings = analyze_records(
        records,
        brute_force_threshold=brute_force_threshold,
        web_error_threshold=web_error_threshold,
        window_minutes=window_minutes,
    )
    return AnalysisResult(str(path), len(records), findings)
