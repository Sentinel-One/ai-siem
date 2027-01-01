#!/usr/bin/env python3
"""Manage a private local case. Plans describe calls for the community s1-secops-mcp.

Each plan item has a tool and its arguments. The remaining keys are for the caller.
If the MCP server sees the shared case folder at a different absolute path, pass
--mcp-case-dir to the planner. ingest-pq reads the local inputFile from a query plan.
"""

import argparse
import hashlib
import json
import math
import os
import re
import sys
import tempfile
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path, PurePosixPath, PureWindowsPath

import edr_fields as edr

ASSETS = Path(__file__).resolve().parents[2] / "assets" / "postmortem"
UTC = timezone.utc
V21 = "/web/api/v2.1/"
EXCLUSION_TYPES = ("path", "white_hash", "certificate", "browser", "file_type")
STATUSES = ("OK", "PARTIAL", "TRUNCATED", "ERROR")
SYNCED = re.compile(r"(?:cloudstorage|dropbox|onedrive|google[ _-]?drive(?:fs)?|mobile documents|icloud(?: ?drive)?|"
                    r"com~apple~clouddocs|box (?:sync|drive)|nextcloud)"
                    r"(?:[ (\u2013-].*)?", re.IGNORECASE)
REPORT_TYPES = {
    "intrusion": "body_skeleton.md",
    "single-alert": "body_skeleton_single_alert.md",
    "non-endpoint": "body_skeleton_non_endpoint.md",
    "hunt": "body_skeleton_hunt.md",
}
# Report types whose evidence is Data Lake sources, so a case may name no hosts.
HOSTLESS = ("non-endpoint", "hunt")
HUNT_ANNEXES = [{"title": "Annex C. Hunt coverage", "file": "annex_hunt_coverage.md"},
                {"title": "Annex F. Hunt findings", "file": "annex_hunt_findings.md"},
                {"title": "Annex V. Threat-led hunting", "file": "annex_hunt_cves.md"}]
SOURCE_INVENTORY = ("dataSource.name = * | group events=count() by dataSource.vendor, dataSource.name, "
                    "dataSource.category | sort -events")
PQ_STRING = r"'(?:\\.|[^'\\])*'" + "|" + r'"(?:\\.|[^"\\])*"'
DATA_SOURCE = re.compile(r"dataSource\.name\s*(?:==?|contains(?::anycase)?|in(?::anycase)?)\s*\(?\s*"
                         rf"((?:{PQ_STRING})(?:\s*,\s*(?:{PQ_STRING}))*)", re.IGNORECASE)
EXAMPLE_ADDRESS = re.compile(r"\b(?:192\.0\.2|198\.51\.100|203\.0\.113)\.\d{1,3}\b")
TRAILING_LIMIT = re.compile(r"\|\s*limit\s+(\d+)\s*$", re.IGNORECASE)
PQ_LITERALS = re.compile(r"""'(?:\\.|[^'\\])*'|"(?:\\.|[^"\\])*"|//[^\n]*""")
GROUP_PURPOSES = {
    "core": "Reconstruct process, indicator, script, authentication, DNS and task activity",
    "files_f": "Find file changes by relevant processes or involving executable, script or archive extensions",
    "registry_f": "Find registry changes in persistence and security settings",
    "network_f": "Trace network events outside the high-volume application and system processes",
}
SCOPE_PURPOSES = {
    "app_children": "Baseline child processes started by the application",
    "indicators": "Locate behavioral indicators by host and day",
    "app_files": "Find application writes to scripts, executables and configuration files",
    "app_net_out": "Baseline application connections outside RFC 1918 address space",
    "logins": "Baseline authentication volume, accounts and source addresses",
}


def utc(value):
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", value):
        value += "T00:00:00Z"
    if re.search(r"[.,]\d{6}\d", value):
        raise ValueError("Use at most six fractional digits for an ISO timestamp")
    result = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if result.tzinfo is None:
        raise ValueError("Include a UTC offset or Z in each ISO timestamp")
    return result.astimezone(UTC)


def iso(value):
    return value.isoformat().replace("+00:00", "Z")


def interval(start, end):
    left, right = utc(start), utc(end)
    if right <= left:
        raise ValueError("The end of the window must be after its start")
    return left, right


def window(case, host=None, start=None, end=None):
    bounds = {**case["window"], **case.get("host_windows", {}).get(host, {})}
    return interval(start or bounds["start"], end or bounds["end"])


def csv_values(value):
    items = list(dict.fromkeys(part.strip() for part in value.split(",") if part.strip()))
    if not items:
        raise ValueError("Expected at least one comma-separated value")
    return items


def component(value):
    """Names used in evidence paths are single, portable filename components."""
    if (not re.fullmatch(r"[\w-][\w. -]*", value) or value.endswith((".", " "))
            or re.match(r"(?i)^(?:con|prn|aux|nul|com[1-9¹²³]|lpt[1-9¹²³])(?:\.|$)", value)):
        raise ValueError("Invalid host, group or collection name for an evidence file")
    return value


def scope_value(value):
    if value and not re.fullmatch(r"[0-9]+(:[0-9]+)?", value):
        raise ValueError("Scope must be a numeric account ID or accountID:siteID")
    return value or None


def case_root(start):
    current = Path(start or ".").expanduser().resolve()
    for parent in (current, *current.parents):
        if (parent / "case.json").is_file():
            return parent
    raise ValueError("No case.json found. Initialize the case or specify --case-dir.")


def local(root, relative):
    path = root / relative
    if not path.resolve().is_relative_to(root):
        raise ValueError("Evidence path escapes the case directory")
    return path


def server_path(root, path, mapped):
    if not mapped:
        return str(path)
    target = PureWindowsPath(mapped) if PureWindowsPath(mapped).drive else PurePosixPath(mapped)
    if not target.is_absolute():
        raise ValueError("--mcp-case-dir must be an absolute path on the MCP server")
    return str(target.joinpath(*path.relative_to(root).parts))


def read_json(path):
    with path.open(encoding="utf-8-sig") as stream:
        return json.load(stream)


@contextmanager
def atomic_output(path):
    path.parent.mkdir(mode=0o700, exist_ok=True, parents=True)
    fd, name = tempfile.mkstemp(dir=path.parent, prefix=".writing-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as stream:
            yield stream
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(name, path)
    finally:
        Path(name).unlink(missing_ok=True)


def write_json(path, value):
    with atomic_output(path) as stream:
        json.dump(value, stream, indent=2, ensure_ascii=False)
        stream.write("\n")


@contextmanager
def case_lock(root):
    """Serialize cooperating local processes. The OS releases the lock after a crash."""
    with local(root, "events/.case.lock").open("a+b") as lock:
        if os.name == "nt":
            import msvcrt
            lock.seek(0)
            msvcrt.locking(lock.fileno(), msvcrt.LK_LOCK, 1)
        else:
            import fcntl
            fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def initialize(args):
    raw_path = Path(args.dir).expanduser().absolute()
    root = raw_path.resolve()
    if not args.allow_synced and any(SYNCED.fullmatch(part) for path in (raw_path, root) for part in path.parts):
        raise ValueError("Cloud-synced case directory. Choose a local folder or pass --allow-synced.")
    organization = args.org.strip()
    team = (args.team or "Security Operations").strip()
    author = (args.author or team).strip()
    org_slug = re.sub(r"[^a-z0-9]", "", organization.casefold())
    if not organization or org_slug in {"sentinelone", "sentineloneinc", "sentinelonesolutionsengineering"}:
        raise ValueError("Use the customer organization for this case")
    names = [re.sub(r"[^a-z0-9]", "", value.casefold()) for value in (team, author)]
    if any(name in {"sentinelone", "sentineloneinc"} or "sentinelonesolutionsengineering" in name for name in names):
        raise ValueError("Use the investigating team's own author and team")
    if (not re.fullmatch(r"#[a-fA-F0-9]{6}", args.accent_color)
            or int(args.accent_color[1:], 16) in {0x6B0AEA, 0x0B0C1B, 0x39F0BA}):
        raise ValueError("Choose a six-digit customer accent color")
    hosts = [component(h) for h in csv_values(args.hosts)] if args.hosts and args.hosts.strip() else []
    if not hosts and args.report_type not in HOSTLESS:
        raise ValueError("Pass --hosts, or --report-type non-endpoint or hunt for a case without endpoint hosts")
    if len({h.casefold() for h in hosts}) != len(hosts):
        raise ValueError("Duplicate hostname with different capitalization")
    start, end = map(iso, interval(args.start, args.end))
    scope = scope_value(args.scope)
    if scope and args.unscoped:
        raise ValueError("Use either --scope or --unscoped, not both")
    if not scope and not args.unscoped:
        raise ValueError("Pass --scope <accountId[:siteId]> so every console read and query is bound to the "
                         "customer's account, or --unscoped when the token reaches a single account")
    apps = csv_values(args.app_processes)
    hunt = args.report_type == "hunt"
    case_id = args.case_id or re.sub(r"[^\w]+", "-", f"{organization}-{start[:10]}".lower()).strip("-")
    config = {
        "case_id": case_id, "report_type": args.report_type, "organization": organization, "team": team, "console": args.console,
        "scope": scope, "incident": args.incident, "host_names": hosts, "hosts": {},
        "window": {"start": start, "end": end}, "host_windows": {}, "app_processes": apps, "scope_days": 14,
        "collection": {"slice_hours": 24, "slices": 1, "row_limit": 10000, "edr_strict": True},
        "report": {
            "title": f"{args.incident or ('Threat hunt' if hunt else 'Incident investigation')} at {organization}",
            "subtitle": "Hunt findings, coverage and threat-led hunting" if hunt else "Sequence of events and post-mortem", "prepared_for": args.prepared_for or organization,
            "organization": organization, "team": team, "author": author, "author_title": args.author_title,
            "accent_color": args.accent_color,
            "non_endorsement": f"The findings and conclusions are those of {team}. Product references identify evidence sources.",
            "version": "0.1", "release": False, "date_iso": datetime.now(UTC).date().isoformat(),
            "scope_line": f"{', '.join(hosts) or 'Data Lake sources'} from {start} to {end}", "classification": "Confidential",
            "keywords": (["threat hunt", "MITRE ATT&CK", "DFIR", "CVE"] if hunt
                         else ["incident report", "post-mortem", "DFIR"]), "annex_a_hosts": None,
            "annexes": [*(HUNT_ANNEXES if hunt else []), {"title": "Annex Q. PowerQueries run", "file": "annex_queries.md"}],
            "hunt_purposes": {},
        },
    }
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    config_path = local(root, "case.json")
    if config_path.exists():
        raise ValueError("This directory already contains a case.json")
    templates = [(source, local(root, target)) for source, target in (
        ("neutral_report.html", "report/src/neutral_report.html"), (REPORT_TYPES[args.report_type], "report/src/body.md"),
        ("context_template.md", "analysis/CONTEXT.md")) if (ASSETS / source).is_file()]
    conflicts = [path for path in (local(root, "raw/pq_log.jsonl"), local(root, "events/manifest.json"),
                                   *(dest for _, dest in templates)) if path.exists()]
    if conflicts:
        raise ValueError(f"Case data already exists at {conflicts[0]}")
    root.chmod(0o700)
    local(root, "events").mkdir(mode=0o700, exist_ok=True)
    with case_lock(root):
        if config_path.exists():
            raise ValueError("This directory already contains a case.json")
        ignore = local(root, ".gitignore")
        rules = ignore.read_text(encoding="utf-8") if ignore.exists() else ""
        if rules.splitlines()[-1:] != ["*"]:
            with atomic_output(ignore) as stream:
                stream.write((rules.rstrip("\n") + "\n" if rules else "") + "*\n")
        for name in ("console", "raw/scoping", "raw/hunts", "raw/inbound", "raw/datalake", "raw/incoming", "analysis/report",
                     "report/src", "report/build", "deliverables"):
            local(root, name).mkdir(parents=True, mode=0o700, exist_ok=True)
        for source, dest in templates:
            with atomic_output(dest) as stream:
                stream.write((ASSETS / source).read_text(encoding="utf-8"))
        write_json(config_path, config)
    print(f"Created case {case_id} in {root}")


AGENT_FIELDS = {
    "id", "uuid", "computerName", "osName", "osRevision", "osType", "machineType", "agentVersion", "siteName",
    "siteId", "accountName", "accountId", "groupName", "groupId", "isActive", "isDecommissioned", "networkStatus",
    "mitigationMode", "mitigationModeSuspicious", "infected", "activeThreats", "lastActiveDate", "registeredAt",
    "createdAt", "lastIpToMgmt", "externalIp", "domain", "operationalState", "isUpToDate", "scanStatus",
}


def rest_pages(path):
    """Follow saved REST pages in the same order as the console planner."""
    page, number, seen = path, 1, set()
    while page.is_file():
        data = read_json(page)
        yield data
        cursor = (data.get("pagination") or {}).get("nextCursor") if isinstance(data, dict) else None
        if not cursor:
            return
        if cursor in seen:
            raise ValueError(f"Repeated pagination cursor in {page.name}")
        seen.add(cursor)
        number += 1
        page = path.with_name(f"{path.stem}.page{number}.json")
    raise ValueError(f"Missing {page.name}. Save the next page before resolving agents.")


def agent_records(data):
    if isinstance(data, dict):
        if "data" in data:
            data = data["data"]
        elif all(isinstance(items, list) for items in data.values()):
            data = [row for candidates in data.values() for row in candidates]
    if not isinstance(data, list) or not all(isinstance(row, dict) for row in data):
        raise ValueError("Expected an agents response, a list of agents or a hostname-to-list mapping")
    return data


def resolve_agents(root, args):
    pages = list(rest_pages(Path(args.input)))
    rows = [row for page in pages for row in agent_records(page)]
    with case_lock(root):
        case = read_json(local(root, "case.json"))
        saved = local(root, "console/agents.json")
        if len(pages) == 1 and isinstance(pages[0], dict) and "data" not in pages[0] and saved.is_file():
            # A keyed import can refresh one named host, including an explicit empty list.
            refreshed = {h.casefold() for h in pages[0]}
            rows.extend(row for h, result in read_json(saved).items() if h.casefold() not in refreshed for row in result)
        scope = (scope_value(case.get("scope")) or "").split(":")
        summary, hosts = {}, {}
        for host in case["host_names"]:
            candidates = {}
            for row in rows:
                if str(row.get("computerName", "")).casefold() != host.casefold():
                    continue
                if scope[0] and row.get("accountId") and str(row["accountId"]) != scope[0]:
                    continue
                if len(scope) == 2 and row.get("siteId") and str(row["siteId"]) != scope[1]:
                    continue
                item = {k: v for k, v in row.items() if k in AGENT_FIELDS and not isinstance(v, (dict, list))}
                candidates[(str(row.get("uuid") or ""), str(row.get("id") or ""))] = edr.redact_row(item)
            summary[host] = list(candidates.values())
            if len(candidates) == 1 and summary[host][0].get("uuid"):
                hosts[host] = str(summary[host][0]["uuid"])
            else:
                reason = "ambiguous" if len(candidates) > 1 else "missing exact match or UUID"
                print(f"Warning: {host}: {reason} ({len(candidates)} exact matches)", file=sys.stderr)
        case["hosts"] = hosts
        write_json(saved, summary)
        write_json(local(root, "case.json"), case)
    print(f"Resolved {len(hosts)}/{len(summary)} hosts")


# uam_list_alerts has no confidenceLevel argument. The MCP read-only gate supports this GraphQL query.
INFORMATIONAL = """query Informational($first: Int, $after: String, $filters: [FilterInput!], $scope: ScopeSelectorInput) {
  alerts(first: $first, after: $after, viewType: ALL, filters: $filters, scope: $scope) {
    totalCount pageInfo { hasNextPage endCursor }
    edges { node { id name detectedAt confidenceLevel severity storylineId } }
  }
}"""


def plan_console(root, case, args):
    first, last = window(case, start=args.since)
    start, end = iso(first), iso(last)
    active_scope = scope_value(case.get("scope"))
    ids = active_scope.split(":") if active_scope else []
    rest_scope = dict(zip(("accountIds", "siteIds"), ids))
    selector = {"scopeType": "SITE" if len(ids) == 2 else "ACCOUNT", "scopeIds": ids[-1:]} if ids else {}
    folder = local(root, "console")
    timed = folder / ("since_" + start.replace(":", "")) if args.since else folder
    plan = []

    def emit(label, purpose, tool, arguments, path):
        # Only the generic GET supports server-side outputFile. Other responses are saved by the caller.
        number, page, pages, cursors = 1, path, [], set()
        while page.is_file():
            data = read_json(local(root, page))
            pages.append(data)
            if tool == "s1_api_get":
                cursor = (data.get("pagination") or {}).get("nextCursor") if isinstance(data, dict) else None
                next_args = arguments.setdefault("params", {})
                key = "cursor"
            else:
                if tool == "s1_api_post":
                    data = (data.get("data") or {}).get("alerts") or {}
                info = data.get("pageInfo", data) if isinstance(data, dict) else {}
                cursor = info.get("endCursor") if info.get("hasNextPage") else None
                next_args = arguments["body"]["variables"] if tool == "s1_api_post" else arguments
                key = "after"
            if not cursor:
                return pages
            if cursor in cursors:
                raise ValueError(f"Repeated pagination cursor in {page.name}")
            cursors.add(cursor)
            next_args[key] = cursor
            number += 1
            page = path.with_name(f"{path.stem}.page{number}.json")
        if tool == "s1_api_get":
            arguments["outputFile"] = server_path(root, page, args.mcp_case_dir)
        plan.append({"label": label, "purpose": purpose, "tool": tool, "arguments": arguments, "outputFile": str(page)})
        return pages

    def get(label, purpose, endpoint, params=None, directory=folder):
        return emit(label, purpose, "s1_api_get", {"path": V21 + endpoint, "params": params or {}},
                    directory / f"{label}.json")

    names = case["host_names"]
    get("agent_lookup", "Resolve agent identities, including decommissioned installations", "agents",
        {**rest_scope, "computerName__contains": ",".join(names), "isDecommissioned": "true,false", "limit": 1000})
    summary_path = local(root, "console/agents.json")
    summary = read_json(summary_path) if summary_path.is_file() else {}
    hosts = {component(k): v for k, v in case["hosts"].items() if k in names and v}
    agents = [a for host, uuid in hosts.items() for a in summary.get(host, []) if a.get("uuid") == uuid]
    times = {"createdAt__gte": start, "createdAt__lte": end}
    limits = {**rest_scope, **times, "limit": 1000}
    for host, uuid in hosts.items():
        get("star_" + host, f"Read STAR alerts for {host}", "cloud-detection/alerts",
            {**limits, "origAgentUuid__contains": uuid}, timed)
        emit("asset_" + host, f"Read asset criticality, tags and coverage for {host}", "asset_inventory_get",
             {"agentUuid": uuid, **({"scope": selector} if selector else {})}, folder / f"asset_{host}.json")
    agent_ids = ",".join(sorted({str(a["id"]) for a in agents if a.get("id")}))
    if agent_ids:
        pages = get("threats", "Read threats on resolved agents for timeline and note pivots", "threats",
                    {**limits, "agentIds": agent_ids}, timed)
        threat_ids = set()
        for page in pages:
            rows = page.get("data", page.get("threats", [])) if isinstance(page, dict) else page
            threat_ids.update(component(str(row["id"])) for row in rows if row.get("id"))
        for tid in sorted(threat_ids):
            for kind in ("timeline", "notes"):
                get(f"threat_{tid}_{kind}", f"Read threat {tid} {kind}", f"threats/{tid}/{kind}", {"limit": 1000}, timed)
        get("agent_activities", "Trace responder and agent actions", "activities",
            {**limits, "agentIds": agent_ids, "sortBy": "createdAt", "sortOrder": "asc"}, timed)

    accounts = {str(a["accountId"]) for a in agents if a.get("accountId")} | set(ids[:1])
    sites = {str(a["siteId"]) for a in agents if a.get("siteId")} | set(ids[1:])
    groups = {str(a["groupId"]) for a in agents if a.get("groupId")}
    for level, keys in (("account", accounts), ("site", sites), ("group", groups)):
        for key in sorted(map(component, keys)):
            get(f"{level}_{key}_policy", f"Read {level} policy and inheritance", f"{level}s/{key}/policy")
            if level == "group":
                for kind in EXCLUSION_TYPES:
                    get(f"exclusions_{key}_{kind}", f"Read applicable {kind} exclusions including parent scopes",
                        "exclusions", {"groupIds": key, "includeParents": True, "type": kind, "limit": 1000})
            if level in {"account", "site"}:
                params = {"scopeLevel": level, "scopeId": key}
                base = "detection-library/platform-rules"
                get(f"platform_{level}_{key}", f"Read {level} platform detection rules", base, {**params, "limit": 200})
                get(f"platform_{level}_{key}_settings", f"Read {level} platform rule settings", base + "/settings", params)
    if accounts:
        get("account_activities", "Trace policy, exclusion and other administrative changes", "activities",
            {**limits, "accountIds": ",".join(sorted(accounts)), "sortBy": "createdAt", "sortOrder": "asc"}, timed)
    get("custom_rules", "Inventory custom and scheduled detection rules", "cloud-detection/rules",
        {**rest_scope, "isLegacy": False, "limit": 1000})
    get("tenant_threats", "Check threats across the selected scope for related activity", "threats", limits, timed)
    emit("uam_alerts", "Read Unified Alert Management alerts in the investigation window", "uam_list_alerts",
         {**selector, "startTime": start, "endTime": end, "first": 100}, timed / "uam_alerts.json")
    filters = [{"fieldId": "confidenceLevel", "stringEqual": {"value": "INFORMATIONAL"}},
               {"fieldId": "detectedAt", "dateTimeRange": {"start": int(first.timestamp() * 1000),
                                                          "end": int(last.timestamp() * 1000)}}]
    variables = {"first": 100, "filters": filters, **({"scope": selector} if selector else {})}
    emit("uam_informational", "Check INFORMATIONAL confidenceLevel explicitly and retain the count", "s1_api_post",
         {"path": V21 + "unifiedalerts/graphql", "body": {"query": INFORMATIONAL, "variables": variables}},
         timed / "uam_informational.json")
    emit("cases", "Find open and closed cases created in the investigation window", "case_list",
         {**selector, "includeClosed": True, "createdAfter": start, "createdBefore": end, "first": 100}, timed / "cases.json")
    return plan


def signature(query, scope):
    # Raising a row cap cannot change the events in an already complete interval.
    body = TRAILING_LIMIT.sub("", query).strip()
    return hashlib.sha256(json.dumps([body, scope or ""], ensure_ascii=False).encode()).hexdigest()


def load_manifest(root):
    path = local(root, "events/manifest.json")
    return read_json(path) if path.is_file() else {}


def coverage_index(root, manifest):
    """Index verified evidence once per plan, including zero-byte files from successful empty reads."""
    result = {}
    for key, entry in manifest.items():
        host, group = key.split("|")[:2]
        for p in entry["parts"]:
            if p["status"] == "OK" and not p["truncated"] and not p["partial"] and local(root, p["file"]).is_file():
                result.setdefault((host, group, p["signature"]), []).append(interval(p["start"], p["end"]))
    return result


def gaps(start, end, spans):
    """Subtract the union of successful intervals, clipping at the requested bounds."""
    cursor = start
    for left, right in sorted(spans):
        if left >= end:
            break
        if left > cursor:
            yield cursor, left
        cursor = max(cursor, right)
        if cursor >= end:
            return
    if cursor < end:
        yield cursor, end


def time_slices(start, end, step, daily=False):
    while start < end:
        edge = start.replace(hour=0, minute=0, second=0, microsecond=0) if daily else start
        following = min(edge + step, end)
        yield start, following
        start = following


def query_text(text, file, executable=False):
    if file:
        text = Path(file).read_bytes().decode("utf-8-sig")
        if executable:
            # Remove explanatory lines before submitting a hunt. Ingest keeps the supplied query verbatim.
            text = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("//")).strip()
    return text


def bounded_hunt(query, limit, uuids=(), source=None):
    edr.check_query(query)
    code = PQ_LITERALS.sub(lambda m: " " * len(m[0]), query)
    if re.match(r"^\s*\*\s*(?:\||$)", code) or re.search(r"\|\s*head\s+\d+\b", code, re.IGNORECASE):
        raise ValueError("Use a populated field as the initial predicate and | limit N to bound the result")
    if uuids or source:
        # Preserve top-level ORs and quoted pipes. A single event filter cannot constrain multiple sources.
        pipe = re.search(r"(?<!\|)\|(?!\|)", code)
        pos = pipe.start() if pipe else len(query)
        if (code[:pos].count("(") != code[:pos].count(")")
                or re.search(r"\|\s*(?:(?:sql|left|inner|outer)\s+)*(?:join|union|dataset|datasource)\b", code, re.IGNORECASE)):
            raise ValueError("For a multi-source hunt, put host predicates inside each source in the supplied query")
        predicate = (f"agent.uuid in ({edr.quote_list(uuids)})" if uuids
                     else f"dataSource.name = {edr.quote_list([source])}")
        initial = query[:pos].strip()
        if initial:
            predicate += f" AND ({initial}\n)"
        query = (predicate + " " + query[pos:]).rstrip()
    cap = TRAILING_LIMIT.search(query)
    if cap and int(cap[1]) <= limit:
        if int(cap[1]) < 1:
            raise ValueError("The query row limit must be positive")
        return query, int(cap[1])
    body = query[:cap.start()].rstrip() if cap else query.rstrip()
    return f"{body} | limit {limit}", limit


def label_info(label, start, end, case):
    """Decode a reference label. A split part keeps its parent's original window in its label."""
    parts = re.sub(r"(?:~[0-9]+)+$", "", label).split("|")
    if len(parts) in (2, 3) and parts[0] in ("scope", "hunt", "inbound", "datalake"):
        kind, name = parts[:2]
        component(name)
        if kind == "inbound" and name not in case["host_names"]:
            raise ValueError("Unknown inbound host")
        return kind, name, None
    if len(parts) != 4:
        raise ValueError("Use the label from plan-queries, including the parent window for a host collection")
    host, group, a, b = parts
    component(host)
    component(group)
    left, right = interval(a, b)
    if host not in case["host_names"] or start < left or end > right:
        raise ValueError("Part is outside its declared host or parent window")
    return "host", host, f"{host}|{group}|{iso(left)}|{iso(right)}"


def evidence_paths(root, kind, name, key, start, end, query_id, query):
    span = f"{iso(start)}__{iso(end)}".replace(":", "")
    if kind == "host":
        relative = Path("events", name, key.split("|")[1], span + ".jsonl")
    elif kind in ("hunt", "datalake"):
        relative = Path("raw/hunts" if kind == "hunt" else "raw/datalake", name, f"{span}__{query_id[:16]}.jsonl")
    else:
        directory = "scoping" if kind == "scope" else "inbound"
        relative = Path("raw", directory, f"{name}__{span}__{query_id[:16]}.jsonl")
    # Keep the full LRQ envelope (including truncation flags) in transit. Only ingestion
    # creates the redacted evidence file, so an interrupted export cannot satisfy resume.
    transport_id = hashlib.sha256((query_id + query.strip()).encode()).hexdigest()[:16]
    staging = Path("raw/incoming", relative.parent, f"{span}__{name}__{transport_id}.json")
    return local(root, relative), local(root, staging)


def data_sources(query):
    """Name the Data Lake sources a query reads, for Annex Q."""
    names = [value[1:-1] for match in DATA_SOURCE.finditer(query)
             for value in re.findall(PQ_STRING, match[1])]
    names = list(dict.fromkeys(names))
    return ("Singularity Data Lake: " + ", ".join(names)) if names else "Singularity Data Lake (all sources)"


# Commands that keep one output row per matched event, so matchCount above the row count means rows were cut.
# filter, group, top and joins change the row count legitimately and are excluded.
ROW_PRESERVING = {"columns", "sort", "limit", "let", "parse", "lookup"}


def data_lake_scope(scope):
    """Bind Data Lake queries at account level. The MCP narrows a site scope with site.id, a field
    that only SentinelOne sources carry, so a site scope would silently drop third-party sources."""
    return scope.split(":")[0] if scope else scope


def plan_queries(root, case, args):
    options = case["collection"]
    limit = args.row_limit if args.row_limit is not None else options["row_limit"]
    slices = args.slices if args.slices is not None else options["slices"]
    hours = args.slice_hours if args.slice_hours is not None else options["slice_hours"]
    if type(limit) is not int or limit < 1 or type(slices) is not int or not 1 <= slices <= 15:
        raise ValueError("Use a positive row limit and 1 to 15 MCP slices")
    if not math.isfinite(hours) or hours <= 0 or timedelta(hours=hours) < timedelta(milliseconds=1):
        raise ValueError("Slice width must be at least one millisecond")
    step = timedelta(hours=hours)
    scope = scope_value(args.scope if args.scope is not None else case.get("scope"))
    coverage = coverage_index(root, load_manifest(root))
    apps = case["app_processes"]
    hosts = case["hosts"]
    selected = case["host_names"] if args.hosts in (None, "all") else csv_values(args.hosts)
    if args.mode not in ("hunt", "datalake") and (args.query is not None or args.query_file):
        raise ValueError("Use --mode hunt or --mode datalake for a supplied query")
    if args.mode in ("sources", "datalake") and args.hosts is not None:
        raise ValueError("Data Lake modes query sources, not hosts. Put any host or address filter in the query")
    if args.mode != "datalake" and args.source is not None:
        raise ValueError("--source applies to --mode datalake")
    if args.mode not in ("hunt", "sources", "datalake") or args.hosts is not None:
        missing = [h for h in selected if h not in case["host_names"] or not hosts.get(h)]
        if missing:
            raise ValueError(f"Unresolved hosts: {', '.join(missing)}. Resolve agents or select hosts with --hosts.")
    plan = []

    def add(label, query, start, end, purpose, row_limit=limit):
        edr.check_query(query)
        kind, name, key = label_info(label, start, end, case)
        qid = signature(query, data_lake_scope(scope) if kind == "datalake" else scope)
        spans = coverage.get((name, key.split("|")[1], qid), []) if key else []
        _, pending = evidence_paths(root, kind, name, key, start, end, qid, query)
        windows = [(start, end)] if pending.is_file() else gaps(start, end, spans)
        for a, b in windows:
            dest, stage = evidence_paths(root, kind, name, key, a, b, qid, query)
            if kind != "host" and dest.is_file() and not stage.is_file():
                continue
            # A daily aggregate with sample arrays cannot be merged by the MCP across LRQ slices.
            n = 1 if re.search(r"\|\s*group\b", query, re.IGNORECASE) else slices
            arguments = {"query": query, "startTime": iso(a), "endTime": iso(b), "edrStrict": True,
                         "slices": n, "maxRows": row_limit, "previewRows": 0,
                         "outputFile": server_path(root, stage, args.mcp_case_dir)}
            if kind == "datalake":
                # Non-EDR sources have their own schemas. Strict EDR field checking would reject them.
                del arguments["edrStrict"]
            job_scope = data_lake_scope(scope) if kind == "datalake" else scope
            if job_scope:
                arguments["scope"] = job_scope
            job = {"label": label, "purpose": args.purpose or purpose, "tool": "powerquery_run",
                   "arguments": arguments, "inputFile": str(stage)}
            if job_scope != scope:
                job["scopeNote"] = (f"Account scope {job_scope}: third-party sources carry no site, so a site filter "
                                    "would drop them. Add site.id to the query to narrow SentinelOne sources.")
            if stage.is_file():
                job["inputReady"] = True
            plan.append(job)

    if args.mode == "scope":
        end = utc(args.end or case["window"]["end"])
        days = args.days if args.days is not None else case["scope_days"]
        if days < 1:
            raise ValueError("Scoping days must be positive")
        last_day = (end - timedelta(microseconds=1)).date()
        start = utc(args.start) if args.start else utc((last_day - timedelta(days=days - 1)).isoformat())
        if start >= end:
            raise ValueError("Scoping end must be after its start")
        queries = edr.scoping_queries((hosts[h] for h in selected), apps, limit)
        signals = csv_values(args.signals) if args.signals else list(queries)
        if set(signals) - queries.keys():
            raise ValueError("Unknown scoping signal")
        for a, b in time_slices(start, end, timedelta(days=1), daily=True):
            for signal in signals:
                add(f"scope|{signal}|{a.date()}", queries[signal], a, b, SCOPE_PURPOSES[signal])
    elif args.mode in ("sources", "datalake"):
        start, end = window(case, start=args.start, end=args.end)
        if args.mode == "sources":
            name, text, source = "source_inventory", SOURCE_INVENTORY, None
            purpose = "Inventory the Data Lake sources that ingested events in the window"
            step = end - start
        else:
            if args.query is None and not args.query_file:
                raise ValueError("Supply the Data Lake query with --query or --query-file")
            if args.query is not None and args.query_file:
                raise ValueError("Use either --query or --query-file")
            source = args.source.strip() if args.source else None
            if args.source is not None and not source:
                raise ValueError("--source needs a dataSource.name value")
            name = component(args.name or (Path(args.query_file).stem if args.query_file else "datalake"))
            if name == "source_inventory":
                raise ValueError("source_inventory is reserved for --mode sources")
            text = query_text(args.query, args.query_file, executable=True)
            if not source and not DATA_SOURCE.search(text):
                raise ValueError("Bind the query to its source with --source or a dataSource.name predicate")
            purpose = case["report"]["hunt_purposes"].get(name, f"Query {source or 'Data Lake'} events for {name}")
        query, cap = bounded_hunt(text, limit, source=source)
        for a, b in time_slices(start, end, step):
            add(f"datalake|{name}|{iso(a)}", query, a, b, purpose, cap)
    elif args.mode == "hunt":
        name = component(args.name or (Path(args.query_file).stem if args.query_file else "hunt"))
        file = args.query_file or (ASSETS / "hunts" / (name + ".pq") if args.query is None else None)
        uuids = [hosts[h] for h in selected] if args.hosts is not None else []
        text = query_text(args.query, file, executable=True)
        if args.query is None and not args.query_file and EXAMPLE_ADDRESS.search(text):
            raise ValueError(f"The bundled hunt {name} still holds example addresses. Copy it, bind your "
                             "indicators and pass it with --query-file")
        query, cap = bounded_hunt(text, limit, uuids)
        purpose = case["report"]["hunt_purposes"].get(name, f"Check {name} across the selected scope")
        for a, b in time_slices(*window(case, start=args.start, end=args.end), step):
            add(f"hunt|{name}|{iso(a)}", query, a, b, purpose, cap)
    else:
        for host in selected:
            start, end = window(case, host, args.start, args.end)
            uuid = hosts[host]
            if args.mode == "inbound":
                cap = min(5000, limit)
                add(f"inbound|{host}|{iso(start)}", edr.inbound_query(uuid, cap), start, end,
                    f"Identify inbound connections on {host}", cap)
                continue
            if args.mode == "storyline":
                if not args.sids:
                    raise ValueError("Specify one or more storyline IDs with --sid")
                queries = [(f"storyline_{component(sid)}", edr.storyline_query(uuid, sid, limit),
                            f"Reconstruct both sides of storyline {sid} on {host}") for sid in csv_values(args.sids)]
            else:
                names = csv_values(args.groups) if args.groups else list(GROUP_PURPOSES)
                if set(names) - GROUP_PURPOSES.keys():
                    raise ValueError("Unknown host collection group")
                queries = [(group, edr.host_query(uuid, predicate, columns, limit), GROUP_PURPOSES[group])
                           for group, predicate, columns in edr.groups(apps) if group in names]
            for group, query, purpose in queries:
                for index, (a, b) in enumerate(time_slices(start, end, step)):
                    label = f"{host}|{group}|{iso(a)}|{iso(b)}"
                    if args.mode == "storyline" and (a, b) != (start, end):
                        # Retain the requested storyline window even if collection stops after the first slice.
                        label = f"{host}|{group}|{iso(start)}|{iso(end)}~{index}"
                    add(label, query, a, b, purpose)
    return plan


def read_export(path):
    """Accept MCP full-result JSON, arrays and JSONL (including a single event or an empty file)."""
    if path is None:
        return [], {}
    data = path.read_text(encoding="utf-8-sig").strip()
    if not data:
        return [], {}
    meta = {}
    try:
        value = json.loads(data)
    except json.JSONDecodeError:
        rows = [json.loads(line) for line in data.splitlines() if line.strip()]
    else:
        if isinstance(value, list):
            rows = value
        elif isinstance(value, dict):
            if "rows" in value or "matches" in value:
                meta = value
                rows = meta["rows"] if "rows" in meta else meta["matches"]
            elif "outputFile" in value and ("preview" in value or "rowsWritten" in value):
                raise ValueError("This is an MCP preview receipt. Ingest its full outputFile.")
            elif value.get("isError") or (
                (value.get("error") or value.get("errors") or value.get("status") == "ERROR")
                and set(value) <= {"error", "errors", "message", "status", "code", "matchCount", "details"}
            ):
                rows, meta = [], value
            else:
                rows = [value]
        else:
            rows = value
    if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
        raise ValueError("Each result row must be a JSON object")
    return rows, meta


def classify(meta, count, args, query, row_limit):
    cap = TRAILING_LIMIT.search(query)
    if cap:
        row_limit = min(row_limit, int(cap[1]))
    if row_limit < 1:
        raise ValueError("Row limit must be positive")
    statuses = {args.status or "OK", str(meta.get("status") or "OK").upper()}
    error = args.error or meta.get("error") or meta.get("errors")
    if not error and (meta.get("isError") or "ERROR" in statuses):
        messages = [v["text"] for v in meta.get("content", []) if isinstance(v, dict) and isinstance(v.get("text"), str)]
        error = meta.get("message") or "\n".join(messages) or None
    match_count = args.match_count if args.match_count is not None else meta.get("matchCount")
    if match_count is not None:
        match_count = int(match_count)
        if match_count < 0:
            raise ValueError("matchCount must be non-negative")
    slices = meta.get("sliceSummary") or []
    at_cap = any(int(part["rows"]) >= row_limit for part in slices) if slices else count >= row_limit
    truncated = bool("TRUNCATED" in statuses or meta.get("truncated") or meta.get("truncatedByServerCap")
                     or meta.get("anySliceTruncated") or int(meta.get("totalRows") or 0) > count or at_cap)
    partial = bool("PARTIAL" in statuses or meta.get("partial") or meta.get("partialResultsDueToTimeLimit")
                   or meta.get("anySlicePartial") or int(meta.get("omittedEvents") or 0) > 0
                   or int(meta.get("totalOmittedEvents") or 0) > 0)
    # matchCount can count input events for an aggregate. Only a simple event projection is one row per match.
    pipeline = re.findall(r"\|\s*(\w+)", query.lower())
    if match_count is not None and match_count > count and set(pipeline) <= ROW_PRESERVING:
        truncated = True
    if statuses - set(STATUSES):
        error = error or "Unrecognized result status"
    if error or meta.get("isError") or "ERROR" in statuses:
        status = "ERROR"
    elif partial:
        status = "PARTIAL"
    elif truncated:
        status = "TRUNCATED"
    else:
        status = "OK"
    return status, match_count, truncated, partial, edr.redact(error)


def evidence_preview(rows):
    """Prefer rows with concrete observables, keeping the original order among equal scores."""
    def score(row):
        values = row.get("values") if isinstance(row.get("values"), dict) else row
        present = {k for k, v in values.items() if v is not None and v != "" and v != edr.MASK}
        probative = {"tgt.process.cmdline", "src.process.cmdline", "indicator.name", "tgt.file.path", "registry.keyPath",
                     "event.login.userName", "dst.ip.address", "event.dns.request", "cmdScript.content", "n"}
        return (len(present & probative), len(present))

    return sorted((row for row in rows if score(row)[1]), key=score, reverse=True)[:3]


def update_manifest(root, manifest, key, part):
    host, group = key.split("|")[:2]
    prefix = f"{host}|{group}|"
    entry = manifest.setdefault(key, {"parts": [], "problems": []})
    if part["status"] == "OK":
        # A retry can attach the same evidence file to a smaller parent window. Count it once.
        for k, existing in manifest.items():
            if k.startswith(prefix):
                existing["parts"] = [p for p in existing["parts"] if p["file"] != part["file"]]
    else:
        entry["problems"].append(part.copy())
    entry["parts"].append(part)
    entry["signature"] = part["signature"]
    related = {k: e for k, e in manifest.items() if k.startswith(prefix)}
    coverage = coverage_index(root, related)
    for k, existing in related.items():
        _, _, start, end = k.split("|")
        spans = coverage.get((host, group, existing["signature"]), [])
        existing["complete"] = not any(gaps(*interval(start, end), spans))
        existing["rows"] = sum(p["n_rows"] for p in existing["parts"] if p["status"] == "OK")


def ingest(root, case, args):
    query = query_text(args.query, args.query_file)
    edr.check_query(query)
    start, end = interval(args.start, args.end)
    scope = args.scope if args.scope is not None else scope_value(case.get("scope"))
    kind, name, key = label_info(args.label, start, end, case)
    if kind == "datalake":
        scope = data_lake_scope(scope)
    qid = signature(query, scope)
    dest, stage = evidence_paths(root, kind, name, key, start, end, qid, query)
    source = Path(args.input) if args.input else None
    if not source and stage.is_file() and args.status != "ERROR" and not args.error:
        source = stage
    if source:
        resolved = source.resolve()
        incoming = local(root, "raw/incoming")
        if resolved != stage and any(resolved.is_relative_to(incoming / sub) for sub in ("events", "raw")):
            raise ValueError("The staging file belongs to a different plan item. Check the label, query, scope and interval.")
    if source and not source.exists() and (args.status in {"ERROR", "PARTIAL", "TRUNCATED"} or args.error
                                            or args.match_count == 0):
        source = None
    if source is None and not (args.status in {"ERROR", "PARTIAL", "TRUNCATED"} or args.error
                               or args.match_count == 0):
        raise ValueError("No result to ingest. Pass --input with the MCP export, --match-count 0 to record an "
                         "empty result, or --status ERROR --error to record a failed attempt.")
    rows, meta = read_export(source)
    for field, expected in (("startTime", start), ("endTime", end)):
        if meta.get(field) and utc(meta[field]) != expected:
            raise ValueError(f"MCP {field} differs from the specified interval")
    applied = meta.get("scopeApplied") or {}
    if "scope" in applied:
        if scope and scope != applied["scope"]:
            raise ValueError("The exported MCP scope differs from the declared scope")
        if not scope and applied["scope"]:
            scope = scope_value(applied["scope"])
            qid = signature(query, scope)
            dest, _ = evidence_paths(root, kind, name, key, start, end, qid, query)
            print(f"MCP applied its configured scope {scope}. Use --scope {scope} to resume.", file=sys.stderr)
    terminal = TRAILING_LIMIT.search(query)
    cap = args.row_limit
    if cap is None:
        cap = int(terminal[1]) if terminal else case["collection"]["row_limit"]
    status, match_count, truncated, partial, error = classify(meta, len(rows), args, query, cap)
    if source is None and match_count and status == "OK":
        status, partial = "PARTIAL", True
    rows = [edr.redact_row(row) for row in rows]
    ts = iso(datetime.now(UTC))
    if status != "OK":
        # Keep unsuccessful samples for review without publishing them as a completed export.
        dest = dest.parent / "problems" / f"{dest.stem}__{ts.replace(':', '')}_{status}.jsonl"
    dest = local(root, dest)
    key = key or f"@{kind}|{name}|{iso(start)}|{iso(end)}"
    record = {
        "ts": ts, "label": edr.redact(args.label), "purpose": edr.redact(args.purpose or ""), "query": edr.redact(query),
        "start": iso(start), "end": iso(end), "scope": edr.redact(scope), "status": status, "n_rows": len(rows),
        "matchCount": match_count, "truncated": truncated, "partial": partial, "error": error,
        "evidence_preview": evidence_preview(rows),
    }
    if record["query"] != query:
        record["query_redacted"] = True
    if meta.get("effectiveQuery"):
        record["effectiveQuery"] = edr.redact(meta["effectiveQuery"])
    if kind == "datalake":
        record["data_source"] = data_sources(query)
    with case_lock(root):
        manifest = load_manifest(root)
        relative = dest.relative_to(root).as_posix()
        # Preserve both collections if a different scope or predicate requests the same host/interval.
        if (kind == "host" and status == "OK" and dest.is_file()
                and any(p["file"] == relative and p["signature"] != qid for e in manifest.values() for p in e["parts"])):
            dest = local(root, dest.parent / "variants" / qid[:16] / dest.name)
            relative = dest.relative_to(root).as_posix()
        record["evidence_file"] = relative
        with atomic_output(dest) as stream:
            for row in rows:
                stream.write(json.dumps(row, ensure_ascii=False) + "\n")
            # Publish the evidence only after the audit record is durable. A failed promotion stays retriable.
            log_fd = os.open(local(root, "raw/pq_log.jsonl"), os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
            with os.fdopen(log_fd, "a", encoding="utf-8", newline="\n") as log:
                log.write(json.dumps(record, ensure_ascii=False) + "\n")
                log.flush()
                os.fsync(log.fileno())
        part = {"start": iso(start), "end": iso(end), "signature": qid, "status": status, "n_rows": len(rows),
                "truncated": truncated, "partial": partial, "error": error, "file": relative}
        update_manifest(root, manifest, key, part)
        write_json(local(root, "events/manifest.json"), manifest)
        if source and source.resolve() == stage:
            stage.unlink(missing_ok=True)
    print(f"{status} {len(rows)} rows, {relative}")


def show_status(root, case):
    manifest = load_manifest(root)
    coverage = coverage_index(root, manifest)
    for host in case["host_names"]:
        print(host + ("" if host in case["hosts"] else " (unresolved)"))
        host_entries = {key: e for key, e in manifest.items() if key.startswith(host + "|")}
        groups = list(dict.fromkeys([*GROUP_PURPOSES, *(key.split("|")[1] for key in host_entries)]))
        for group in groups:
            entries = {k: e for k, e in host_entries.items() if k.split("|")[1] == group}
            problems = sum(len(e["problems"]) for e in entries.values())
            if group in GROUP_PURPOSES or group.startswith("storyline_"):
                complete = False
                if host in case["hosts"] and group in GROUP_PURPOSES:
                    # Check the whole case even if only the first planned slice was ingested.
                    predicate, fields = next((p, f) for g, p, f in edr.groups(case["app_processes"]) if g == group)
                    query = edr.host_query(case["hosts"][host], predicate, fields, case["collection"]["row_limit"])
                    spans = coverage.get((host, group, signature(query, case.get("scope"))), [])
                    complete = not any(gaps(*window(case, host), spans))
                elif host in case["hosts"]:
                    query = edr.storyline_query(case["hosts"][host], group[len("storyline_"):])
                    spans = coverage.get((host, group, signature(query, case.get("scope"))), [])
                    complete = all(not any(gaps(*interval(*k.split("|")[2:]), spans)) for k in entries)
            else:
                complete = bool(entries) and all(e["complete"] for e in entries.values())
            print(f"  {group}  {'COMPLETE' if complete else 'INCOMPLETE'}  {problems} problem part(s)")
    lake = {}
    for key, entry in manifest.items():
        if key.startswith("@datalake|"):
            lake.setdefault(key.split("|")[1], []).append(entry)
    if lake:
        # Measure each Data Lake query against the case window, as host groups are.
        print("Data Lake (against the case window)")
        start, end = window(case)
        for name, entries in lake.items():
            missing = min((list(gaps(start, end, spans)) for (kind, group, _), spans in coverage.items()
                           if kind == "@datalake" and group == name), key=len, default=[(start, end)])
            problems = sum(len(e["problems"]) for e in entries)
            state = "COMPLETE" if not missing else f"INCOMPLETE ({len(missing)} uncovered interval(s))"
            print(f"  {name}  {state}  {problems} problem part(s)")
    log = local(root, "raw/pq_log.jsonl")
    total = 0
    if log.is_file():
        with log.open(encoding="utf-8") as stream:
            total = sum(1 for line in stream if line.strip())
    problems = sum(len(e["problems"]) for e in manifest.values())
    print(f"Total problem parts: {problems}\nTotal logged queries: {total}")


def arguments():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--case-dir", help="Start the search for case.json here (default: current directory)")
    sub = parser.add_subparsers(dest="command", required=True)
    init = sub.add_parser("init", help="Create a private customer case")
    init.add_argument("dir")
    for name in ("org", "start", "end"):
        init.add_argument("--" + name, required=True)
    init.add_argument("--hosts", help="Comma-separated hostnames (optional for --report-type non-endpoint or hunt)")
    init.add_argument("--report-type", choices=tuple(REPORT_TYPES), default="intrusion",
                      help="Report skeleton: intrusion (multi-host, default), single-alert, non-endpoint or hunt")
    for name in ("team", "console", "scope", "author", "prepared-for", "case-id"):
        init.add_argument("--" + name)
    init.add_argument("--incident", default="")
    init.add_argument("--author-title", default="")
    init.add_argument("--app-processes", default="w3wp.exe")
    init.add_argument("--accent-color", default="#1D4ED8")
    init.add_argument("--allow-synced", action="store_true")
    init.add_argument("--unscoped", action="store_true",
                      help="Allow a case with no account scope (a token that reaches a single account)")
    resolve = sub.add_parser("resolve-agents", help="Resolve exact hostnames from saved agent results")
    resolve.add_argument("--input", required=True)
    console = sub.add_parser("plan-console", help="Plan the next available console reads and pages")
    console.add_argument("--since", help="Override the case window start for time-bounded reads")
    pq = sub.add_parser("plan-queries", help="Plan bounded, resumable EDR and Data Lake queries")
    pq.add_argument("--mode", choices=("scope", "hosts", "storyline", "inbound", "hunt", "sources", "datalake"),
                    required=True)
    pq.add_argument("--source", help="dataSource.name that --mode datalake binds the query to")
    pq.add_argument("--host", "--hosts", dest="hosts", help="Comma-separated case hostnames (default: all)")
    pq.add_argument("--groups", help="Comma-separated per-host groups")
    pq.add_argument("--signals", help="Comma-separated daily scoping signals")
    pq.add_argument("--sid", "--sids", "--storyline-id", dest="sids", help="Comma-separated storyline IDs")
    pq.add_argument("--name", "--hunt", dest="name", help="Hunt identifier or bundled hunt name")
    pq.add_argument("--days", type=int, help="UTC calendar days to scope, including the last observed day")
    pq.add_argument("--slice-hours", type=float, help="Duration of each resumable host or hunt window")
    pq.add_argument("--slices", type=int, help="Parallel MCP slices per call (1 to 15, aggregates use 1)")
    save = sub.add_parser("ingest-pq", help="Mask and record one MCP result or a failed attempt")
    save.add_argument("--label", required=True, help="Use the parent label for split retries")
    save.add_argument("--input", help="Full local export. Omit to record zero rows or an error.")
    save.add_argument("--status", choices=STATUSES)
    save.add_argument("--match-count", type=int)
    save.add_argument("--error")
    for cmd in (console, pq):
        cmd.add_argument("--mcp-case-dir", help="Absolute path of this shared case on the MCP server")
    for cmd in (pq, save):
        cmd.add_argument("--scope", help="Numeric account ID or accountID:siteID")
        cmd.add_argument("--purpose")
        cmd.add_argument("--row-limit", type=int)
        cmd.add_argument("--start", required=cmd is save)
        cmd.add_argument("--end", required=cmd is save)
        query = cmd.add_mutually_exclusive_group(required=cmd is save)
        query.add_argument("--query")
        query.add_argument("--query-file")
    status = sub.add_parser("status", help="Summarize host coverage and logged query attempts")
    for cmd in (resolve, console, pq, save, status):
        cmd.add_argument("--case-dir", default=argparse.SUPPRESS, help=argparse.SUPPRESS)
    return parser.parse_args()


def main():
    args = arguments()
    if args.command == "init":
        initialize(args)
        return
    root = case_root(args.case_dir)
    case = read_json(local(root, "case.json"))
    if args.command == "resolve-agents":
        resolve_agents(root, args)
    elif args.command == "plan-console":
        print(json.dumps(plan_console(root, case, args), indent=2, ensure_ascii=False))
    elif args.command == "plan-queries":
        print(json.dumps(plan_queries(root, case, args), indent=2, ensure_ascii=False))
    elif args.command == "ingest-pq":
        ingest(root, case, args)
    elif args.command == "status":
        show_status(root, case)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError) as error:
        sys.exit(str(error))
