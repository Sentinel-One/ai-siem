#!/usr/bin/env python3
"""Rank the tenant's exploitable CVEs and map each to hunts. Standard library only, offline.

The data comes from the SentinelOne platform (XSPM vulnerability findings over
`s1_api_post /web/api/v2.1/xspm/findings/vulnerabilities/graphql`, a read). KEV is a filter on
that API, not a field, so the KEV-flagged findings are fetched by their own request.

`--target hosted` writes the same reads as `vuln_search` calls for the SentinelOne hosted MCP
server. Its results carry neither KEV status nor exploit maturity, so maturity is read as two
sets (HIGH, FUNCTIONAL) and each set's pages label their findings in `rank`.

A large tenant carries hundreds of millions of open findings, so the sets are never paged in full.
Each set is read CVE by CVE: pages sort by EPSS, highest first, and every request after the first
excludes the CVEs already seen, so each page brings new CVEs. Then one read per prioritised CVE
returns its affected assets, with container images left out.

Subcommands:
  requests [--since ISO] [--page-size N] [--target T]
                                           print the first request of each set
  next --request NAME --pages P [P ...] [--target T]
                                           print the set's next request, or {"done": true}
  rank --findings F [F ...] --kev-findings K [K ...] [--maturity-high H ...] [--maturity-functional F ...]
       [--asset-pages A [A ...]] [--kev-catalog C] [--state S] [--out O]
                                           tier the CVEs and attach hunt playbooks
  assets --cves C [--priorities P1,P2] [--target T]
                                           print one affected-asset request per prioritised CVE
  targets --cves C --registry R --out O [--priorities P1,P2]
                                           Tier 1 targets: each playbook hunt scoped to the affected hosts

Tiers (SSVC style, never EPSS x CVSS):
  P1  on the CISA KEV catalogue or exploited in the wild
  P2  EPSS band 0.75 to 1.0, or exploit maturity HIGH
  P3  SentinelOne risk score 9 or above, or FUNCTIONAL exploit maturity
  watch  everything else with a published exploit (PROOF_OF_CONCEPT)
"""

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import hunt_compile as hc  # noqa: E402

PATH = "/web/api/v2.1/xspm/findings/vulnerabilities/graphql"
NODE = ("id name severity status detectedAt lastSeenAt product vendor "
        "asset { id name type category subcategory } "
        "cve { id publishedDate epssScore exploitedInTheWild exploitMaturity riskScore nvdBaseScore } "
        "software { name version fixVersion vendor type }")
QUERY = ("query Hunt($filters: [FilterInput!], $first: Int!, $after: String, $sorts: [SortInput!]) { "
         "vulnerabilities(filters: $filters, first: $first, after: $after, sorts: $sorts) { totalCount "
         f"edges {{ node {{ {NODE} }} }} pageInfo {{ hasNextPage endCursor }} }} }}")
# Open = anything not closed. RISK_ACKED stays in: an accepted risk is still exploitable.
OPEN = {"fieldId": "status", "stringIn": {"values": ["RESOLVED", "SUPPRESSED"]}, "isNegated": True}
CVE_ID = re.compile(r"^CVE-\d{4}-\d{4,}$")
SORT = [{"by": "cveEpssScore", "order": "DESC"}]
# Asset types that are not hosts. "Container Image" is filtered on the server; the pattern also
# catches repositories, registries and functions when building host hunt values.
NOT_HOST_TYPES = ["Container Image"]
NOT_HOST = re.compile(r"image|repositor|registry|function|lambda|serverless", re.IGNORECASE)
MAX_CVES = 500
MAX_ASSET_READS = 30
# s1-secops-mcp: XSPM GraphQL through s1_api_post. hosted: vuln_search on the SentinelOne hosted MCP server.
TARGETS = ("s1-secops-mcp", "hosted")


def read(name, filters, first, target="s1-secops-mcp", sorts=None, **extra):
    """One findings read, shaped for the target's tool."""
    args = {"first": first, "filters": filters}
    if sorts:
        args["sorts"] = sorts
    if target == "hosted":
        return {"name": name, **extra, "tool": "vuln_search", "arguments": args}
    if target != "s1-secops-mcp":
        raise SystemExit(f"Unknown target {target}; use one of {', '.join(TARGETS)}")
    return {"name": name, **extra, "tool": "s1_api_post", "path": PATH, "body": {"query": QUERY, "variables": args}}


def read_filters(request):
    return (request["arguments"] if "arguments" in request else request["body"]["variables"])["filters"]


def maturity_filter(*levels):
    return {"fieldId": "cveExploitMaturity", "stringIn": {"values": list(levels)}}


def requests(since=None, page_size=200, target="s1-secops-mcp"):
    """The first request of each set. `next_request` builds the following ones from the pages read."""
    def body(name, filters):
        return read(name, [OPEN, *filters], page_size, target, SORT)
    # The hosted results do not say which maturity a finding has, so each level is its own set.
    maturity = ([body("maturity_high", [maturity_filter("HIGH")]),
                 body("maturity_functional", [maturity_filter("FUNCTIONAL")])] if target == "hosted"
                else [body("maturity", [maturity_filter("HIGH", "FUNCTIONAL")])])
    out = [
        body("kev", [{"fieldId": "cveKevAvailable", "booleanEqual": {"value": True}}]),
        body("exploited", [{"fieldId": "cveExploitedInTheWild", "booleanEqual": {"value": True}}]),
        body("epss_high", [{"fieldId": "cveEpssScore", "stringIn": {"values": ["0.75-1.0"]}}]),
        *maturity,
        body("risk_critical", [{"fieldId": "cveRiskScore", "stringIn": {"values": ["9.0-10.0"]}}]),
    ]
    if since:
        start = int(datetime.fromisoformat(since.replace("Z", "+00:00")).timestamp() * 1000)
        out.append(body("new_since_last_run", [{"fieldId": "detectedAt", "dateTimeRange": {"start": start}}]))
    return out


def not_seen(cves):
    return {"fieldId": "cveId", "match": {"values": list(cves), "operator": "exactMatch"}, "isNegated": True}


def next_request(name, pages, since=None, page_size=200, max_cves=MAX_CVES, target="s1-secops-mcp"):
    """The set's next request, or (None, reason) when it is complete or at the CVE cap."""
    bodies = {b["name"]: b for b in requests(since, page_size, target)}
    if name not in bodies:
        raise SystemExit(f"Unknown request {name}; use one of {', '.join(bodies)}")
    seen, last = [], None
    for path in pages:
        last = [n for n in nodes(path) if isinstance(n.get("cve"), dict) and n["cve"].get("id")]
        before = len(seen)
        seen.extend(c for c in dict.fromkeys(n["cve"]["id"] for n in last) if c not in seen)
        if last and len(seen) == before:
            return None, f"{name}: a page brought no new CVE; the set is read ({len(seen)} CVEs)"
    if last is not None and not last:
        return None, f"{name}: complete, {len(seen)} CVEs in {len(pages)} requests"
    if len(seen) >= max_cves:
        return None, f"{name}: stopped at {len(seen)} CVEs (--max-cves {max_cves}); the rest have lower EPSS"
    body = json.loads(json.dumps(bodies[name]))
    if seen:
        read_filters(body).append(not_seen(seen))
    return body, None


def asset_requests(cves, priorities, first=500, max_reads=MAX_ASSET_READS, target="s1-secops-mcp"):
    """One read per prioritised CVE, in rank order: its open findings on hosts, container images left out.
    Returns the reads and the CVEs over the budget, whose assets come from the findings pages alone."""
    out, over = [], []
    for record in cves.get("ranked", []):
        if record["priority"] not in priorities:
            continue
        if len(out) >= max_reads:
            over.append(record["cve"])
            continue
        filters = [OPEN, {"fieldId": "cveId", "match": {"values": [record["cve"]], "operator": "exactMatch"}},
                   {"fieldId": "assetType", "stringIn": {"values": NOT_HOST_TYPES}, "isNegated": True}]
        out.append(read(f"assets:{record['cve']}", filters, first, target, cve=record["cve"]))
    return out, over


def total_count(path):
    data = hc.read_json(path)
    if isinstance(data, dict) and isinstance(data.get("body"), dict):
        data = data["body"]
    vulns = (data.get("data") or {}).get("vulnerabilities") if isinstance(data, dict) else None
    if not isinstance(vulns, dict) and isinstance(data, dict) and "edges" in data:
        vulns = data  # vuln_search returns the connection itself
    return vulns.get("totalCount") if isinstance(vulns, dict) else None


def nodes(path):
    data = hc.read_json(path)
    if isinstance(data, dict) and "body" in data and isinstance(data["body"], (dict, list)):
        data = data["body"]
    if isinstance(data, list):
        out = []
        for part in data:
            out.extend(nodes_from(part))
        return out
    return nodes_from(data)


def nodes_from(data):
    if isinstance(data, dict) and "node" in data:
        return [data["node"]]
    if isinstance(data, dict) and "id" in data and "cve" in data:
        return [data]
    container = data.get("data", data) if isinstance(data, dict) else {}
    vulns = container.get("vulnerabilities", container) if isinstance(container, dict) else {}
    edges = vulns.get("edges", []) if isinstance(vulns, dict) else []
    return [edge["node"] for edge in edges if isinstance(edge, dict) and isinstance(edge.get("node"), dict)]


def label_maturity(found, level):
    """Findings from a single-maturity set (hosted target): record the level the set was filtered on."""
    for node in found:
        cve = node.get("cve")
        if isinstance(cve, dict) and not cve.get("exploitMaturity"):
            cve["exploitMaturity"] = level
    return found


def epss(value):
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def tier(entry):
    reasons = []
    if entry["kev"]:
        reasons.append("CISA KEV")
    if entry["exploitedInTheWild"]:
        reasons.append("exploited in the wild")
    if reasons:
        return "P1", reasons
    score = entry["epss"]
    if score is not None and score >= 0.75:
        reasons.append(f"EPSS {score:.2f}")
    if entry["exploitMaturity"] == "HIGH":
        reasons.append("exploit maturity HIGH")
    if reasons:
        return "P2", reasons
    risk = entry["riskScore"]
    if risk is not None and risk >= 9:
        reasons.append(f"risk score {risk}")
    if entry["exploitMaturity"] == "FUNCTIONAL":
        reasons.append("functional exploit")
    if reasons:
        return "P3", reasons
    if entry["exploitMaturity"] == "PROOF_OF_CONCEPT":
        return "watch", ["proof-of-concept exploit"]
    return None, []


def load_playbooks(path):
    if not path.is_file():
        return []
    return hc.read_json(path).get("playbooks", [])


def match_playbooks(entry, playbooks):
    # The finding's own vendor/product name the scanner (SentinelOne, its module), so playbooks
    # match on the affected software, its vendor and the finding title instead.
    text = {"software": " ".join(entry["software"]), "software_vendor": " ".join(entry["vendors"]),
            "title": " ".join(entry["titles"])}
    text["any"] = " ".join(text.values())
    matched = []
    for book in playbooks:
        rules = book.get("match", {})
        if rules and all(re.search(pattern, text.get(field, ""), re.IGNORECASE) for field, pattern in rules.items()):
            matched.append(book)
        elif book.get("cves") and entry["cve"] in book["cves"]:
            matched.append(book)
    return matched


def rank(findings, kev_findings, kev_catalog, state, playbooks, top_assets=500, asset_pages=()):
    """asset_pages: (nodes, totalCount) per affected-asset read, one CVE each."""
    host_totals = {}
    asset_nodes = []
    for page_nodes, total in asset_pages:
        ids = {(n.get("cve") or {}).get("id") for n in page_nodes} - {None}
        if len(ids) == 1 and total is not None:
            cid = ids.pop()
            host_totals[cid] = max(host_totals.get(cid, 0), total)
        asset_nodes.extend(page_nodes)
    kev_ids = {n["cve"]["id"] for n in kev_findings if isinstance(n.get("cve"), dict) and n["cve"].get("id")}
    catalog = {}
    if kev_catalog:
        for v in kev_catalog.get("vulnerabilities", []):
            catalog[v.get("cveID")] = {"dateAdded": v.get("dateAdded"),
                                       "ransomware": v.get("knownRansomwareCampaignUse") == "Known",
                                       "dueDate": v.get("dueDate")}
    previous = set((state or {}).get("cve", {}).get("kevSeen", []))
    first_run = not (state or {}).get("cve", {}).get("runs")
    by_cve = {}
    for node in [*findings, *kev_findings, *asset_nodes]:
        cve = node.get("cve") or {}
        cid = cve.get("id")
        if not cid or not CVE_ID.match(cid):
            continue
        entry = by_cve.setdefault(cid, {
            "cve": cid, "kev": False, "exploitedInTheWild": False, "epss": None, "exploitMaturity": None,
            "riskScore": None, "nvdBaseScore": None, "published": cve.get("publishedDate"), "detectedBy": set(),
            "vendors": set(), "software": set(), "titles": set(), "assets": {}, "findings": set(), "firstDetected": None,
            "fixVersions": set(), "severities": set()})
        entry["kev"] = entry["kev"] or cid in kev_ids or cid in catalog
        entry["exploitedInTheWild"] = entry["exploitedInTheWild"] or bool(cve.get("exploitedInTheWild"))
        score = epss(cve.get("epssScore"))
        if score is not None:
            entry["epss"] = max(entry["epss"] or 0, score)
        maturity = cve.get("exploitMaturity")
        order = ["NOT_AVAILABLE", "UNPROVEN", "PROOF_OF_CONCEPT", "FUNCTIONAL", "HIGH"]
        if maturity in order and (entry["exploitMaturity"] not in order
                                  or order.index(maturity) > order.index(entry["exploitMaturity"])):
            entry["exploitMaturity"] = maturity
        for field in ("riskScore", "nvdBaseScore"):
            value = epss(cve.get(field))
            if value is not None:
                entry[field] = max(entry[field] or 0, value)
        if node.get("product"):
            entry["detectedBy"].add(node["product"])
        if node.get("name"):
            entry["titles"].add(node["name"])
        software = node.get("software") or {}
        if isinstance(software, str):
            software = {"name": software}
        if software.get("name"):
            entry["software"].add(software["name"])
        if software.get("vendor"):
            entry["vendors"].add(software["vendor"])
        if software.get("fixVersion"):
            entry["fixVersions"].add(software["fixVersion"])
        if node.get("severity"):
            entry["severities"].add(node["severity"])
        asset = node.get("asset") or {}
        if asset.get("id"):
            entry["assets"][asset["id"]] = {"name": asset.get("name"), "type": asset.get("type"),
                                            "category": asset.get("category")}
        entry["findings"].add(node.get("id"))
        detected = node.get("detectedAt")
        if detected and (entry["firstDetected"] is None or detected < entry["firstDetected"]):
            entry["firstDetected"] = detected
    ranked, watch = [], []
    for entry in by_cve.values():
        level, reasons = tier(entry)
        if not level:
            continue
        info = catalog.get(entry["cve"], {})
        books = match_playbooks(entry, playbooks)
        record = {
            "cve": entry["cve"], "priority": level, "reasons": reasons, "kev": entry["kev"],
            "exploitedInTheWild": entry["exploitedInTheWild"], "epss": entry["epss"],
            "exploitMaturity": entry["exploitMaturity"], "riskScore": entry["riskScore"],
            "nvdBaseScore": entry["nvdBaseScore"], "published": entry["published"],
            "software": sorted(entry["software"]), "softwareVendors": sorted(entry["vendors"]),
            "titles": sorted(entry["titles"])[:5], "detectedBy": sorted(entry["detectedBy"]), "fixAvailable": bool(entry["fixVersions"]),
            "assetCount": len(entry["assets"]), "findingCount": len(entry["findings"]),
            "hostFindings": host_totals.get(entry["cve"]),
            "assetsTruncated": host_totals.get(entry["cve"], 0) > len(entry["assets"]),
            "assets": [{"id": k, **v} for k, v in list(entry["assets"].items())[:top_assets]],
            "firstDetected": entry["firstDetected"],
            "kevDateAdded": info.get("dateAdded"), "knownRansomwareUse": info.get("ransomware"),
            "newlyKev": bool(entry["kev"] and not first_run and entry["cve"] not in previous),
            "playbooks": [b["id"] for b in books],
            "hunts": sorted({h for b in books for h in b.get("hunts", [])}),
            "dfir": sorted({q for b in books for q in b.get("dfir", [])}),
        }
        if not books:
            record["playbooks"] = ["generic_exploitation"]
            generic = next((b for b in playbooks if b["id"] == "generic_exploitation"), None)
            if generic:
                record["hunts"] = sorted(generic.get("hunts", []))
                record["dfir"] = sorted(generic.get("dfir", []))
        (watch if level == "watch" else ranked).append(record)
    order = {"P1": 0, "P2": 1, "P3": 2}
    ranked.sort(key=lambda r: (order[r["priority"]], not r["newlyKev"], not r["knownRansomwareUse"],
                               -(r["epss"] or 0), -r["assetCount"]))
    watch.sort(key=lambda r: (-(r["epss"] or 0), -r["assetCount"]))
    return {"generated": hc.now_iso(), "firstRun": first_run, "kevFindings": len(kev_findings),
            "findings": len(findings), "kevCves": sorted(kev_ids), "ranked": ranked, "watch": watch,
            "counts": {p: sum(1 for r in ranked if r["priority"] == p) for p in ("P1", "P2", "P3")}
            | {"watch": len(watch)}}


INTEL_KEV, INTEL_CRITICAL = 15, 10


def is_host(asset):
    return not any(NOT_HOST.search(asset.get(k) or "") for k in ("type", "category"))


def host_values(assets):
    """Host asset names as hunt values: the name, and its short form when it is a DNS name."""
    values = []
    for asset in assets:
        if not is_host(asset):
            continue
        name = (asset.get("name") or "").strip()
        if not name or hc.value_problem(name):
            continue
        values.append(name)
        if "." in name and not re.fullmatch(r"[\d.]+", name):
            values.append(name.split(".")[0])
    return list(dict.fromkeys(values))


def targets(cves, registry, lib, priorities, max_queries=80):
    hunts = {h["id"]: h for h in lib["hunts"]}
    merged = {}
    reasons, unscoped = [], []
    for record in cves.get("ranked", []):
        if record["priority"] not in priorities:
            continue
        assets = record.get("assets", [])
        values = host_values(assets)
        left_out = sum(1 for a in assets if not is_host(a))
        if left_out:
            reasons.append(f"{record['cve']}: {left_out} non-host assets left out (images, repositories, functions)")
        if not values:
            if not assets:
                why = ("no asset was read for it (over --max-reads in the assets step, or its findings name none): "
                       "raise --max-reads in the assets step")
            elif not left_out:
                why = "its assets have no names usable as hunt values"
            else:
                why = "it is on non-host assets only"
            reasons.append(f"{record['cve']}: no host names to scope to; {why}")
            unscoped.append(record["cve"])
            continue
        for hid in record.get("hunts", []):
            hunt = hunts.get(hid)
            if not hunt:
                reasons.append(f"{record['cve']}: playbook hunt {hid} is not in the library")
                continue
            for source, data in hc.eligible_sources(registry, set(hunt["families"])):
                view = hc.SourceView(source, data, lib["roles"])
                if not view.fields("host"):
                    continue
                key = (hid, source)
                entry = merged.setdefault(key, {"hunt": hid, "source": source, "role": "host", "values": [],
                                                "cves": [], "intel": {}})
                entry["values"] = list(dict.fromkeys(entry["values"] + values))
                entry["cves"] = sorted(set(entry["cves"]) | {record["cve"]})
                # Intel points a hit on this host earns: a KEV CVE outranks another critical one.
                points = INTEL_KEV if record.get("kev") else INTEL_CRITICAL
                for value in values:
                    entry["intel"][value] = max(entry["intel"].get(value, 0), points)
    # Share the budget: every target gets its first query (20 hosts, KEV hosts first) before any target gets a
    # second, so a target spanning hundreds of hosts cannot use the budget the other CVEs need.
    entries = sorted(merged.values(), key=lambda e: (-len(e["cves"]), e["hunt"]))
    for entry in entries:
        entry["values"] = sorted(entry["values"], key=lambda v: -entry["intel"].get(v, 0))
    share = {id(e): 0 for e in entries}
    used, progress = 0, True
    while progress and used < max_queries:
        progress = False
        for entry in entries:
            if used < max_queries and share[id(entry)] * 20 < len(entry["values"]):
                share[id(entry)] += 1
                used += 1
                progress = True
    out = []
    for entry in entries:
        n = share[id(entry)] * 20
        if not n:
            reasons.append(f"{entry['hunt']} on {entry['source']}: over the query budget of {max_queries}")
            continue
        if n < len(entry["values"]):
            reasons.append(f"{entry['hunt']} on {entry['source']}: {len(entry['values']) - n} of "
                           f"{len(entry['values'])} host values over the query budget of {max_queries}")
            entry["values"] = entry["values"][:n]
            entry["intel"] = {v: entry["intel"][v] for v in entry["values"] if v in entry["intel"]}
        out.append(entry)
    if unscoped:
        reasons.append(f"{len(unscoped)} prioritised CVEs had no host names to scope a hunt to (listed above)")
    return out, reasons


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    req = sub.add_parser("requests")
    req.add_argument("--since")
    req.add_argument("--page-size", type=int, default=200)
    req.add_argument("--target", choices=TARGETS, default="s1-secops-mcp")
    nx = sub.add_parser("next")
    nx.add_argument("--request", required=True)
    nx.add_argument("--pages", type=Path, nargs="*", default=[])
    nx.add_argument("--since")
    nx.add_argument("--page-size", type=int, default=200)
    nx.add_argument("--max-cves", type=int, default=MAX_CVES)
    nx.add_argument("--target", choices=TARGETS, default="s1-secops-mcp")
    asr = sub.add_parser("assets")
    asr.add_argument("--cves", type=Path, required=True)
    asr.add_argument("--priorities", default="P1,P2")
    asr.add_argument("--first", type=int, default=500)
    asr.add_argument("--max-reads", type=int, default=MAX_ASSET_READS,
                     help="Most CVEs to read assets for, in rank order; the rest keep the assets their findings show")
    asr.add_argument("--target", choices=TARGETS, default="s1-secops-mcp")
    rk = sub.add_parser("rank")
    rk.add_argument("--findings", type=Path, nargs="*", default=[])
    rk.add_argument("--kev-findings", type=Path, nargs="*", default=[])
    rk.add_argument("--maturity-high", type=Path, nargs="*", default=[],
                    help="Pages of the maturity_high set (hosted target): their findings are labelled HIGH")
    rk.add_argument("--maturity-functional", type=Path, nargs="*", default=[],
                    help="Pages of the maturity_functional set (hosted target): their findings are labelled FUNCTIONAL")
    rk.add_argument("--asset-pages", type=Path, nargs="*", default=[],
                    help="Responses to the `assets` requests, one CVE each")
    rk.add_argument("--kev-catalog", type=Path, help="Optional CISA KEV catalogue JSON (dateAdded, ransomware use)")
    rk.add_argument("--state", type=Path)
    rk.add_argument("--playbooks", type=Path,
                    help="Playbook file (default: the library's, plus any private packs in S1_HUNT_PACKS_DIR)")
    rk.add_argument("--out", type=Path, required=True)
    tg = sub.add_parser("targets")
    tg.add_argument("--cves", type=Path, required=True)
    tg.add_argument("--registry", type=Path, required=True)
    tg.add_argument("--out", type=Path, required=True)
    tg.add_argument("--priorities", default="P1,P2")
    tg.add_argument("--max-queries", type=int, default=80)
    tg.add_argument("--case-dir", type=Path, help="Apply this case's hunt.overrides (disabled hunts are left out)")
    args = parser.parse_args(argv)
    if args.command == "targets":
        lib = hc.tenant_library(hc.load_case(args.case_dir)[1]) if args.case_dir else hc.load_library()
        out, reasons = targets(hc.read_json(args.cves), hc.read_json(args.registry), lib,
                               set(args.priorities.split(",")), args.max_queries)
        hc.write_json(args.out, out)
        for reason in reasons:
            print(reason)
        print(f"{len(out)} Tier 1 targets from {args.priorities} CVEs -> {args.out}")
        return 0
    if args.command in ("requests", "next") and not 1 <= args.page_size <= 500:
        raise SystemExit("Use a page size of 1 to 500")
    if args.command == "requests":
        print(json.dumps(requests(args.since, args.page_size, args.target), indent=2))
        return 0
    if args.command == "next":
        body, reason = next_request(args.request, args.pages, args.since, args.page_size, args.max_cves, args.target)
        print(json.dumps(body if body else {"done": True, "reason": reason}, indent=2))
        return 0
    if args.command == "assets":
        reads, over = asset_requests(hc.read_json(args.cves), set(args.priorities.split(",")), args.first,
                                     args.max_reads, args.target)
        print(json.dumps(reads, indent=2))
        if over:
            print(f"{len(over)} more {args.priorities} CVEs are over the asset-read budget (--max-reads "
                  f"{args.max_reads}): they keep the assets their findings pages show, which may be partial "
                  f"(assetsTruncated). Report them, do not stop.", file=sys.stderr)
        return 0
    findings = [n for path in args.findings for n in nodes(path)]
    for level, paths in (("HIGH", args.maturity_high), ("FUNCTIONAL", args.maturity_functional)):
        findings.extend(label_maturity([n for path in paths for n in nodes(path)], level))
    kev = [n for path in args.kev_findings for n in nodes(path)]
    if not kev:
        print("warning: no KEV findings were read (--kev-findings). KEV-listed CVEs are flagged only through "
              "--kev-catalog, if given; send the 'kev' request from `requests` to cover them.", file=sys.stderr)
    catalog = hc.read_json(args.kev_catalog) if args.kev_catalog else None
    state = hc.read_json(args.state) if args.state and args.state.is_file() else None
    pages = [(nodes(path), total_count(path)) for path in args.asset_pages]
    result = rank(findings, kev, catalog, state,
                  load_playbooks(args.playbooks) if args.playbooks else hc.load_library()["playbooks"],
                  asset_pages=pages)
    hc.write_json(args.out, result)
    c = result["counts"]
    print(f"{len(result['ranked'])} prioritised CVEs (P1 {c['P1']}, P2 {c['P2']}, P3 {c['P3']}), "
          f"{c['watch']} on the watch list, {sum(r['newlyKev'] for r in result['ranked'])} newly KEV -> {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
