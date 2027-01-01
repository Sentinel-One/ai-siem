#!/usr/bin/env python3
"""Choose the Tier 2 DFIR queries for the entities that earned a deep look. Standard library only.

Entry: an entity group with score >= 45, or hits in two or more tactics, or a critical-severity hit,
or an entity named with --trigger. At most `maxEntities` entities (highest score first).

Per entity the queries are ordered by stage (selection.json `stages`):
  technique  queries matching a confirmed technique (exact id, then the same parent technique)
  core       the entity type's core set
  tactic     other queries of a confirmed tactic
  next       queries of the follow-on tactics in pivotMap
  trigger    for a triggered entity, every remaining query that pivots on its type

`maxQueries` is shared across entities by need (water fill). Within an entity's share, technique
queries take up to `techniqueShare`, technique plus core up to `coreShare`, then stages take turns.

With --iocs <file>, indicators from outside the run (an intel report, an advisory, a VirusTotal
pivot) become `ioc_sweep` targets instead: one query per indicator type and batch of 20, over the case
window, compiled against every source whose discovered fields carry that type. The file is JSON (a
list of strings or of {"type", "value"} objects, or {"iocs": [...]}) or plain text, one per line.
A plain-text line may name its type first ("ip 203.0.113.9", "domain: example.org", "sha256,<hash>").
Values are refanged; private, reserved and special-use IPs and domains are dropped and counted.
Known-good control indicators (JSON "control": true, or a text line starting with "control") are batched
apart from the real ones: a busy control would otherwise fill a mixed batch's row limit and hide the
real matches.

Writes <case>/analysis/hunt/tier2_targets.json for `hunt_compile.py compile --tier 2`; an IOC sweep writes
tier2_targets_ioc.json (compile it with --name ioc), so it never replaces the run's DFIR targets.
"""

import argparse
from collections import OrderedDict
from datetime import datetime, timedelta, timezone
import ipaddress
import json
import math
from pathlib import Path
import re
import sys
from urllib.parse import urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parent))
import hunt_compile as hc  # noqa: E402

UTC = timezone.utc
ENTRY_SCORE = 45
PIVOT_TYPES = {"host", "user", "ip", "domain", "hash"}


def to_iso(ns_value, fallback):
    if ns_value:
        return datetime.fromtimestamp(ns_value / 1e9, UTC).replace(microsecond=0)
    return fallback


def iso(value):
    return value.isoformat().replace("+00:00", "Z")


def eligible(groups, hits_by_fp, triggers, max_entities):
    chosen = []
    for group in groups:
        if group["entityType"] not in PIVOT_TYPES or not group.get("entity"):
            continue
        critical = any(hits_by_fp.get(fp, {}).get("severity") == "critical" for fp in group["hits"])
        triggered = group["entity"] in triggers
        reasons = []
        if group["score"] >= ENTRY_SCORE:
            reasons.append(f"score {group['score']}")
        if len(group["tactics"]) >= 2:
            reasons.append(f"{len(group['tactics'])} tactics")
        if critical:
            reasons.append("critical hit")
        if triggered:
            reasons.append("analyst trigger")
        if reasons:
            chosen.append({**group, "entry": reasons, "triggered": triggered})
    chosen.sort(key=lambda g: (not g["triggered"], -g["score"], -len(g["tactics"])))
    return chosen[:max_entities]


def staged(group, packs, selection):
    etype = group["entityType"]
    usable = [q for q in packs if etype in q.get("pivots", [])]
    techniques = group["techniques"]
    parents = {t.split(".")[0] for t in techniques}
    stages = OrderedDict((s, []) for s in selection.get("stages", ["technique", "core", "tactic", "next", "trigger"]))
    taken = set()

    def take(stage, query):
        if query["id"] not in taken:
            taken.add(query["id"])
            stages[stage].append(query["id"])

    for exact in (True, False):
        for q in usable:
            qt = q.get("techniques", [])
            if (exact and set(qt) & set(techniques)) or (not exact and {t.split(".")[0] for t in qt} & parents):
                take("technique", q)
    by_id = {q["id"]: q for q in usable}
    for qid in selection.get("core", {}).get(etype, []):
        if qid in by_id:
            take("core", by_id[qid])
    for q in usable:
        if q.get("tactic") in group["tactics"]:
            take("tactic", q)
    for tactic in group["tactics"]:
        for nxt in selection.get("pivotMap", {}).get(tactic, []):
            if nxt in group["tactics"]:
                continue
            for q in usable:
                if q.get("tactic") == nxt:
                    take("next", q)
    if group.get("triggered"):
        for q in usable:
            take("trigger", q)
    return stages


def fit(stages, share, budgets):
    picked = []
    technique_cap = math.ceil(share * float(budgets.get("techniqueShare", 0.4)))
    core_cap = math.ceil(share * float(budgets.get("coreShare", 0.7)))
    for qid in stages.get("technique", [])[:technique_cap]:
        picked.append((qid, "technique"))
    for qid in stages.get("core", []):
        if len(picked) >= core_cap:
            break
        picked.append((qid, "core"))
    queues = {s: [q for q in ids if q not in {p for p, _ in picked}] for s, ids in stages.items()}
    while len(picked) < share and any(queues.values()):
        for stage, queue in queues.items():
            if queue and len(picked) < share:
                picked.append((queue.pop(0), stage))
    return picked[:share]


def water_fill(needs, total):
    shares = [0] * len(needs)
    remaining = total
    active = [i for i, n in enumerate(needs) if n > 0]
    while remaining > 0 and active:
        each = max(1, remaining // len(active))
        for i in list(active):
            give = min(each, needs[i] - shares[i], remaining)
            shares[i] += give
            remaining -= give
            if shares[i] >= needs[i]:
                active.remove(i)
            if remaining <= 0:
                break
    return shares


def select(hits, packs, selection, case_window, triggers=()):
    budgets = selection.get("budgets", {})
    hits_by_fp = {h["fingerprint"]: h for h in hits.get("hits", [])}
    groups = eligible(hits.get("groups", []), hits_by_fp, set(triggers), int(budgets.get("maxEntities", 8)))
    plans = [staged(g, packs, selection) for g in groups]
    needs = [len({q for ids in p.values() for q in ids}) for p in plans]
    shares = water_fill(needs, int(budgets.get("maxQueries", 120)))
    by_id = {q["id"]: q for q in packs}
    lookback = timedelta(hours=float(budgets.get("lookbackHours", 6)))
    long_days = timedelta(days=float(budgets.get("longLookbackDays", 7)))
    win_start, win_end = case_window
    targets, entities = [], []
    for group, plan, share in zip(groups, plans, shares):
        first = to_iso(group.get("first"), win_start)
        last = to_iso(group.get("last"), win_end)
        picked = fit(plan, share, budgets)
        entities.append({"entity": group["entity"], "entityType": group["entityType"], "group": group["group"],
                         "entry": group["entry"], "share": share, "queries": [q for q, _ in picked]})
        for qid, stage in picked:
            query = by_id[qid]
            start = (last - long_days) if query.get("long") else (first - lookback)
            end = min(win_end, last + timedelta(hours=1)) if last < win_end else win_end
            if end <= start:
                end = start + timedelta(hours=1)
            targets.append({"query": qid, "entityType": group["entityType"], "entity": group["entity"],
                            "values": [group["entity"]], "start": iso(start), "end": iso(end), "stage": stage})
    return targets, entities


IOC_BATCH = 20
HASH_LENGTHS = {32, 40, 64}
SPECIAL_SUFFIXES = (".example", ".invalid", ".localhost", ".local", ".test", ".internal", ".lan", ".arpa")
# Report IOC lists mix file names in with network indicators: an untyped value ending in one of these is a
# file name, not a domain. A value typed "domain" by its source is taken as a domain regardless.
FILE_EXTENSIONS = {"exe", "dll", "sys", "ps1", "psm1", "bat", "cmd", "vbs", "vbe", "js", "jse", "hta", "msi", "scr",
                   "lnk", "jar", "bin", "dat", "tmp", "txt", "log", "ini", "cfg", "xml", "json", "aspx", "ashx",
                   "asmx", "asp", "php", "jsp", "elf", "so", "py", "sh", "pl", "rb", "png", "jpg", "gif", "zip",
                   "rar", "7z", "gz", "tar", "iso", "img", "doc", "docx", "xls", "xlsx", "pdf", "rtf", "one"}
NON_NETWORK_TYPES = {"file_name", "file_path", "filename", "path", "registry", "registry_key", "mutex", "email",
                     "email_address", "cve", "user_agent", "process", "command_line", "yara", "sigma"}
DOMAIN_RE = re.compile(r"^(?=.{4,253}$)([a-z0-9_]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}$")


def refang(value):
    value = value.strip().strip("'\"<>")
    value = re.sub(r"^hxxp", "http", value, flags=re.I)
    return value.replace("[.]", ".").replace("(.)", ".").replace("[:]", ":").replace("[://]", "://")


def classify_ioc(value, kind=None):
    """Return (entityType, normalised value) or (None, reason) for one indicator; kind is the source's type."""
    kind = (kind or "").lower()
    if kind in NON_NETWORK_TYPES:
        return None, f"type {kind} (not swept)"
    value = refang(value)
    if not value:
        return None, "empty"
    if re.fullmatch(r"[0-9a-fA-F]+", value) and len(value) in HASH_LENGTHS:
        return "hash", value.lower()
    if re.fullmatch(r"[0-9a-fA-F]+", value) and len(value) == 128:
        return None, "sha512 (no telemetry field carries it)"
    host = value
    if "://" in value:
        host = urlsplit(value).hostname or ""
    host = host.strip("[]").rstrip(".").lower()
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        address = None
    if address is not None:
        return ("ip", str(address)) if address.is_global else (None, "private, reserved or special-use IP")
    if DOMAIN_RE.match(host):
        if host.endswith(SPECIAL_SUFFIXES) or host in ("example.com", "example.net", "example.org", "localhost"):
            return None, "special-use domain"
        if kind != "domain" and "://" not in value and host.rsplit(".", 1)[-1] in FILE_EXTENSIONS:
            return None, "file name, not a domain"
        return "domain", host
    return None, "not an IP, domain, URL or file hash"


TYPE_WORDS = {"ip", "ipv4", "ipv6", "ip-dst", "ip-src", "ipaddress", "ip_address", "domain", "hostname", "fqdn", "url",
              "uri", "md5", "sha1", "sha-1", "sha256", "sha-256", "hash", "filehash", "file_hash"}
_TYPED_LINE = re.compile(r"^\s*([A-Za-z][\w-]*)\s*[:,\t =]\s*(\S+)\s*$")


def parse_line(line):
    """(value, type, control) from one plain-text line: "value", "type value", "type: value" or
    "type,value", optionally prefixed with "control"."""
    text = line.strip()
    control = False
    prefix = re.match(r"control[\s:,]+(?=\S)", text, re.I)
    if prefix:
        control, text = True, text[prefix.end():]
    typed = _TYPED_LINE.match(text)
    if typed and typed.group(1).lower() in TYPE_WORDS | NON_NETWORK_TYPES:
        word = typed.group(1).lower()
        kind = word if word in NON_NETWORK_TYPES else ("domain" if word in ("domain", "hostname", "fqdn") else None)
        return typed.group(2), kind, control
    return text, None, control


def read_iocs(path):
    """[(value, type, control)] from JSON or plain text."""
    text = Path(path).read_text()
    try:
        data = json.loads(text)
    except ValueError:
        return [parse_line(line) for line in text.splitlines() if line.strip() and not line.lstrip().startswith("#")]
    if isinstance(data, dict):
        data = data.get("iocs", [])
    return [(item.get("value", ""), item.get("type"), bool(item.get("control"))) if isinstance(item, dict)
            else (str(item), None, False) for item in data]


def ioc_targets(values, case_window):
    """ioc_sweep targets per indicator type, IOC_BATCH values each, controls in batches of their own, plus
    what was dropped and why. values: (value, type) or (value, type, control)."""
    start, end = case_window
    kept = {group: OrderedDict((t, []) for t in ("ip", "domain", "hash")) for group in ("ioc", "control")}
    seen, dropped = set(), {}
    for entry in values:
        raw, kind, control = (tuple(entry) + (False,))[:3]
        etype, value = classify_ioc(str(raw), kind)
        if etype is None:
            dropped[value] = dropped.get(value, 0) + 1
        elif (etype, value) not in seen:
            seen.add((etype, value))
            kept["control" if control else "ioc"][etype].append(value)
    targets = []
    for group, by_type in kept.items():
        for etype, vals in by_type.items():
            for i in range(0, len(vals), IOC_BATCH):
                chunk = vals[i:i + IOC_BATCH]
                targets.append({"query": "ioc_sweep", "entityType": etype,
                                "entity": f"{group}-{etype}-{i // IOC_BATCH + 1}", "values": chunk,
                                "start": iso(start), "end": iso(end), "stage": "ioc",
                                **({"control": True} if group == "control" else {})})
    counts = {t: len(kept["ioc"][t]) for t in ("ip", "domain", "hash")}
    counts["control"] = sum(len(v) for v in kept["control"].values())
    return targets, counts, dropped


def merge_hits(files):
    """Merge hits files (baseline and threat-led Tier 1, full runs): one hit per fingerprint, regrouped."""
    import hunt_eval
    by_fp = {}
    for data in files:
        for hit in data.get("hits", []):
            by_fp.setdefault(hit["fingerprint"], hit)
    hits = list(by_fp.values())
    return {"hits": hits, "groups": hunt_eval.group_hits([h for h in hits if h.get("status") != "suppressed"])}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--case-dir", default=".")
    parser.add_argument("--hits", type=Path, nargs="*",
                        help="hits files (default: every hits_tier1*.json and hits_tierfull.json of the run, merged)")
    parser.add_argument("--trigger", action="append", default=[], help="Entity value to take deep regardless of score")
    parser.add_argument("--iocs", type=Path, help="Indicators to sweep with ioc_sweep (JSON or one per line); "
                        "no hits file needed")
    parser.add_argument("--out", type=Path, help="Targets file to write (default: tier2_targets_ioc.json with "
                        "--iocs, tier2_targets.json otherwise)")
    args = parser.parse_args(argv)
    root, case = hc.load_case(args.case_dir)
    with hc.run_lock(root, "dfir_select"):
        return run_command(args, root, case)


def run_command(args, root, case):
    hunt_dir = root / "analysis" / "hunt"
    if args.iocs:
        sc, _ = hc.postmortem()
        targets, counts, dropped = ioc_targets(read_iocs(args.iocs), sc.window(case))
        out = args.out or hunt_dir / "tier2_targets_ioc.json"
        hc.write_json(out, targets)
        print(f"IOC sweep: {counts['ip']} IPs, {counts['domain']} domains, {counts['hash']} hashes"
              f"{', ' + str(counts['control']) + ' controls in batches of their own' if counts['control'] else ''} in "
              f"{len(targets)} ioc_sweep targets -> {out}. Compile with: hunt_compile.py compile --tier 2 "
              f"--targets {out} --name ioc")
        for reason, n in sorted(dropped.items()):
            print(f"  dropped {n}: {reason}")
        return 0
    paths = args.hits or sorted([*hunt_dir.glob("hits_tier1*.json"), *hunt_dir.glob("hits_tierfull.json")])
    if not paths:
        raise SystemExit("No hits file. Evaluate Tier 1 (or a full run) first.")
    hits = merge_hits([hc.read_json(p) for p in paths])
    lib = hc.tenant_library(case)
    sc, _ = hc.postmortem()
    targets, entities = select(hits, lib["packs"], lib["selection"], sc.window(case), args.trigger)
    unmatched = set(args.trigger) - {e.get("entity") for e in entities}
    if unmatched:
        print(f"warning: no hit group for trigger(s) {', '.join(sorted(unmatched))}: nothing selected for them. "
              "Hunt them first (Tier 1 targets), or investigate them with soc-investigator.", file=sys.stderr)
    out = args.out or hunt_dir / "tier2_targets.json"
    hc.write_json(out, targets)
    hc.write_json(hunt_dir / "tier2_entities.json", entities)
    print(f"Tier 2: {len(entities)} entities, {len(targets)} DFIR queries -> {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
