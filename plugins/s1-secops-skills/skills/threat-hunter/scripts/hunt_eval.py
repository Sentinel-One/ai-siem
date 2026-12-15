#!/usr/bin/env python3
"""Record and evaluate threat-hunter query results. Standard library only, offline.

Subcommands:
  ingest   --plan P [--errors E]   record every exported result through storyline_case.py ingest-pq
                                   (redaction, status, truncation, Annex Q). E maps label -> error text
                                   for calls that failed, so failures are recorded, not dropped.
  evaluate --plan P [--state S]    Tier 0: signals against the rolling baseline -> signals.json, tier1_targets.json
                                   Tier 1 / full: shape tests -> hits.json (fingerprinted, scored, grouped)
                                   Tier 2: per-entity DFIR summaries -> dfir_findings.json
                                   (dfir_findings_<name>.json for a named plan, e.g. the IOC sweep)

Outputs go to <case>/analysis/hunt/. Rows are read from the redacted evidence files ingest-pq wrote.
"""

import argparse
from collections import defaultdict
import hashlib
import ipaddress
import json
import math
from pathlib import Path
import re
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import hunt_compile as hc  # noqa: E402

STANDARD_PORTS = {20, 21, 22, 25, 53, 80, 110, 123, 143, 389, 443, 465, 587, 636, 993, 995, 3389, 5985, 5986, 8080, 8443}
RANSOM_EXT = {"lock", "locked", "crypt", "crypted", "encrypted", "enc", "lockbit", "akira", "blackcat", "ryuk",
              "conti", "phobos", "basta", "royal", "rhysida", "medusa", "8base", "hive", "play", "clop"}
LOOKALIKE_BRANDS = ("microsoft", "office365", "outlook", "sharepoint", "onedrive", "okta", "google", "paypal",
                    "docusign", "adobe", "dropbox", "apple", "amazon", "sentinelone")
SIGNAL_CAP = 300
TIER1_ENTITIES = 20
TIER1_QUERIES = 80
WARM_RUNS = 3
SPIKE = 3.0


def ns(value):
    try:
        return int(float(value))
    except (TypeError, ValueError):
        return None


def iso_ns(value):
    from datetime import datetime, timezone
    return int(datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(timezone.utc).timestamp() * 1e9)


def public_ip(value):
    try:
        ip = ipaddress.ip_address(str(value).strip())
    except ValueError:
        return False
    return ip.is_global


def net16(value):
    try:
        ip = ipaddress.ip_address(str(value).strip())
    except ValueError:
        return None
    return str(ipaddress.ip_network(f"{ip}/16", strict=False)) if ip.version == 4 else str(ip)[:9]


def entity_of(item, roles, row):
    """The first key holding an entity role is the hit's primary entity."""
    spec = roles.get("roles", {})
    for role, field in item.get("keys", {}).items():
        entity = spec.get(role, {}).get("entity") or {"process": "process", "parent_process": "process",
                                                      "target_process": "process", "spawn_parent": "process",
                                                      "spawn_child": "process", "process_any": "process",
                                                      "cmdline": "cmdline"}.get(role)
        if entity and row.get(field) not in (None, ""):
            return role, entity, str(row.get(field))
    role, field = next(iter(item.get("keys", {}).items()), (None, None))
    return role, None, str(row.get(field)) if field else None


def role_value(item, row, role):
    field = item.get("keys", {}).get(role)
    return row.get(field) if field else None


def fingerprint(*parts, prefix="hf_"):
    return prefix + hashlib.sha256("\x1f".join(str(p) for p in parts).encode()).hexdigest()[:16]


# ---------------------------------------------------------------------------------------------
# Shapes
# ---------------------------------------------------------------------------------------------

def shape_hits(item, rows, window_start_ns, legs_rows=None):
    """Return the rows (possibly merged) that satisfy the hunt's shape."""
    shape = item["shape"]
    kind = shape["kind"]
    keys = item.get("keys", {})
    if kind in ("match", "threshold"):
        need = int(shape.get("minCount", 1))
        return [r for r in rows if hc.number(r.get("n")) >= need]
    if kind == "burst":
        need = int(shape.get("minPerBucket", 10))
        return [r for r in rows if hc.number(r.get("n")) >= need]
    if kind == "volume":
        column = f"s_{shape['sumRole']}"
        need = float(shape.get("minSum", 0))
        return [r for r in rows if (ns(r.get(column)) or 0) >= need]
    if kind == "filter":
        field = keys.get(shape["role"])
        need = int(shape.get("minCount", 1))
        return [r for r in rows if field and hc.number(r.get("n")) >= need and passes(shape["test"], r.get(field))]
    if kind == "distinct":
        by, of = keys.get(shape["by"]), keys.get(shape["distinctOf"])
        if not by or not of:
            return []
        groups = defaultdict(list)
        for r in rows:
            groups[(r.get(by), r.get("tb") if shape.get("perBucket") else None)].append(r)
        out = []
        for (value, _), members in groups.items():
            distinct = {m.get(of) for m in members if m.get(of) not in (None, "")}
            if len(distinct) >= int(shape.get("min", 5)):
                merged = dict(members[0])
                merged.update({"n": sum(hc.number(m.get("n")) for m in members), "distinct": len(distinct),
                               "first": min(ns(m.get("first")) or 0 for m in members),
                               "last": max(ns(m.get("last")) or 0 for m in members),
                               "sample": sorted(str(d) for d in distinct)[:10]})
                out.append(merged)
        return out
    if kind == "first_seen":
        novelty = list(keys.values())[:int(shape.get("noveltyKeys", len(keys)) or len(keys))]
        groups = defaultdict(list)
        for r in rows:
            groups[tuple(r.get(f) for f in novelty)].append(r)
        out = []
        for members in groups.values():
            first = min(ns(m.get("first")) or 0 for m in members)
            total = sum(hc.number(m.get("n")) for m in members)
            if first < window_start_ns:
                continue
            if shape.get("maxCount") is not None and total > int(shape["maxCount"]):
                continue
            if shape.get("minDistinct") and len(members) < int(shape["minDistinct"]):
                continue
            if shape.get("external"):
                ip_field = keys.get("dst_ip") or keys.get("src_ip")
                if ip_field and not public_ip(members[0].get(ip_field)):
                    continue
            merged = dict(members[0])
            merged.update({"n": total, "first": first})
            out.append(merged)
        return out
    if kind == "beacon":
        group_fields = [f for f in keys.values()]
        groups = defaultdict(list)
        for r in rows:
            groups[tuple(r.get(f) for f in group_fields)].append(r)
        out = []
        dst = keys.get("dst_ip")
        for members in groups.values():
            buckets = sorted({ns(m.get("tb")) for m in members if ns(m.get("tb")) is not None})
            total = sum(hc.number(m.get("n")) for m in members)
            if len(buckets) < int(shape.get("minBuckets", 6)) or total < int(shape.get("minTotal", 12)):
                continue
            if dst and not public_ip(members[0].get(dst)):
                continue
            gaps = [b - a for a, b in zip(buckets, buckets[1:])]
            mean = sum(gaps) / len(gaps) if gaps else 0
            cv = (math.sqrt(sum((g - mean) ** 2 for g in gaps) / len(gaps)) / mean) if mean else 0
            if cv <= float(shape.get("maxCv", 0.5)):
                merged = dict(members[0])
                merged.update({"n": total, "buckets": len(buckets), "cv": round(cv, 3),
                               "first": min(ns(m.get("first")) or 0 for m in members),
                               "last": max(ns(m.get("last")) or 0 for m in members)})
                merged.pop("tb", None)
                out.append(merged)
        return out
    if kind == "travel":
        user, ip = keys.get("user") or keys.get("email"), keys.get("src_ip")
        country = keys.get("src_country") or keys.get("country")
        if not user or not (ip or country):
            return []
        window = int(shape.get("withinMinutes", 120)) * 60 * 1_000_000_000
        by_user = defaultdict(list)
        for r in rows:
            place = r.get(country) if country else (net16(r.get(ip)) if public_ip(r.get(ip)) else None)
            if place:
                by_user[r.get(user)].append((ns(r.get("first")) or 0, ns(r.get("last")) or 0, place, r))
        out = []
        for name, seen in by_user.items():
            seen.sort(key=lambda s: s[0])
            for i, a in enumerate(seen):
                for b in seen[i + 1:]:
                    if b[2] != a[2] and abs(b[0] - a[1]) <= window:
                        merged = dict(a[3])
                        merged.update({"places": sorted({a[2], b[2]}), "first": a[0], "last": max(a[1], b[1]),
                                       "n": hc.number(a[3].get("n")) + hc.number(b[3].get("n"))})
                        out.append(merged)
                        break
                else:
                    continue
                break
        return out
    if kind == "fail_then_success":
        fail_item, fail_rows = (legs_rows or {}).get("fail", (None, []))
        succ_item, succ_rows = (legs_rows or {}).get("success", (None, []))
        if not fail_item or not succ_item:
            return []
        common = [r for r in fail_item["keys"] if r in succ_item["keys"]]
        if not common:
            return []
        failures = defaultdict(lambda: [0, None])
        for r in fail_rows:
            key = tuple(r.get(fail_item["keys"][c]) for c in common)
            failures[key][0] += hc.number(r.get("n"))
            first = ns(r.get("first")) or 0
            failures[key][1] = first if failures[key][1] is None else min(failures[key][1], first)
        need = int(shape.get("minFailures", 5))
        out = []
        for r in succ_rows:
            key = tuple(r.get(succ_item["keys"][c]) for c in common)
            count, first = failures.get(key, (0, None))
            if count >= need and first is not None and (ns(r.get("last")) or 0) > first:
                merged = dict(r)
                merged.update({"failures": count, "first": first, "n": count + hc.number(r.get("n"))})
                out.append(merged)
        return out
    return []


def passes(test, value):
    if value in (None, ""):
        return False
    text = str(value).strip().lower()
    if test == "nonstandard_port":
        return text.isdigit() and int(text) not in STANDARD_PORTS
    if test == "external_ip":
        return public_ip(text)
    if test == "ransom_ext":
        return text.rsplit(".", 1)[-1] in RANSOM_EXT
    if test == "lookalike_domain":
        host = re.sub(r"^[a-z]+://", "", text).split("/")[0]
        if host.startswith("xn--") or ".xn--" in host:
            return True
        labels = host.split(".")
        registered = ".".join(labels[-2:]) if len(labels) >= 2 else host
        for brand in LOOKALIKE_BRANDS:
            squashed = re.sub(r"[^a-z]", "", registered.replace("0", "o").replace("1", "l").replace("rn", "m"))
            if brand in squashed and not registered.startswith(brand + "."):
                return True
        return False
    return False


# ---------------------------------------------------------------------------------------------
# Scoring and grouping
# ---------------------------------------------------------------------------------------------

def prevalence_penalty(entities):
    """A hunt that fired on many entities in one run is usually software, not an intrusion."""
    if entities <= 2:
        return 0
    if entities <= 5:
        return 10
    if entities <= 20:
        return 20
    return 30


def intel_points(item, *names):
    """Points a threat-led (CVE) target gave this hit's host: 15 for a KEV CVE, 10 for another critical one.

    Pass the entity and the hit's host key: a process or user hit on a targeted host earns them too."""
    intel = {str(v).lower(): p for v, p in (item.get("intel") or {}).items()}
    best = 0
    for name in names:
        if name is None:
            continue
        text = str(name).lower()
        best = max(best, intel.get(text, 0), intel.get(text.split(".")[0], 0))
    return best


def score_hits(hits, critical_entities):
    by_entity = defaultdict(list)
    spread = defaultdict(set)
    for hit in hits:
        by_entity[(hit["entityType"], hit["entity"])].append(hit)
        spread[hit["hunt"]].add((hit["entityType"], hit["entity"]))
    for (etype, entity), members in by_entity.items():
        hunts = {m["hunt"] for m in members}
        families = {m.get("family") for m in members if m.get("family")}
        intel = max((m.get("intel", 0) for m in members), default=0)
        for hit in members:
            parts = {"severity": hc.SEVERITIES.get(hit["severity"], 10)}
            if entity in critical_entities:
                parts["criticality"] = 10
            overlap = min(30, 10 * (len(hunts) - 1))
            if overlap:
                parts["overlap"] = overlap
            corroboration = min(20, 10 * (len(families) - 1))
            if corroboration:
                parts["corroboration"] = corroboration
            if intel:
                parts["intel"] = intel
            penalty = prevalence_penalty(len(spread[hit["hunt"]]))
            if penalty:
                parts["prevalence"] = -penalty
            hit["scoreParts"] = parts
            hit["score"] = max(0, sum(parts.values()))
    return hits


def group_hits(hits):
    groups = {}
    for hit in hits:
        gid = fingerprint(hit["entityType"], hit["entity"], prefix="hg_")
        group = groups.setdefault(gid, {"group": gid, "entityType": hit["entityType"], "entity": hit["entity"],
                                        "hunts": set(), "tactics": set(), "techniques": set(), "sources": set(),
                                        "score": 0, "first": None, "last": None, "hits": []})
        group["hunts"].add(hit["hunt"])
        group["tactics"].add(hit["tactic"])
        group["techniques"].add(hit["technique"])
        group["sources"].add(hit["source"])
        group["score"] = max(group["score"], hit["score"])
        group["hits"].append(hit["fingerprint"])
        for edge, pick in (("first", min), ("last", max)):
            if hit.get(edge):
                group[edge] = hit[edge] if group[edge] is None else pick(group[edge], hit[edge])
    out = []
    for group in groups.values():
        for field in ("hunts", "tactics", "techniques", "sources"):
            group[field] = sorted(group[field])
        out.append(group)
    return sorted(out, key=lambda g: (-g["score"], -len(g["tactics"])))


# ---------------------------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------------------------

def ingest(root, plan, errors, case_script):
    done = failed = waiting = already = 0
    latest = hc.latest_evidence(root)
    for item in plan["items"]:
        args = item["arguments"]
        base = [sys.executable, str(case_script), "--case-dir", str(root), "ingest-pq", "--label", item["label"],
                "--query", args["query"], "--start", args["startTime"], "--end", args["endTime"],
                "--purpose", item.get("purpose", ""), "--row-limit", str(args.get("maxRows", 200))]
        if args.get("scope"):
            base += ["--scope", args["scope"]]
        if item["label"] in errors:
            cmd = base + ["--status", "ERROR", "--error", str(errors[item["label"]])[:2000]]
        elif Path(item["inputFile"]).is_file():
            cmd = base + ["--input", item["inputFile"]]
        elif hc.recorded(latest, item):
            already += 1  # ingest-pq consumed the staged file when it recorded this result
            continue
        else:
            waiting += 1
            continue
        result = subprocess.run(cmd, capture_output=True, text=True)
        if result.returncode:
            failed += 1
            print(f"{item['label']}: {result.stderr.strip().splitlines()[-1] if result.stderr.strip() else 'failed'}",
                  file=sys.stderr)
        else:
            done += 1
    print(f"Recorded {done}, already recorded {already}, failed to record {failed}, not yet run {waiting}")
    return 1 if failed else 0


def evaluate(root, case, plan, lib, state):
    latest = hc.latest_evidence(root)
    roles = lib["roles"]
    tier = plan["tier"]
    window_start_ns = iso_ns(plan["window"]["start"])
    hunt_dir = root / "analysis" / "hunt"
    coverage = {"ran": [], "errors": [], "truncated": [], "partial": [], "notRun": []}
    by_hunt_source = defaultdict(dict)
    # Window parts of one query (a long window, or a self-healing resplit) come back recombined exactly.
    for item, rows, record, parts in hc.logical_results(root, plan["items"], latest):
        for part, part_record in parts:
            if part_record is None:
                coverage["notRun"].append(part["label"])
                continue
            (coverage["errors"] if part_record["status"] == "ERROR" else coverage["ran"]).append(part["label"])
            if part_record.get("truncated"):
                coverage["truncated"].append(part["label"])
            if part_record["status"] == "PARTIAL" or part_record.get("partial"):
                coverage["partial"].append(part["label"])
        if rows is None:
            continue
        status = record["status"]
        key = (item.get("hunt") or item.get("dfir"), item["source"], item.get("entity"))
        leg = item.get("leg", "main")
        good = rows if status != "ERROR" else []
        # A leg can be split into several items (Tier 1 chunks, or targets with different scope roles):
        # keep every item's rows. `clean` stays true only if every part ran in full, so a failed or cut-off
        # query never feeds the rolling baseline.
        clean = status not in ("ERROR", "PARTIAL") and not record.get("truncated")
        if leg in by_hunt_source[key]:
            first, acc, was_clean = by_hunt_source[key][leg]
            by_hunt_source[key][leg] = (first, acc + list(good), was_clean and clean)
        else:
            by_hunt_source[key][leg] = (item, list(good), clean)

    if tier == "0":
        baselines = (state or {}).get("baselines", {})
        signals, aggregates = [], {}
        for (hunt_id, source, _), legs in by_hunt_source.items():
            for leg, (item, rows, clean) in legs.items():
                base_key = f"{hunt_id}|{leg}|{source}"
                base = baselines.get(base_key, {})
                warm = base.get("_runs", 0) >= WARM_RUNS
                agg = aggregates.setdefault(base_key, {}) if clean else None
                for row in rows:
                    role, etype, entity = entity_of(item, roles, row)
                    if entity is None:
                        continue
                    n = hc.number(row.get("n"))
                    if agg is not None:
                        agg[entity] = agg.get(entity, 0) + n
                    seen = base.get("e", {}).get(entity)
                    reason = None
                    if item.get("severity") == "critical":
                        reason = "critical"
                    elif warm and seen is None:
                        reason = "new"
                    elif warm and seen and n >= SPIKE * max(seen.get("m", 0), 1):
                        reason = "spike"
                    elif not warm and item.get("severity") == "high" and not item.get("anomaly"):
                        reason = "cold-high"
                    if item["hunt"] in case.get("hunt", {}).get("force", []):
                        reason = reason or "forced"
                    if reason:
                        signals.append({"hunt": hunt_id, "leg": leg, "source": source, "role": role,
                                        "entityType": etype, "entity": entity, "n": n, "reason": reason,
                                        "severity": item["severity"], "tactic": item["tactic"],
                                        "technique": item["technique"]})
        signals, over = cap_signals(signals, SIGNAL_CAP)
        dropped = len(over)
        targets = defaultdict(list)
        for s in signals:
            if s["role"] and s["entity"] not in targets[(s["hunt"], s["source"], s["role"])]:
                targets[(s["hunt"], s["source"], s["role"])].append(s["entity"])
        tier1 = [{"hunt": h, "source": src, "role": role, "values": values}
                 for (h, src, role), values in targets.items()]
        queries, kept = 0, []
        for t in tier1:
            cost = math.ceil(len(t["values"]) / TIER1_ENTITIES)
            if queries + cost > TIER1_QUERIES:
                continue
            queries += cost
            kept.append(t)
        over_by_hunt = defaultdict(int)
        for s in over:
            over_by_hunt[s["hunt"]] += 1
        hc.write_json(hunt_dir / "signals.json", {"signals": signals, "droppedOverCap": dropped,
                                                   "droppedByHunt": dict(sorted(over_by_hunt.items())),
                                                   "aggregates": aggregates, "coverage": coverage})
        hc.write_json(hunt_dir / "tier1_targets.json", kept)
        print(f"Tier 0: {len(signals)} signals ({dropped} over the cap of {SIGNAL_CAP}"
              f"{', across ' + str(len(over_by_hunt)) + ' hunts, listed in signals.json droppedByHunt' if dropped else ''}), "
              f"{len(kept)} Tier 1 targets ({queries} queries), {coverage_line(coverage)}")
        return 0

    if tier in ("1", "full"):
        hunts = {h["id"]: h for h in lib["hunts"]}
        today = hc.now_iso()
        suppressed = {s["fingerprint"] for s in (state or {}).get("suppressions", [])
                      if s.get("fingerprint") and not (s.get("until") and (iso_ns(s["until"]) or 0) <= iso_ns(today))}
        known = (state or {}).get("fingerprints", {})
        critical = set(case.get("hunt", {}).get("criticalEntities", []))
        hits, seen = [], set()
        for (hunt_id, source, _), legs in by_hunt_source.items():
            hunt = hunts.get(hunt_id)
            if not hunt:
                continue
            if hunt["shape"]["kind"] == "fail_then_success":
                item = legs.get("success", (None, None, None))[0]
                pairs = {leg: (i, r) for leg, (i, r, _) in legs.items()}
                matched = [(item, shape_hits(item, [], window_start_ns, pairs))] if item else []
            else:
                # Every leg is its own detection path (event id, command line, pipe ...): evaluate them all.
                matched = [(item, shape_hits(item, rows, window_start_ns)) for item, rows, _ in legs.values()]
            data_family = None
            for item, row in ((i, r) for i, rows in matched for r in rows):
                role, etype, entity = entity_of(item, roles, row)
                values = {r: row.get(f) for r, f in item["keys"].items()}
                fp = fingerprint(hunt_id, source, json.dumps(values, sort_keys=True, default=str))
                if fp in seen:
                    continue
                seen.add(fp)
                group_fp = fingerprint(etype or "other", entity, prefix="hg_")
                hit = {"fingerprint": fp, "hunt": hunt_id, "title": hunt["title"], "source": source,
                       "family": data_family or item.get("family") or source_family_of(lib, source, plan),
                       "tactic": hunt["tactic"], "technique": hunt["technique"],
                       "techniqueName": hunt.get("techniqueName"), "severity": hunt["severity"],
                       "entityType": etype or "other", "entity": entity, "entityRole": role, "keys": values,
                       "n": hc.number(row.get("n")), "first": ns(row.get("first")), "last": ns(row.get("last")),
                       "label": item["label"], "noise": hunt.get("noise"),
                       **({"intel": intel_points(item, entity, values.get("host")), "cves": item.get("cves", [])}
                          if item.get("intel") else {}),
                       "detail": {k: row[k] for k in ("distinct", "sample", "buckets", "cv", "places", "failures")
                                  if k in row},
                       "status": "suppressed" if fp in suppressed or group_fp in suppressed
                       else ("repeat" if fp in known else "new")}
                hits.append(hit)
        score_hits([h for h in hits if h["status"] != "suppressed"], critical)
        for h in hits:
            h.setdefault("score", 0)
        groups = group_hits([h for h in hits if h["status"] != "suppressed"])
        name = f"_{plan['name']}" if plan.get("name") else ""
        hc.write_json(hunt_dir / f"hits_tier{tier}{name}.json", {"hits": sorted(hits, key=lambda h: -h["score"]),
                                                           "groups": groups, "coverage": coverage})
        new = sum(1 for h in hits if h["status"] == "new")
        print(f"Tier {tier}: {len(hits)} hits ({new} new, "
              f"{sum(1 for h in hits if h['status'] == 'suppressed')} suppressed) in {len(groups)} entity groups; "
              f"{coverage_line(coverage)}")
        return 0

    if tier == "2":
        findings = defaultdict(lambda: {"queries": [], "rows": 0})
        for (qid, source, entity), legs in by_hunt_source.items():
            for item, rows, _ in legs.values():
                entry = findings[(item["entityType"], entity)]
                if item.get("control"):
                    entry["control"] = True  # known-good indicators the sweep was checked against
                top = sorted(rows, key=lambda r: -hc.number(r.get("n")))[:5]
                entry["queries"].append({"query": qid, "family": item.get("family"), "source": source,
                                         "tactic": item.get("tactic"), "techniques": item.get("techniques", []),
                                         "label": item["label"], "rows": len(rows),
                                         "events": sum(hc.number(r.get("n")) for r in rows), "top": top})
                entry["rows"] += len(rows)
        out = [{"entityType": et, "entity": e, **v} for (et, e), v in findings.items()]
        name = f"_{plan['name']}" if plan.get("name") else ""
        hc.write_json(hunt_dir / f"dfir_findings{name}.json", {"entities": out, "coverage": coverage})
        print(f"Tier 2: {len(out)} entities, {sum(len(e['queries']) for e in out)} query results; "
              f"{coverage_line(coverage)}")
        return 0
    raise SystemExit(f"Unknown tier {tier}")


def coverage_line(coverage):
    line = (f"{len(coverage['errors'])} errors, {len(coverage['truncated'])} truncated, "
            f"{len(coverage['partial'])} partial, {len(coverage['notRun'])} not run")
    if coverage["partial"]:
        line += (". PARTIAL means the engine omitted events (for example a group limit): those results undercount; "
                 "resplit cannot clear a group limit, so narrow the group keys or the sources, or report it")
    return line


def cap_signals(signals, cap):
    """Keep at most `cap` signals, most severe first, taking one per hunt and source in turn within a severity,
    so one noisy hunt (a cold first run flags every entity of a high-severity hunt) cannot fill the cap.
    Returns (kept, dropped)."""
    ordered = sorted(signals, key=lambda s: (-hc.SEVERITIES.get(s["severity"], 0), -s["n"]))
    kept, dropped = [], []
    by_severity = defaultdict(list)
    for s in ordered:
        by_severity[hc.SEVERITIES.get(s["severity"], 0)].append(s)
    for sev in sorted(by_severity, reverse=True):
        queues = defaultdict(list)
        for s in by_severity[sev]:
            queues[(s["hunt"], s["source"])].append(s)
        lanes = list(queues.values())
        while any(lanes):
            for lane in lanes:
                if lane:
                    s = lane.pop(0)
                    (kept if len(kept) < cap else dropped).append(s)
    kept.sort(key=lambda s: (-hc.SEVERITIES.get(s["severity"], 0), -s["n"]))
    return kept, dropped


def source_family_of(lib, source, plan):
    registry = plan.get("_registry") or {}
    return (registry.get("sources", {}).get(source) or {}).get("family")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    ing = sub.add_parser("ingest")
    ev = sub.add_parser("evaluate")
    for cmd in (ing, ev):
        cmd.add_argument("--case-dir", default=".")
        cmd.add_argument("--plan", type=Path, required=True)
    ing.add_argument("--errors", type=Path, help="JSON object: plan label -> error text for failed calls")
    ev.add_argument("--state", type=Path, help="Hunter state.json (baselines, fingerprints, suppressions)")
    ev.add_argument("--registry", type=Path, help="hunt_registry.json, for source families in hit records")
    args = parser.parse_args(argv)
    root, case = hc.load_case(args.case_dir)
    with hc.run_lock(root, args.command):
        return run_command(args, root, case)


def run_command(args, root, case):
    plan = hc.read_json(args.plan)
    if args.command == "ingest":
        errors = hc.read_json(args.errors) if args.errors else {}
        return ingest(root, plan, errors, hc.POSTMORTEM / "storyline_case.py")
    lib = hc.tenant_library(case)
    if args.registry and args.registry.is_file():
        plan["_registry"] = hc.read_json(args.registry)
    state = hc.read_json(args.state) if args.state and args.state.is_file() else None
    return evaluate(root, case, plan, lib, state)


if __name__ == "__main__":
    sys.exit(main())
