#!/usr/bin/env python3
"""Write the hunt report annexes and check the report body's citations. Standard library only.

The report is a post-mortem case of report type `hunt`, rendered by
sdl-solutions/scripts/postmortem/build_report.py. This script writes the generated parts:

  annexes --case-dir D --registry R   report/src/annex_hunt_coverage.md   (Annex C: sources, ATT&CK coverage,
                                                                           skipped hunts, blind spots)
                                      report/src/annex_hunt_findings.md   (Annex F: entity groups, hits, deep dives)
                                      report/src/annex_hunt_cves.md       (Annex V: prioritised CVEs and hunts)
  check --case-dir D                  fail when body.md still holds TODO text or cites a CVE or fingerprint
                                      that this run did not produce

Generate Annex Q with gen_query_annex.py, then build with build_report.py.
"""

import argparse
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import hunt_compile as hc  # noqa: E402
from hunt_eval import SIGNAL_CAP  # noqa: E402

UTC = timezone.utc
CVE = re.compile(r"\bCVE-\d{4}-\d{4,}\b")
FP = re.compile(r"\bh[fg]_[0-9a-f]{16}\b")


def cell(value):
    text = ", ".join(map(str, value)) if isinstance(value, (list, tuple, set)) else ("" if value is None else str(value))
    return re.sub(r"([\\`*_\[\]<>|])", r"\\\1", " ".join(text.split()))


def table(headers, rows):
    out = ["| " + " | ".join(headers) + " |", "|" + "|".join("---" for _ in headers) + "|"]
    out += ["| " + " | ".join(cell(v) for v in row) + " |" for row in rows]
    return "\n".join(out)


def utc(ns_value):
    if not ns_value:
        return ""
    return datetime.fromtimestamp(int(ns_value) / 1e9, UTC).strftime("%Y-%m-%d %H:%M:%SZ")


def load(path, default):
    return hc.read_json(path) if path.is_file() else default


def coverage_annex(lib, registry, plans):
    catalogue = lib["catalogue"]
    tactics = catalogue["tactics"]
    techniques = catalogue["techniques"]
    sources = {k: v for k, v in registry.get("sources", {}).items() if not hc.is_derived(k)}
    families = {v.get("family") for v in sources.values() if v.get("family") and v.get("events")}
    ran = Counter()
    hunts_run = defaultdict(set)
    skipped = []
    for plan in plans:
        for item in plan.get("items", []):
            if item.get("hunt"):
                hunts_run[item["hunt"]].add(item["source"])
                ran[item["source"]] += 1
        skipped += [s for s in plan.get("skipped", []) if s.get("hunt")]
    lines = ["Sources the hunter measured, their family and the hunt queries run against them.", ""]
    rows = [(name, data.get("family") or "unclassified", data.get("vendor") or "", data.get("discriminator") or "",
             f"{data.get('events', 0):,}", ran.get(name, 0)) for name, data in sorted(sources.items())]
    lines += [table(["Source", "Family", "Vendor", "Event type field", "Events (probe window)", "Hunt queries"], rows), ""]
    lines += ["## ATT&CK coverage", "",
              f"ATT&CK Enterprise {catalogue['attack']['version']}. A technique is observable when one of its log "
              "sources maps to a family this tenant ingests. A hunt counts as run when at least one of its legs "
              "compiled for at least one source; a leg a source cannot supply is listed under Hunt legs not run.", ""]
    rows = []
    by_tactic = defaultdict(list)
    for hunt in lib["hunts"]:
        by_tactic[hunt["tactic"]].append(hunt)
    for tactic in tactics:
        tid = tactic["id"] if isinstance(tactic, dict) else tactic
        name = tactic.get("name", tid) if isinstance(tactic, dict) else tid
        in_tactic = [t for t, d in techniques.items() if tid in d["tactics"]]
        observable = [t for t in in_tactic if set(techniques[t].get("families", [])) & families]
        library = by_tactic.get(tid, [])
        run = [h for h in library if h["id"] in hunts_run]
        rows.append((f"{tid} {name}", len(in_tactic), len(observable), len(library), len(run),
                     len({h["technique"] for h in run})))
    lines += [table(["Tactic", "Techniques", "Observable here", "Library hunts", "Hunts run", "Techniques hunted"], rows), ""]
    lines += ["## Hunt legs not run", ""]
    if skipped:
        reasons = Counter(s["reason"] for s in skipped)
        examples = defaultdict(list)
        for s in skipped:
            if len(examples[s["reason"]]) < 5:
                examples[s["reason"]].append(f"{s['hunt']}" + (f" leg {s['leg']}" if s.get("leg") else "")
                                             + (f" ({s['source']})" if s.get("source") else ""))
        lines += [table(["Reason", "Count", "Examples"], [(r, c, examples[r]) for r, c in reasons.most_common()]), ""]
    else:
        lines += ["Every library hunt compiled for at least one source.", ""]
    lines += ["## Tenant tuning", ""]
    if lib.get("tuned") or lib.get("disabled") or lib.get("privatePacks"):
        if lib.get("tuned"):
            rows = [(hid, "; ".join(f"{k} {old} to {new}" for k, (old, new) in t["changes"].items()), t.get("reason", ""))
                    for hid, t in sorted(lib["tuned"].items())]
            lines += ["Hunts tuned for this tenant (case.json `hunt.overrides`):", "",
                      table(["Hunt", "Change", "Reason"], rows), ""]
        if lib.get("disabled"):
            lines += ["Hunts disabled for this tenant:", "",
                      table(["Hunt", "Reason"], [(d["hunt"], d["reason"]) for d in lib["disabled"]]), ""]
        if lib.get("privatePacks"):
            lines += ["Private hunt packs (contents are not reproduced here; their queries are in Annex Q):", "",
                      table(["Pack", "Hunts", "DFIR queries", "Playbooks", "Replaces", "sha256"],
                            [(pk["name"], pk["hunts"], pk["dfir"], pk["playbooks"], pk["replaced"], pk["sha256"][:16])
                             for pk in lib["privatePacks"]]), ""]
    else:
        lines += ["Library defaults: no hunt was tuned or disabled and no private pack was loaded.", ""]
    lines += ["## Blind spots", ""]
    missing = Counter()
    for tech in techniques.values():
        fams = set(tech.get("families", []))
        if fams and not fams & families:
            for fam in fams:
                missing[fam] += 1
    never = [h for h in lib["hunts"] if h["id"] not in hunts_run]
    lines += [f"Source families ingested: {', '.join(sorted(families)) or 'none'}.", ""]
    if missing:
        lines += [table(["Missing family", "Techniques only that family can show"],
                        sorted(missing.items(), key=lambda kv: -kv[1])), ""]
    lines += [f"{len(never)} of {len(lib['hunts'])} library hunts did not run against any source.", ""]
    return "\n".join(lines)


def findings_annex(hits_files, dfir):
    lines = []
    hits, groups = [], []
    for data in hits_files:
        hits += data.get("hits", [])
        groups += data.get("groups", [])
    lines += ["## Entity groups", ""]
    if groups:
        lines += [table(["Group", "Entity", "Score", "Tactics", "Techniques", "Hunts", "Sources", "First (UTC)", "Last (UTC)"],
                        [(g["group"], f"{g['entityType']} {g['entity']}", g["score"], g["tactics"], g["techniques"],
                          g["hunts"], g["sources"], utc(g.get("first")), utc(g.get("last"))) for g in groups]), ""]
    else:
        lines += ["No hunt produced a hit in this run.", ""]
    lines += ["## Hits", ""]
    if hits:
        lines += [table(["Fingerprint", "Hunt", "Technique", "Severity", "Score", "Source", "Entity", "Events",
                         "First (UTC)", "Last (UTC)", "Status"],
                        [(h["fingerprint"], h["hunt"], h["technique"], h["severity"], h.get("score", 0), h["source"],
                          f"{h['entityType']} {h['entity']}", h["n"], utc(h.get("first")), utc(h.get("last")),
                          h["status"]) for h in hits]), ""]
    lines += ["## Deep dives", ""]
    entities = (dfir or {}).get("entities", [])
    if not entities:
        lines += ["No entity was taken to Tier 2 in this run.", ""]
    for entity in entities:
        lines += [f"### {cell(entity['entityType'])} {cell(entity['entity'])}", ""]
        lines += [table(["DFIR query", "Family", "Tactic", "Source", "Rows", "Events"],
                        [(q["query"], q.get("family"), q.get("tactic"), q["source"], q["rows"], q["events"])
                         for q in entity["queries"]]), ""]
    return "\n".join(lines)


def cve_annex(cves):
    if not cves:
        return "Threat-led hunting did not run in this hunt."
    lines = [f"Vulnerability findings read: {cves.get('findings', 0)}, of which KEV-flagged: {cves.get('kevFindings', 0)}. "
             f"P1 {cves['counts']['P1']}, P2 {cves['counts']['P2']}, P3 {cves['counts']['P3']}, "
             f"watch list {cves['counts']['watch']}." + (" First run: no CVE is marked new." if cves.get("firstRun") else ""), ""]
    if cves.get("ranked"):
        lines += [table(["CVE", "Priority", "Why", "Assets", "Software", "EPSS", "KEV added", "New KEV", "Ransomware use",
                         "Fix available", "Hunts"],
                        [(r["cve"], r["priority"], r["reasons"], r["assetCount"], r["software"][:3],
                          "" if r["epss"] is None else f"{r['epss']:.2f}", r.get("kevDateAdded") or "",
                          "yes" if r["newlyKev"] else "", "yes" if r.get("knownRansomwareUse") else "",
                          "yes" if r["fixAvailable"] else "no", r["hunts"]) for r in cves["ranked"]]), ""]
    else:
        lines += ["No CVE on this tenant's assets met the P1 to P3 criteria.", ""]
    return "\n".join(lines)


def progress(root):
    """Steps the run still owes: a compiled plan never ingested, targets never hunted, ranked CVEs never hunted."""
    hunt_dir = root / "analysis" / "hunt"
    plans = sorted(hunt_dir.glob("plan_tier*.json"))
    if not plans:
        return ["no hunt plan was compiled and run (Loop A Tier 0 to 2, or Loop B step 3)"]
    problems = []
    for plan in plans:
        suffix = plan.stem[len("plan_tier"):]
        tier = suffix.split("_")[0]
        # Tier 0 writes signals.json, Tier 2 dfir_findings[_<name>].json (DFIR packs; the IOC sweep is named ioc),
        # Tier 1 and full runs hits files.
        name = suffix[len(tier):]
        done = hunt_dir / {"0": "signals.json", "2": f"dfir_findings{name}.json"}.get(tier, f"hits_tier{suffix}.json")
        if not done.is_file():
            problems.append(f"{plan.name} was compiled but never run and evaluated (hunt_eval.py ingest, evaluate)")
        heal = hc.healable(root, hc.read_json(plan))
        if heal:
            problems.append(f"{plan.name}: {len(heal)} failed queries can still be split: "
                            f"run hunt_compile.py resplit --case-dir <run> --plan {plan.relative_to(root)}, run the new "
                            "parts, then ingest and evaluate again")
    # An IOC sweep may be compiled under any --name; any named Tier 2 plan counts for it.
    named_tier2 = [p.name for p in hunt_dir.glob("plan_tier2_*.json")]
    for targets_name, plan_names in (("tier1_targets.json", ["plan_tier1.json"]),
                                     ("tier2_targets.json", ["plan_tier2.json"]),
                                     ("tier2_targets_ioc.json", named_tier2)):
        targets = hunt_dir / targets_name
        if targets.is_file() and hc.read_json(targets) and not any((hunt_dir / n).is_file() for n in plan_names):
            want = plan_names[0] if plan_names else "plan_tier2_<name>.json"
            problems.append(f"{targets_name} selects targets, but {want} was never compiled and run")
    counts = load(hunt_dir / "cve_priorities.json", {}).get("counts", {})
    ranked = sum(counts.get(p, 0) for p in ("P1", "P2"))
    if ranked and not (hunt_dir / "plan_tier1_cve.json").is_file():
        problems.append(f"cve_priorities.json ranks {ranked} P1 and P2 CVEs, but they were never hunted: run "
                        "cve_rank.py targets, then compile --tier 1 --name cve, run, ingest, evaluate")
    return problems


def check(root):
    body_path = root / "report" / "src" / "body.md"
    body = body_path.read_text(encoding="utf-8") if body_path.is_file() else ""
    problems = progress(root)
    if not body.strip():
        problems.append("report/src/body.md is empty or missing")
    if re.search(r"^TODO:", body, re.MULTILINE):
        problems.append("body.md still holds TODO sections: write or delete them")
    hunt_dir = root / "analysis" / "hunt"
    known_cves = {r["cve"] for r in load(hunt_dir / "cve_priorities.json", {}).get("ranked", [])}
    known_cves |= {r["cve"] for r in load(hunt_dir / "cve_priorities.json", {}).get("watch", [])}
    known_fps = set()
    for path in hunt_dir.glob("hits_tier*.json"):
        data = hc.read_json(path)
        known_fps |= {h["fingerprint"] for h in data.get("hits", [])} | {g["group"] for g in data.get("groups", [])}
    for cve in sorted(set(CVE.findall(body)) - known_cves):
        problems.append(f"body.md cites {cve}, which is not in this run's cve_priorities.json")
    for fp in sorted(set(FP.findall(body)) - known_fps):
        problems.append(f"body.md cites {fp}, which no hits file of this run holds")
    if not (root / "report" / "src" / "annex_queries.md").is_file():
        problems.append("Annex Q is missing: run gen_query_annex.py")
    problems += disclosure(hunt_dir, body)
    return problems


def dfir_findings(hunt_dir):
    """Every Tier 2 result of the run (DFIR packs, the IOC sweep), as one entity list."""
    paths = sorted(hunt_dir.glob("dfir_findings*.json"))
    if not paths:
        return None
    return {"entities": [e for p in paths for e in hc.read_json(p).get("entities", [])]}


def coverage_counts(hunt_dir):
    """(ran, truncated, partial, signals dropped over the cap) across this run's evaluated results."""
    ran, truncated, partial, dropped = set(), set(), set(), 0
    for path in [hunt_dir / "signals.json", *hunt_dir.glob("dfir_findings*.json"), *hunt_dir.glob("hits_tier*.json")]:
        data = load(path, {})
        coverage = data.get("coverage") or {}
        ran |= set(coverage.get("ran", [])) | set(coverage.get("errors", []))
        truncated |= set(coverage.get("truncated", []))
        partial |= set(coverage.get("partial", []))
        dropped += int(data.get("droppedOverCap") or 0)
    return len(ran), len(truncated), len(partial), dropped


def disclosure(hunt_dir, body):
    """A cut-off result undercounts. The body has to say so, or the report reads as complete."""
    ran, truncated, partial, dropped = coverage_counts(hunt_dir)
    problems = []
    if truncated and not re.search(r"truncat|row limit", body, re.I):
        problems.append(f"{truncated} of {ran} queries returned their full row limit (truncated), but body.md "
                        "does not say so: state it in the coverage limits, or narrow and rerun them")
    if partial and not re.search(r"partial", body, re.I):
        problems.append(f"{partial} of {ran} queries came back PARTIAL (the engine omitted events, e.g. a group "
                        "limit), but body.md does not say so: state it, or narrow the window or the group keys")
    if dropped and not re.search(r"signal cap|over the cap|\bcap\b", body, re.I):
        problems.append(f"Tier 0 dropped {dropped} signals over its cap of {SIGNAL_CAP}, but body.md does not "
                        "say so: state it (a first run with no baseline drops the most)")
    return problems


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    an = sub.add_parser("annexes")
    ck = sub.add_parser("check")
    for cmd in (an, ck):
        cmd.add_argument("--case-dir", default=".")
    an.add_argument("--registry", type=Path, required=True)
    args = parser.parse_args(argv)
    root, case = hc.load_case(args.case_dir)
    if args.command == "check":
        problems = check(root)
        for p in problems:
            print(p)
        print("OK" if not problems else f"{len(problems)} problem(s)")
        return 1 if problems else 0
    hunt_dir = root / "analysis" / "hunt"
    lib = hc.tenant_library(case)
    registry = hc.apply_source_families(hc.read_json(args.registry), case)
    plans = [hc.read_json(p) for p in sorted(hunt_dir.glob("plan_tier*.json"))]
    hits_files = [hc.read_json(p) for p in sorted(hunt_dir.glob("hits_tier*.json"))]
    src = root / "report" / "src"
    src.mkdir(parents=True, exist_ok=True)
    outputs = {
        "annex_hunt_coverage.md": coverage_annex(lib, registry, plans),
        "annex_hunt_findings.md": findings_annex(hits_files, dfir_findings(hunt_dir)),
        "annex_hunt_cves.md": cve_annex(load(hunt_dir / "cve_priorities.json", None)),
    }
    for name, text in outputs.items():
        path = src / name
        tmp = path.with_suffix(".tmp")
        tmp.write_text(text.rstrip() + "\n", encoding="utf-8")
        tmp.replace(path)
        path.chmod(0o600)
    print(f"Wrote {', '.join(outputs)} in {src}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
