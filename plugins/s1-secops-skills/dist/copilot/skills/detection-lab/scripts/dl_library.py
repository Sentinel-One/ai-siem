#!/usr/bin/env python3
"""Query Library Rationalization: evaluate a canonical query library offline, in batches, and resumably.

The library (a canonical_library.json with `canonical`, `occurrences`, `saved_searches`) stays the inventory. This
script adds evidence beside it, keyed by canonical id and never edits it. It is offline and stdlib-only like the other
Lab scripts: it never reads a credential, never touches a tenant and never runs a query. It reuses the Lab's own
parsers and gates (dl_intake field extraction and coverage, dl_classify rule types, dl_lint traps) instead of
re-implementing them.

  verify    ids resolve, original text hashes match, workbook text equals the JSON, saved-search overlap
  coverage-index  fold exported rules and workflows into one comparison file (read-only exports in, JSON out)
  select    pick a deterministic, stratified pilot from the library
  batch     structural analysis + field verification + coverage candidates, with a cache and a resumable ledger
  probes    the population-probe queries the user must approve and run (this script never runs them)
  report    join batch records and reviewer conclusions into CSV / Markdown

What the batch decides and what it only proposes
  - Structure, selectors, fields, lint, rule-type signals: deterministic, cached by analyzer version + query hash.
  - Field verification is read off schema evidence the user supplied (powerquery_schema_discover output). A field in
    the discovered sample is DISCOVERED_IN_SAMPLE, never "verified populated": population needs an approved probe.
  - Existing-coverage candidates are leads. The batch can say POSSIBLE_OVERLAP at most; PARTIAL_OVERLAP and
    CONFIRMED_EXISTING come only from a reviewer record that cites the rule it compared.
  - The structural class is a triage hint. The reviewed engineering conclusion lives in a separate review file and
    the original Codex classification is never overwritten.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import re
import sys
import zipfile
from collections import Counter, defaultdict
from xml.etree import ElementTree as ET

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from dl_common import emit, load_json, split_initial, strip_strings  # noqa: E402

ANALYZER_VERSION = "1"
EVAL_SCHEMA = "dl-library-eval/1"
REVIEW_SCHEMA = "dl-library-review/1"
COVERAGE_INDEX_SCHEMA = "dl-coverage-index/1"
ID_RE = re.compile(r"^Q-[0-9a-f]{20}$")

# Coverage classes a reviewer may record. The batch itself may only say POSSIBLE_OVERLAP, NO_LEAD_FOUND or UNKNOWN.
COVERAGE_CLASSES = ("CONFIRMED_EXISTING", "PARTIAL_OVERLAP", "POSSIBLE_OVERLAP", "NO_MATCH_IN_REVIEWED_SCOPE", "UNKNOWN")
BATCH_MAY_ASSIGN = ("POSSIBLE_OVERLAP", "NO_LEAD_FOUND", "UNKNOWN")

# selector value (serverHost or dataSource.name, lower case) -> source family. Aliases are starter leads only: the
# selector literal in the query is the evidence, the family is a label, and a selector no pattern knows stays "Other".
FAMILY_PATTERNS = [
    (r"^google_workspace|^google_alert_center|^gws|^google workspace$", "Google Workspace"),
    (r"^zia|^zscaler|^zcc_|^zpa", "Zscaler ZIA/ZPA"),
    (r"^okta$", "Okta"),
    (r"^slack", "Slack"),
    (r"^salesforce", "Salesforce"),
    (r"^github|^ghe_", "GitHub"),
    (r"^atlassian|^jira|^confluence", "Atlassian"),
    (r"^sentinelone$|^s1_phylax_console$|^activityfeed$", "SentinelOne EDR/Console"),
    (r"^box$|^onedrive$|^sharefile$|^goanywheremft$|^figma$", "Other file/SaaS"),
    (r"^prompt-security|^anthropic-activity|^claude-oltp", "AI usage"),
    (r"^1password$|^jumpcloud$|^azure$|^microsoft ", "Identity/Other cloud"),
    (r"^workday|^navan|^netsuite|^zoom", "HR/Business context"),
]

SENSITIVE_TERMS = {
    "download": 2, "export": 3, "bulk": 2, "share": 2, "shared": 2, "external": 3, "public": 2, "upload": 3,
    "delete": 1, "exfil": 3, "usb": 3, "archive": 2, "zip": 1, "clone": 2, "report": 1, "api_token": 2,
    "admin": 1, "mfa": 1, "disable": 2, "impersonat": 2, "oauth": 1, "forward": 2, "print": 1,
}
SPLIT_RE = re.compile(r"[^a-z0-9]+")
EMAIL_RE = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
PARAM_RE = re.compile(r"\$\{?[A-Za-z_][\w.]*\}?")
SELECTOR_RE = re.compile(r"\b(serverHost|dataSource\.name|dataSource\.vendor|dataSource\.category)\s*(==|=|!=)\s*(['\"])(.*?)\3")
SELECTOR_IN_RE = re.compile(r"\b(serverHost|dataSource\.name)\s+in(?::\w+)?\s*\(([^)]*)\)")
EDR_FIELD_RE = re.compile(r"\b(?:src|tgt)\.(?:process|file|ip|port)\.|\bendpoint\.(?:name|os)\b|\bagent\.uuid\b")
GENERIC_TOKENS = frozenset("""event events type user users access activity detected google workspace okta zscaler internet name names
    time timestamp actor target data source result status action message server host serverhost datasource default group
    columns filter limit count sort account email address login logins logon info audit alert alerts rule policy""".split())
THRESH_RE = re.compile(r"^\s*\|?\s*filter\b[^|]*?(?:\b\w[\w.]*\s*(?:>=|>|<=|<|==)\s*\d|\bcount\s*\(.*?\)\s*(?:>=|>))", re.I)


# ----- small helpers -------------------------------------------------------------------------------------------------

def _read_text(path: str) -> str:
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def redact(text: str) -> str:
    """Report text must not carry a named person's address from a hard-coded dashboard filter."""
    return EMAIL_RE.sub("<email>", text or "")


def load_library(path: str) -> dict:
    lib = load_json(path)
    for key in ("canonical", "occurrences", "saved_searches"):
        if not isinstance(lib.get(key), list):
            raise SystemExit(f"{path}: not a canonical library (missing list {key!r})")
    return lib


def family_of(selector: str) -> str:
    s = selector.strip().lower()
    for pat, fam in FAMILY_PATTERNS:
        if re.search(pat, s):
            return fam
    return "Other"


def stages(q: str) -> list[str]:
    """Pipeline commands after the initial filter, each as its text (quote-aware, `||` is OR)."""
    out, rest = [], split_initial(q)[1]
    while rest:
        body = rest[1:]
        seg, nxt = split_initial(body)
        out.append(seg.strip())
        rest = nxt
    return out


# ----- verify --------------------------------------------------------------------------------------------------------

def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def read_xlsx_sheets(path: str) -> dict[str, list[list[str]]]:
    """{sheet name: rows of cell text} with no third-party package. Handles shared and inline strings."""
    z = zipfile.ZipFile(path)
    wb = ET.fromstring(z.read("xl/workbook.xml"))
    rels = ET.fromstring(z.read("xl/_rels/workbook.xml.rels"))
    target = {r.get("Id"): r.get("Target") for r in rels}
    shared: list[str] = []
    if "xl/sharedStrings.xml" in z.namelist():
        for si in ET.fromstring(z.read("xl/sharedStrings.xml")):
            shared.append("".join(t.text or "" for t in si.iter() if _local(t.tag) == "t"))
    out: dict[str, list[list[str]]] = {}
    for sh in wb.iter():
        if _local(sh.tag) != "sheet":
            continue
        rid = next(v for k, v in sh.attrib.items() if k.endswith("}id") or k == "id")
        part = target[rid].lstrip("/")
        part = part if part.startswith("xl/") else "xl/" + part
        rows: list[list[str]] = []
        for row in ET.fromstring(z.read(part)).iter():
            if _local(row.tag) != "row":
                continue
            cells: dict[int, str] = {}
            for c in row:
                if _local(c.tag) != "c":
                    continue
                col = 0
                for ch in re.match(r"[A-Z]+", c.get("r", "A")).group():
                    col = col * 26 + ord(ch) - 64
                kind, val = c.get("t"), ""
                for v in c:
                    if _local(v.tag) == "v":
                        val = v.text or ""
                    elif _local(v.tag) == "is":
                        val = "".join(t.text or "" for t in v.iter() if _local(t.tag) == "t")
                cells[col] = shared[int(val)] if kind == "s" and val != "" else val
            width = max(cells, default=0)
            rows.append([cells.get(i, "") for i in range(1, width + 1)])
        out[sh.get("name")] = rows
    return out


def verify(lib: dict, workbook: str | None = None, sheet_export: str | None = None) -> dict:
    canon = {c["canonical_id"]: c for c in lib["canonical"]}
    occ = {o["occurrence_id"]: o for o in lib["occurrences"]}
    res: dict = {"schema": "dl-library-verify/1", "counts": {"canonical": len(canon), "occurrences": len(occ),
                                                              "savedSearches": len(lib["saved_searches"])}}
    errs: dict[str, list] = defaultdict(list)
    if len(canon) != len(lib["canonical"]):
        errs["duplicateCanonicalIds"].append(len(lib["canonical"]) - len(canon))
    for cid, c in canon.items():
        if not ID_RE.match(cid):
            errs["badIdShape"].append(cid)
        rep = occ.get(c.get("representative_occurrence_id"))
        if rep is None:
            errs["representativeMissing"].append(cid)
        elif rep["query"] != c["query"]:
            errs["representativeTextDiffers"].append(cid)
        for oid in c.get("occurrence_ids", []):
            o = occ.get(oid)
            if o is None:
                errs["occurrenceMissing"].append([cid, oid])
            elif o.get("canonical_id") != cid:
                errs["occurrenceCanonicalMismatch"].append([cid, oid])
        if len(c.get("occurrence_ids", [])) != c.get("occurrence_count"):
            errs["occurrenceCountMismatch"].append(cid)
    for oid, o in occ.items():
        if o.get("canonical_id") not in canon:
            errs["unresolvedOccurrence"].append(oid)
        if sha(o["query"]) != o.get("content_sha256"):
            errs["occurrenceHashMismatch"].append(oid)
    res["allOccurrencesResolve"] = not errs["unresolvedOccurrence"] and not errs["occurrenceMissing"]
    res["occurrenceHashesMatch"] = not errs["occurrenceHashMismatch"]

    ss = lib["saved_searches"]
    states = Counter(s["match_confidence"] for s in ss)
    res["savedSearches"] = {"matchConfidence": dict(states)}
    for s in ss:
        if sha(s["query"]) != s.get("content_sha256"):
            errs["savedSearchHashMismatch"].append(s["saved_search_id"])
        for cid in s.get("canonical_ids", []):
            if cid not in canon:
                errs["savedSearchUnresolved"].append([s["saved_search_id"], cid])
    # independent overlap check: does any saved search equal a canonical query by exact or whitespace-normalised text?
    ws = lambda t: re.sub(r"\s+", " ", t or "").strip()
    by_exact = defaultdict(list)
    by_ws = defaultdict(list)
    for cid, c in canon.items():
        by_exact[c["query"]].append(cid)
        by_ws[ws(c["query"])].append(cid)
    recomputed = {"EXACT": 0, "WHITESPACE_EQUAL": 0, "NONE": 0}
    disagree = []
    for s in ss:
        kind = "EXACT" if s["query"] in by_exact else "WHITESPACE_EQUAL" if ws(s["query"]) in by_ws else "NONE"
        recomputed[kind] += 1
        coded = bool(s.get("canonical_ids"))
        if (kind != "NONE") != coded:
            disagree.append([s["saved_search_id"], kind, s["match_confidence"]])
    res["savedSearches"]["recomputed"] = recomputed
    res["savedSearches"]["disagreeWithCodex"] = disagree
    empty = [s["saved_search_id"] for s in ss if not (s.get("query") or "").strip()]
    res["savedSearches"]["emptyQuery"] = empty

    if workbook:
        sheets = read_xlsx_sheets(workbook)
        res["workbook"] = _compare_sheet(sheets.get("Master Query Library"), canon, "Master Query Library")
        res["workbook"]["sheets"] = {k: len(v) for k, v in sheets.items()}
        for name in ("Detection Opportunities", "Investigation Query Library"):
            res["workbook"][name] = _compare_sheet(sheets.get(name), canon, name)
        res["workbook"]["savedSearchRows"] = max(len(sheets.get("Saved Searches", [])) - 1, 0)
    if sheet_export:
        rows = _read_csv(sheet_export)
        res["sheetExport"] = _compare_sheet(rows, canon, os.path.basename(sheet_export))
    errs = {k: v for k, v in errs.items() if v}
    res["errors"] = {k: v[:10] for k, v in errs.items()}
    res["errorCounts"] = {k: len(v) for k, v in errs.items()}
    wb = res.get("workbook") or {}
    master_gap = (wb.get("comparable") is False) or bool(wb.get("missingFromSheet")) or bool(wb.get("textDiffersCount"))
    res["ok"] = not errs and not master_gap
    return res


def _read_csv(path: str) -> list[list[str]]:
    with open(path, encoding="utf-8-sig", newline="") as fh:
        return [row for row in csv.reader(fh)]


def _compare_sheet(rows: list[list[str]] | None, canon: dict, label: str) -> dict:
    if not rows:
        return {"sheet": label, "present": False}
    head = [h.strip().lower() for h in rows[0]]
    idc = next((i for i, h in enumerate(head) if h in ("canonical id", "canonical_id")), None)
    qc = next((i for i, h in enumerate(head) if "original" in h and "query" in h), None)
    if qc is None:
        qc = next((i for i, h in enumerate(head) if h in ("query", "powerquery", "original powerquery", "query text")), None)
    out = {"sheet": label, "present": True, "rows": len(rows) - 1, "idColumn": idc, "queryColumn": qc,
           "queryColumnHeader": rows[0][qc] if qc is not None else None}
    if idc is None or qc is None:
        out["comparable"] = False
        out["header"] = rows[0]
        return out
    seen, differs, unknown = set(), [], []
    for r in rows[1:]:
        cid = r[idc] if idc < len(r) else ""
        if not cid:
            continue
        seen.add(cid)
        if cid not in canon:
            unknown.append(cid)
            continue
        text = r[qc] if qc < len(r) else ""
        if text != canon[cid]["query"]:
            differs.append(cid)
    out.update({"comparable": True, "idsInSheet": len(seen), "unknownIds": unknown[:10], "unknownIdCount": len(unknown),
                "textDiffers": differs[:10], "textDiffersCount": len(differs),
                "missingFromSheet": len(set(canon) - seen) if label == "Master Query Library" else None})
    return out


# ----- structural analysis -------------------------------------------------------------------------------------------

def selectors_of(q: str) -> dict[str, list[str]]:
    sel: dict[str, list[str]] = defaultdict(list)
    for m in SELECTOR_RE.finditer(q):
        if m.group(2) != "!=":
            sel[m.group(1)].append(m.group(4))
    for m in SELECTOR_IN_RE.finditer(q):
        sel[m.group(1)] += [x[1] for x in re.findall(r"(['\"])(.*?)\1", m.group(2))]
    return {k: list(dict.fromkeys(v)) for k, v in sel.items()}


def analyze_query(q: str, kind: str = "FULL_PQ") -> dict:
    """Deterministic structure of one query. No tenant knowledge: selectors and fields are what the text says."""
    from dl_classify import classify
    from dl_intake import fields_used, query_sources
    from dl_lint import lint_query

    plain = strip_strings(q)
    out: dict = {"length": len(q), "kind": kind}
    sel = selectors_of(q)
    out["selectors"] = sel
    values = [v for vs in sel.values() for v in vs]
    fams = list(dict.fromkeys(family_of(v) for v in values))
    out["families"] = fams
    out["familyBasis"] = "selector literal in query" if fams else "none: no serverHost or dataSource selector in the text"
    if not fams and EDR_FIELD_RE.search(q):
        fams = ["SentinelOne EDR/Console"]
        out["families"] = fams
        out["familyBasis"] = "INFERRED from EDR field prefixes (src./tgt.process, endpoint.): no selector in the text"
    out["dataSourceNames"] = list(dict.fromkeys(query_sources(q)))
    cmds = stages(q) if kind != "FILTER_EXPR" else []
    heads = [re.match(r"[A-Za-z_]+", c).group().lower() if re.match(r"[A-Za-z_]+", c) else "" for c in cmds]
    out["stages"] = heads
    out["emails"] = len(EMAIL_RE.findall(q))
    out["parameters"] = sorted(set(PARAM_RE.findall(q)))
    group_i = [i for i, h in enumerate(heads) if h in ("group", "top")]
    thresh = any(THRESH_RE.match(c) for i, c in enumerate(cmds) if group_i and i > group_i[0] and heads[i] == "filter")
    f = {
        "group": bool(group_i), "threshold": thresh, "timebucket": "timebucket" in plain.lower(),
        "union": "union" in heads or bool(re.match(r"\s*\|?\s*union\b", plain)),
        "join": any(h in ("join", "left", "inner", "outer") for h in heads),
        "lookup": "lookup" in heads, "dataset": "dataset" in heads or "datasource" in heads,
        "savelookup": "savelookup" in heads, "parse": "parse" in heads,
        "limit": "limit" in heads, "columns": "columns" in heads, "transpose": "transpose" in heads,
        "subjectLiteral": bool(out["emails"]) and not re.search(r"@(?:domain|example)\b", q),
        "placeholderSubject": bool(re.search(r"username@|user@|<[^>]*email[^>]*>", q, re.I)),
        "parameterized": bool(out["parameters"]),
    }
    out["features"] = f
    toks = SPLIT_RE.split((q or "").lower())
    out["sensitiveScore"] = sum(w for t, w in SENSITIVE_TERMS.items() if any(tok.startswith(t) for tok in toks))
    # fields: the Lab's own parser, so definitions and aliases are not mistaken for source fields
    try:
        used, _ = fields_used({"query": q})
        out["fields"] = sorted(used)
        out["fieldContext"] = {k: v["usedIn"] for k, v in used.items()}
        out["parse"] = {"ok": True}
    except Exception as exc:  # a query the parser cannot read is a finding, not a crash
        out["fields"], out["fieldContext"] = [], {}
        out["parse"] = {"ok": False, "error": f"{type(exc).__name__}: {exc}"[:200]}
    # lint traps and rule-type signals, reused unchanged
    try:
        rule_type = classify({"query": q})
        out["ruleType"] = {"type": rule_type["type"], "rule": rule_type["rule"], "reason": rule_type["reason"]}
        lint = lint_query(q, None) if kind != "FILTER_EXPR" else []
        fit = lint_query(q, rule_type["type"]) if kind != "FILTER_EXPR" else []
        valid = {(x["rule"], x["severity"]) for x in lint}
        out["lint"] = [{"rule": x["rule"], "severity": x["severity"]} for x in lint]
        # findings that appear only when the text is read as a rule body: a dashboard query is not wrong for them,
        # but promoting it as-is would be
        out["ruleFit"] = [{"rule": x["rule"], "severity": x["severity"]} for x in fit if (x["rule"], x["severity"]) not in valid]
    except Exception as exc:
        out["ruleType"], out["lint"], out["ruleFit"] = None, [], []
        out["parse"] = {"ok": False, "error": f"{type(exc).__name__}: {exc}"[:200]}
    out["structuralClass"], out["structuralReason"] = structural_class(out, q, kind)
    return out


def structural_class(a: dict, q: str, kind: str) -> tuple[str, str]:
    f = a["features"]
    if kind == "FILTER_EXPR":
        return "FILTER_FRAGMENT", "a dashboard filter expression, not a runnable PowerQuery"
    if not a["parse"]["ok"] or any(x["severity"] == "error" for x in a["lint"]):
        return "UNVERIFIED_OR_BROKEN", "the parser or a lint error flags the text"
    if f["savelookup"] or (f["dataset"] and not f["group"]):
        return "ENRICHMENT_OR_LOOKUP", "reads or writes a lookup/dataset rather than detecting"
    if f["union"] or f["join"]:
        return "CORRELATION_SHAPE", "unions or joins more than one stream"
    if f["subjectLiteral"] or f["parameterized"] or f["placeholderSubject"]:
        return "SUBJECT_INVESTIGATION", "filters to a named subject or a dashboard parameter"
    if f["group"] and f["threshold"]:
        return "THRESHOLD_SHAPE", "aggregates then filters on a count or total"
    if f["group"] and f["timebucket"] and not f["threshold"]:
        return "VISUALIZATION", "time-bucketed aggregate with no threshold"
    if f["group"]:
        return "AGGREGATE_REVIEW", "aggregates without a threshold: a summary or a baseline"
    if f["columns"] or f["limit"]:
        return "EVENT_LISTING", "returns raw events"
    return "UNCLASSIFIED_SHAPE", "no structural signal"


# ----- field verification against supplied schema evidence ----------------------------------------------------------

def ingest_schema(raw_path: str, out_dir: str, selector_kind: str = "dataSource.name", when: str | None = None) -> dict:
    """Keep only the field list from a powerquery_schema_discover result. Sample event values (names, addresses, ids) are
    tenant data: they stay in the tool-result file and never reach the schema folder or a report."""
    from dl_intake import _envelope

    obj = _envelope(load_json(raw_path))
    fields = sorted(x for x in obj.get("confirmedFields", []) if isinstance(x, str))
    name = obj.get("dataSourceName")
    if not name or not fields:
        raise SystemExit(f"{raw_path}: no dataSourceName/confirmedFields (not a schema_discover result)")
    rec = {"schema": "dl-schema-evidence/1", "selectorKind": selector_kind, "selector": name, "dataSourceName": name,
           "confirmedFields": fields, "sampleEventCount": obj.get("sampleEventCount"), "via": obj.get("via"),
           "discoveredAt": when, "rawSha256": sha(_read_text(raw_path)),
           "note": "field names from a small recent sample; presence here does not prove population for every event type"}
    os.makedirs(out_dir, exist_ok=True)
    path = os.path.join(out_dir, re.sub(r"[^a-z0-9]+", "_", f"{selector_kind}__{name}".lower()) + ".json")
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(rec, fh, indent=1)
    return {"wrote": path, "selector": name, "fields": len(fields), "sampleEvents": rec["sampleEventCount"]}


def load_schemas(directory: str | None) -> dict[tuple[str, str], dict]:
    """{(selector kind, selector value lower-case): schema evidence} from dl-schema-evidence/1 files."""
    out: dict[tuple[str, str], dict] = {}
    if not directory:
        return out
    for name in sorted(os.listdir(directory)):
        if name.endswith(".json"):
            rec = load_json(os.path.join(directory, name))
            if rec.get("schema") == "dl-schema-evidence/1":
                out[(rec["selectorKind"], rec["selector"].lower())] = rec
    return out


def verify_fields(a: dict, schemas: dict[tuple[str, str], dict]) -> dict:
    """Status per query: NO_SCHEMA_EVIDENCE, DISCOVERED_IN_SAMPLE, PARTIAL_IN_SAMPLE or MISSING_FROM_SAMPLE, matched on the
    query's own selector (serverHost and dataSource.name are different feeds even for one product). A field in a sample is
    not proof it is populated for the event type the query needs, so this never says VERIFIED."""
    fields = a["fields"]
    if not fields:
        return {"status": "NO_FIELDS_READ", "basis": "the query reads no source field"}
    sel = [(k, v) for k, vs in a["selectors"].items() for v in vs]
    have = [(k, v) for k, v in sel if (k, v.lower()) in schemas]
    out: dict = {}
    if have:
        present: set[str] = set()
        detail = {}
        for k, v in have:
            names = set(schemas[(k, v.lower())]["confirmedFields"])
            hit = {x for x in fields if x in names}
            present |= hit
            detail[f"{k}={v}"] = {"sampleFieldCount": len(names), "present": len(hit), "sampleEvents": schemas[(k, v.lower())].get("sampleEventCount")}
        missing = [x for x in fields if x not in present]
        out = {"status": "DISCOVERED_IN_SAMPLE" if not missing else "PARTIAL_IN_SAMPLE" if present else "MISSING_FROM_SAMPLE",
               "present": sorted(present), "missing": missing, "schemas": detail,
               "basis": "powerquery_schema_discover sample; population and event-type co-occurrence still need an approved probe"}
    else:
        out = {"status": "NO_SCHEMA_EVIDENCE",
               "basis": "no discovered schema for this query's selector(s): " + (", ".join(f"{k}={v}" for k, v in sel) or "(none in query)")}
    # a discovered schema for the same product under a different selector is a lead about feed shape, not a verification
    fams = set(a["families"])
    hints = []
    for (k, v), rec in schemas.items():
        if family_of(v) in fams and (k, v) not in {(kk, vv.lower()) for kk, vv in sel}:
            names = set(rec["confirmedFields"])
            hits = [x for x in fields if x in names]
            hints.append({"schema": f"{k}={rec['selector']}", "fieldsPresent": len(hits), "fieldsRead": len(fields)})
    if hints:
        out["otherFeedSchemas"] = hints
    return out


# ----- coverage index and candidate matching ------------------------------------------------------------------------

def _rule_text(rule: dict) -> str:
    p = rule.get("scheduledParams") or {}
    c = rule.get("correlationParams") or {}
    subs = " ".join(s.get("subQuery", "") for s in c.get("subQueries", []))
    return " ".join(x for x in (rule.get("s1ql"), p.get("query"), subs) if x)


def tokens_of(text: str) -> set[str]:
    return {t for t in SPLIT_RE.split((text or "").lower()) if len(t) > 3 and not t.isdigit() and t not in GENERIC_TOKENS}


def literal_tokens(text: str) -> set[str]:
    """Words inside quoted values: the part of a query that says what it looks for, not which fields it reads."""
    lits = " ".join(m.group(2) for m in re.finditer(r"(['\"])((?:[^'\"\\]|\\.){3,80})\1", text or ""))
    return tokens_of(lits)


def rule_families(text: str) -> list[str]:
    fams = [family_of(v) for vs in selectors_of(text).values() for v in vs]
    if not fams and EDR_FIELD_RE.search(text):
        fams = ["SentinelOne EDR/Console"]
    return sorted(set(fams))


def build_coverage_index(custom_rules: str | None, platform_index: str | None, ha_workflows: list[str],
                         notes: str | None) -> dict:
    idx: dict = {"schema": COVERAGE_INDEX_SCHEMA, "sources": {}, "customRules": [], "platformRules": [], "workflows": [], "scopeGaps": []}
    if custom_rules:
        data = load_json(custom_rules)["data"]
        with open(custom_rules, encoding="utf-8") as fh:
            idx["sources"]["customRules"] = {"file": os.path.basename(custom_rules), "sha256": sha(fh.read()), "count": len(data)}
        for r in data:
            text = _rule_text(r)
            idx["customRules"].append({
                "id": r["id"], "name": r["name"], "type": r["queryType"], "status": r["status"], "severity": r["severity"],
                "scope": r.get("scopeName"), "generatedAlerts": r.get("generatedAlerts"),
                "families": rule_families(text),
                "tokens": sorted(tokens_of(text))[:400], "literals": sorted(literal_tokens(text))[:200],
                "queryHash": sha(text) if text else None})
    if platform_index:
        data = load_json(platform_index)["rules"]
        idx["sources"]["platformRules"] = {"file": os.path.basename(platform_index), "count": len(data),
                                           "active": sum(1 for r in data if r["status"] == "Active")}
        idx["platformRules"] = [{"id": r["id"], "name": r["name"], "status": r["status"], "severity": r["severity"],
                                 "sources": r.get("sources"), "tokens": sorted(tokens_of(r["name"] + " " + r.get("desc", "")))} for r in data]
    for path in ha_workflows:
        data = load_json(path)
        data = data.get("workflows", data)
        idx["workflows"] += [{"id": w["id"], "name": w["name"], "state": w["state"], "trigger": w.get("triggerTypes"),
                              "tokens": sorted(tokens_of(w["name"]))} for w in data]
        idx["sources"].setdefault("workflowFiles", []).append(os.path.basename(path))
    if notes:
        n = load_json(notes)
        idx["notes"] = n.get("notes", [])
        idx["scopeGaps"] = n.get("scopeGaps", [])
    return idx


FAMILY_TO_PLATFORM_SOURCE = {
    "Google Workspace": ("google workspace",), "Okta": ("okta",), "Zscaler ZIA/ZPA": ("zscaler",),
    "SentinelOne EDR/Console": ("sentinelone",), "Identity/Other cloud": ("microsoft o365", "azure"),
}


def common_tokens(lib: dict, share: float = 0.02) -> list[str]:
    """Terms found in more than `share` of the library's queries say nothing about overlap (file, creation, process...)."""
    df: Counter = Counter()
    for c in lib["canonical"]:
        df.update(tokens_of(c["query"]))
    n = max(1, len(lib["canonical"]))
    return sorted(t for t, k in df.items() if k / n > share)


def _prepared(cov: dict) -> dict:
    """Token sets built once per index, not once per query."""
    if "_sets" not in cov:
        cov["_sets"] = {k: [set(r["tokens"]) for r in cov[k]] for k in ("customRules", "platformRules", "workflows")}
        cov["_lits"] = [set(r.get("literals", [])) for r in cov["customRules"]]
        common = set(cov.get("_common", []))
        cov["_sets"] = {k: [v - common for v in vs] for k, vs in cov["_sets"].items()}
        cov["_lits"] = [v - common for v in cov["_lits"]]
    return cov["_sets"]


def coverage_candidates(a: dict, cov: dict | None, limit: int = 5) -> dict:
    """Leads from rule queries, platform-rule names and workflow names. Never above POSSIBLE_OVERLAP: only a reviewer
    who read the rule's logic against the query's logic may record PARTIAL_OVERLAP or CONFIRMED_EXISTING. Matching
    needs the same source family and several shared specific terms (field names, selector values and literals);
    generic words are ignored so every EDR query does not match every EDR rule."""
    if cov is None:
        return {"class": "UNKNOWN", "reason": "no coverage index supplied", "candidates": []}
    sets = _prepared(cov)
    qlit = literal_tokens(a.get("_text", ""))
    common = set(cov.get("_common", []))
    qlit -= common
    qtok = (tokens_of(" ".join(a["fields"]) + " " + " ".join(v for vs in a["selectors"].values() for v in vs)) | qlit) - common
    qfam = set(a["families"])
    cands = []
    for r, rt, rl in zip(cov["customRules"], sets["customRules"], cov["_lits"]):
        if not (qfam & set(r["families"])):
            continue
        inter = qtok & rt
        score = len(inter) / max(1, min(len(qtok), len(rt)))
        if len(qlit & rl) >= 1 and len(inter) >= 2:
            cands.append({"kind": "custom", "id": r["id"], "name": r["name"], "status": r["status"], "type": r["type"],
                          "score": round(score, 2), "sharedTerms": sorted(inter)[:8]})
    plat_src = [s for f in qfam for s in FAMILY_TO_PLATFORM_SOURCE.get(f, ())]
    for r, rt in zip(cov["platformRules"], sets["platformRules"]):
        if plat_src and any(any(p in (s or "").lower() for p in plat_src) for s in r.get("sources") or []):
            inter = qtok & rt
            if len(inter) >= 3:
                cands.append({"kind": "platform", "id": r["id"], "name": r["name"], "status": r["status"],
                              "score": round(len(inter) / 10, 2), "sharedTerms": sorted(inter)[:6]})
    for r, rt in zip(cov["workflows"], sets["workflows"]):
        inter = qtok & rt
        if len(inter) >= 2:
            cands.append({"kind": "workflow", "id": r["id"], "name": r["name"], "status": r["state"], "score": round(len(inter) / 6, 2),
                          "sharedTerms": sorted(inter)[:6]})
    cands.sort(key=lambda c: -c["score"])
    cands = cands[:limit]
    if cands:
        return {"class": "POSSIBLE_OVERLAP", "reason": "term overlap only: a reviewer must compare logic", "candidates": cands,
                "scopeGaps": cov.get("scopeGaps", [])}
    return {"class": "NO_LEAD_FOUND" if qfam else "UNKNOWN",
            "reason": "no rule or workflow in the supplied index shares a rare literal or enough specific terms. This is the absence "
                      "of a lead, not a coverage conclusion: NO_MATCH_IN_REVIEWED_SCOPE needs a reviewer who read the nearest rules" if qfam
            else "the query names no source selector, so no family could be searched",
            "candidates": [], "scopeGaps": cov.get("scopeGaps", [])}


# ----- batch with cache, checkpoint, resume -------------------------------------------------------------------------

def inputs_stamp(schemas: dict, cov: dict | None) -> str:
    """One hash of every evidence input, so a changed schema file or coverage index invalidates the cache."""
    schema_stamp = sorted((k, sha(json.dumps(v, sort_keys=True))) for k, v in schemas.items())
    cov_stamp = sha(json.dumps({k: cov.get(k) for k in ("customRules", "platformRules", "workflows", "scopeGaps", "_common")}, sort_keys=True)) if cov else ""
    return sha(json.dumps([schema_stamp, cov_stamp]))


def cache_key(c: dict, stamp: str) -> str:
    return sha(json.dumps([ANALYZER_VERSION, c["canonical_id"], sha(c["query"]), c["kind"], stamp]))


def evaluate(c: dict, schemas: dict, cov: dict | None) -> dict:
    a = analyze_query(c["query"], c["kind"])
    fv = verify_fields(a, schemas)
    rec = {
        "schema": EVAL_SCHEMA, "analyzerVersion": ANALYZER_VERSION, "canonicalId": c["canonical_id"],
        "queryHash": sha(c["query"]), "kind": c["kind"],
        "codex": {k: c.get(k) for k in ("sources_inferred", "categories", "detection_value", "investigation_value",
                                        "insider_threat_relevance", "priority", "proposed_implementation", "field_verification")},
        "analysis": a, "fieldVerification": fv, "coverage": coverage_candidates({**a, "_text": c["query"]}, cov),
        "executed": {"tenantQueries": 0, "note": "offline: nothing ran on the tenant"},
    }
    # disagreement between Codex's inferred source and what the query text selects is itself a finding
    codex_src = set(c.get("sources_inferred") or [])
    rec["sourceDisagreement"] = bool(a["families"]) and bool(codex_src) and not any(
        any(fam.lower().startswith(s.lower().split()[0]) or s.lower().startswith(fam.lower().split()[0]) for s in codex_src) for fam in a["families"])
    return rec


def run_batch(lib: dict, ids: list[str], work: str, schemas: dict, cov: dict | None, batch_size: int = 250,
              resume: bool = True, stop_after: int | None = None) -> dict:
    os.makedirs(os.path.join(work, "cache"), exist_ok=True)
    ledger = os.path.join(work, "ledger.jsonl")
    done: dict[str, dict] = {}
    if resume and os.path.exists(ledger):
        with open(ledger, encoding="utf-8") as fh:
            for line in fh:
                if line.strip():
                    r = json.loads(line)
                    done[r["canonicalId"]] = r
    elif os.path.exists(ledger):
        os.replace(ledger, ledger + ".prev")
    canon = {c["canonical_id"]: c for c in lib["canonical"]}
    stats = Counter()
    unknown = [i for i in ids if i not in canon]
    if unknown:
        raise SystemExit(f"unknown canonical ids: {unknown[:5]}")
    todo = [i for i in ids]
    if cov is not None:
        cov["_common"] = common_tokens(lib)
    stamp = inputs_stamp(schemas, cov)
    processed = 0
    with open(ledger, "a", encoding="utf-8") as out:
        for start in range(0, len(todo), batch_size):
            for cid in todo[start:start + batch_size]:
                c = canon[cid]
                key = cache_key(c, stamp)
                prev = done.get(cid)
                if prev and prev.get("cacheKey") == key:
                    stats["resumed"] += 1
                    continue
                path = os.path.join(work, "cache", key + ".json")
                if os.path.exists(path):
                    rec = load_json(path)
                    stats["cacheHit"] += 1
                else:
                    rec = evaluate(c, schemas, cov)
                    rec["cacheKey"] = key
                    tmp = path + ".tmp"
                    with open(tmp, "w", encoding="utf-8") as fh:
                        json.dump(rec, fh)
                    os.replace(tmp, path)
                    stats["evaluated"] += 1
                out.write(json.dumps(rec) + "\n")
                out.flush()
                processed += 1
                if stop_after is not None and processed >= stop_after:
                    stats["stoppedEarly"] = 1
                    return dict(stats)
    return dict(stats)


def read_ledger(work: str) -> dict[str, dict]:
    out = {}
    path = os.path.join(work, "ledger.jsonl")
    if os.path.exists(path):
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                if line.strip():
                    r = json.loads(line)
                    out[r["canonicalId"]] = r  # last record wins: a re-run supersedes an earlier one
    return out


# ----- pilot selection ----------------------------------------------------------------------------------------------

PILOT_FAMILIES = ["Google Workspace", "Salesforce", "GitHub", "Atlassian", "Slack", "SentinelOne EDR/Console", "Zscaler ZIA/ZPA", "Okta"]


def select_pilot(lib: dict, per_family: int = 4, seed: str = "soc-query-pilot-1") -> dict:
    """Deterministic strata per source family (by the query's own selector): a Codex detection candidate, an
    investigation query, a parameter-variant member and an ambiguous (no-threshold, sensitive) query."""
    canon = lib["canonical"]
    in_variant = {cid for g in lib.get("candidate_overlaps", []) for cid in g["canonical_ids"]}
    rank = lambda cid: sha(seed + cid)
    rows = defaultdict(list)
    for c in canon:
        if c["kind"] != "FULL_PQ":
            continue
        a = analyze_query(c["query"], c["kind"])
        for fam in a["families"][:1]:  # first selector decides the stratum
            rows[fam].append((c, a))
    chosen: dict[str, dict] = {}
    for fam in PILOT_FAMILIES:
        pool = rows.get(fam, [])
        strata = {
            "detection_candidate": [x for x in pool if x[0].get("detection_value") == "MEDIUM" and x[1]["structuralClass"] in ("THRESHOLD_SHAPE", "AGGREGATE_REVIEW", "EVENT_LISTING")],
            "investigation": [x for x in pool if x[1]["structuralClass"] == "SUBJECT_INVESTIGATION"],
            "parameter_variant": [x for x in pool if x[0]["canonical_id"] in in_variant],
            "ambiguous": [x for x in pool if x[1]["structuralClass"] in ("AGGREGATE_REVIEW", "CORRELATION_SHAPE") and x[1]["sensitiveScore"] >= 3],
        }
        for stratum, items in strata.items():
            items = [x for x in items if x[0]["canonical_id"] not in chosen]
            items.sort(key=lambda x: (-x[1]["sensitiveScore"], rank(x[0]["canonical_id"])))
            if items:
                c, a = items[0]
                chosen[c["canonical_id"]] = {"canonicalId": c["canonical_id"], "family": fam, "stratum": stratum,
                                             "sensitiveScore": a["sensitiveScore"], "structuralClass": a["structuralClass"]}
    return {"schema": "dl-pilot-selection/1", "seed": seed, "perFamilyTarget": per_family, "analyzerVersion": ANALYZER_VERSION,
            "perFamilyPool": {f: len(rows.get(f, [])) for f in PILOT_FAMILIES}, "selected": list(chosen.values())}


# ----- probes (never executed here) ---------------------------------------------------------------------------------

def plan_probes(lib: dict, ids: list[str]) -> dict:
    from dl_intake import probe_queries

    canon = {c["canonical_id"]: c for c in lib["canonical"]}
    out = {"schema": "dl-library-probes/1", "status": "PENDING_APPROVAL",
           "note": "Aggregate counts only. Each query reads tenant data over a window: run only after the user approves scope and window.",
           "queries": []}
    for cid in ids:
        a = analyze_query(canon[cid]["query"], canon[cid]["kind"])
        sources = [v for vs in a["selectors"].values() for v in vs]
        out["queries"].append({"canonicalId": cid, "selectors": a["selectors"], "fields": a["fields"],
                               "probe": probe_queries({"query": canon[cid]["query"]}) if a["dataSourceNames"] else None,
                               "serverHostProbe": [{"source": s, "query": f"serverHost='{s}' | group n=count()"} for s in a["selectors"].get("serverHost", [])],
                               "unprobed": not sources})
    return out


# ----- reviews and reports ------------------------------------------------------------------------------------------

REVIEW_REQUIRED = ("canonicalId", "behavior", "securityRelevance", "existingCoverage", "implementationType", "requiredFields",
                   "expectedFalsePositives", "correlation", "hyperautomation", "optimization", "outstandingValidation", "classification")
CLASSIFICATIONS = ("STRONG_DETECTION_CANDIDATE", "REUSABLE_INVESTIGATION", "CONTEXTUAL_ENRICHMENT", "CORRELATION_CANDIDATE",
                   "HYPERAUTOMATION_OPPORTUNITY", "EXISTING_DETECTION_OVERLAP", "REDUNDANT_OR_OBSOLETE", "UNVERIFIED_OR_BROKEN")


def validate_reviews(reviews: list[dict], lib: dict, ledger: dict[str, dict]) -> list[dict]:
    problems = []
    canon = {c["canonical_id"] for c in lib["canonical"]}
    for r in reviews:
        cid = r.get("canonicalId")
        miss = [k for k in REVIEW_REQUIRED if k not in r]
        if miss:
            problems.append({"id": cid, "problem": f"missing {miss}"})
        if cid not in canon:
            problems.append({"id": cid, "problem": "canonical id does not resolve"})
        if cid not in ledger:
            problems.append({"id": cid, "problem": "no batch record: run batch first"})
        if r.get("classification") not in CLASSIFICATIONS:
            problems.append({"id": cid, "problem": f"classification {r.get('classification')!r} not in {CLASSIFICATIONS}"})
        cov = (r.get("existingCoverage") or {})
        if cov.get("class") not in COVERAGE_CLASSES:
            problems.append({"id": cid, "problem": f"existingCoverage.class {cov.get('class')!r} not in {COVERAGE_CLASSES}"})
        if cov.get("class") in ("CONFIRMED_EXISTING", "PARTIAL_OVERLAP") and not cov.get("comparedRule"):
            problems.append({"id": cid, "problem": "PARTIAL/CONFIRMED coverage needs comparedRule (the rule whose logic was read)"})
    return problems


def report_rows(reviews: list[dict], ledger: dict[str, dict]) -> list[dict]:
    rows = []
    for r in reviews:
        rec = ledger.get(r["canonicalId"], {})
        a = rec.get("analysis", {})
        rows.append({
            "canonicalId": r["canonicalId"], "family": ", ".join(a.get("families", [])), "classification": r["classification"],
            "codexCategory": "; ".join((rec.get("codex") or {}).get("categories") or []),
            "codexProposed": (rec.get("codex") or {}).get("proposed_implementation"),
            "structuralClass": a.get("structuralClass"), "implementationType": r["implementationType"],
            "coverage": (r["existingCoverage"] or {}).get("class"), "fieldVerification": (rec.get("fieldVerification") or {}).get("status"),
            "priority": r.get("priority", ""), "behavior": redact(r["behavior"])})
    return rows


# ----- CLI ----------------------------------------------------------------------------------------------------------

def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("verify")
    p.add_argument("library")
    p.add_argument("--workbook")
    p.add_argument("--sheet-export", help="CSV export of the Master Query Library sheet (Google Sheet copy)")
    p = sub.add_parser("coverage-index")
    p.add_argument("--custom-rules")
    p.add_argument("--platform-index")
    p.add_argument("--workflows", action="append", default=[])
    p.add_argument("--notes")
    p.add_argument("--out", required=True)
    p = sub.add_parser("select")
    p.add_argument("library")
    p.add_argument("--seed", default="soc-query-pilot-1")
    p = sub.add_parser("batch")
    p.add_argument("library")
    p.add_argument("--ids", help="JSON list, a dl-pilot-selection file, or a text file of ids; default: every canonical id")
    p.add_argument("--work", required=True, help="working folder for ledger.jsonl and cache/ (keep it out of the repository)")
    p.add_argument("--schema-dir", help="folder of <selector>.json powerquery_schema_discover outputs")
    p.add_argument("--coverage-index")
    p.add_argument("--batch-size", type=int, default=250)
    p.add_argument("--no-resume", action="store_true")
    p.add_argument("--stop-after", type=int)
    p = sub.add_parser("schema-ingest", help="reduce a powerquery_schema_discover result to its field list")
    p.add_argument("raw")
    p.add_argument("--out-dir", required=True)
    p.add_argument("--selector-kind", default="dataSource.name")
    p.add_argument("--when")
    p = sub.add_parser("probes")
    p.add_argument("library")
    p.add_argument("--ids", required=True)
    p = sub.add_parser("report")
    p.add_argument("library")
    p.add_argument("--work", required=True)
    p.add_argument("--reviews", required=True)
    p.add_argument("--csv")
    a = ap.parse_args(argv)

    if a.cmd == "schema-ingest":
        emit(ingest_schema(a.raw, a.out_dir, a.selector_kind, a.when))
        return 0
    if a.cmd == "coverage-index":
        idx = build_coverage_index(a.custom_rules, a.platform_index, a.workflows, a.notes)
        with open(a.out, "w", encoding="utf-8") as fh:
            json.dump(idx, fh)
        emit({"wrote": a.out, "customRules": len(idx["customRules"]), "platformRules": len(idx["platformRules"]), "workflows": len(idx["workflows"])})
        return 0
    lib = load_library(a.library)
    if a.cmd == "verify":
        res = verify(lib, a.workbook, a.sheet_export)
        emit(res)
        return 0 if res["ok"] else 1
    if a.cmd == "select":
        emit(select_pilot(lib, seed=a.seed))
        return 0
    if a.cmd in ("batch", "probes"):
        ids = [c["canonical_id"] for c in lib["canonical"]]
        if a.ids:
            if os.path.exists(a.ids):
                raw = _read_text(a.ids)
                try:
                    obj = json.loads(raw)
                    ids = [x["canonicalId"] if isinstance(x, dict) else x for x in (obj.get("selected", obj) if isinstance(obj, dict) else obj)]
                except ValueError:
                    ids = [x.strip() for x in raw.splitlines() if x.strip()]
            else:
                ids = [x for x in a.ids.split(",") if x]
    if a.cmd == "probes":
        emit(plan_probes(lib, ids))
        return 0
    if a.cmd == "batch":
        schemas = load_schemas(a.schema_dir)
        cov = load_json(a.coverage_index) if a.coverage_index else None
        stats = run_batch(lib, ids, a.work, schemas, cov, a.batch_size, not a.no_resume, a.stop_after)
        led = read_ledger(a.work)
        emit({"work": a.work, "requested": len(ids), "ledgerRecords": len(led), "stats": stats,
              "tenantQueriesExecuted": 0, "schemasSupplied": sorted(f"{k}={v}" for k, v in schemas)})
        return 0
    if a.cmd == "report":
        ledger = read_ledger(a.work)
        reviews = load_json(a.reviews)
        reviews = reviews.get("reviews", reviews) if isinstance(reviews, dict) else reviews
        problems = validate_reviews(reviews, lib, ledger)
        rows = report_rows(reviews, ledger)
        if a.csv:
            with open(a.csv, "w", encoding="utf-8", newline="") as fh:
                w = csv.DictWriter(fh, fieldnames=list(rows[0]) if rows else ["canonicalId"])
                w.writeheader()
                w.writerows(rows)
        emit({"reviews": len(reviews), "problems": problems, "byClassification": dict(Counter(r["classification"] for r in reviews)),
              "csv": a.csv})
        return 1 if problems else 0
    return 2


if __name__ == "__main__":
    sys.exit(main())
