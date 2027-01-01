#!/usr/bin/env python3
"""Write report/src/annex_queries.md from a local query log. No credentials required.

Run inside a case, pass --case-dir DIR, or use --input PATH [--output PATH].
Accepts raw/pq_log.jsonl and the one-result-per-query powerquery_results.jsonl
format. Returned rows can establish a count. Only explicitly redacted
evidence_preview records are eligible for publication.
"""

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import sys
from tempfile import NamedTemporaryFile


SETS = {"core": "core events", "files_f": "file events", "registry_f": "registry events",
        "network_f": "network events", "datalake": "Data Lake", "source_inventory": "source inventory"}
SCOPE_CHECKS = {"app_children": "processes started by the application", "indicators": "behavioral indicators",
                "app_files": "files written by the application", "app_net_out": "outbound application connections",
                "logins": "login events"}


def load_case(start, explicit=False):
    start = start.resolve()
    for folder in (start,) if explicit else (start, *start.parents):
        path = folder / "case.json"
        if path.is_file():
            case = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(case, dict):
                raise ValueError("case.json must contain an object")
            return folder, case
    if explicit:
        raise ValueError(f"No case.json in {start}")
    return start, None


def first(*values):
    return next((v for v in values if v is not None and v != ""), None)


def display(value):
    if isinstance(value, dict):
        return ", ".join(f"{key}: {display(item)}" for key, item in value.items() if item is not None)
    if isinstance(value, list):
        return ", ".join(map(display, value))
    return "" if value is None else str(value)


def markdown(value):
    # Keep recorded text in a single table cell or paragraph, including literal pipes.
    return re.sub(r"([\\`*_\[\]<>|])", r"\\\1", " ".join(display(value).split()))


def fenced(text):
    longest = max((len(m) for m in re.findall(r"`+", text)), default=0)
    fence = "`" * max(3, longest + 1)
    return fence + "text\n" + text + ("" if text.endswith("\n") else "\n") + fence


def utc(value):
    if value is None:
        return "Not recorded"
    if isinstance(value, (int, float)):
        seconds = value / 1000 if abs(value) >= 10**11 else value
        stamp = datetime.fromtimestamp(seconds, timezone.utc)
    else:
        raw = str(value)
        try:
            stamp = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        except ValueError:
            return raw
        if stamp.tzinfo is None:
            return raw + " (zone unrecorded)"
    return stamp.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def count(value, field):
    if value is None:
        return None
    if isinstance(value, list):
        return len(value)
    if isinstance(value, bool) or not re.fullmatch(r"\d+", str(value)):
        raise ValueError(f"{field} must be a nonnegative count")
    return int(value)


def label_and_purpose(label, purposes):
    base, _, part = label.partition("~")
    bits = base.split("|")
    readable = [SETS.get(bit, bit.replace("storyline_", "Storyline ")) for bit in bits]
    name = ", ".join(readable) + (f" (part {part.replace('~', '.')})" if part else "")
    purpose = purposes.get(base)
    if len(bits) > 1 and not purpose:
        subject = bits[1]
        if bits[0] == "hunt":
            purpose = purposes.get(subject) or "Hunt for " + subject.replace("_", " ")
        elif bits[0] == "datalake":
            purpose = "Query Data Lake events for " + subject.replace("_", " ")
        elif bits[0] == "scope":
            purpose = "Scope " + SCOPE_CHECKS.get(subject, subject.replace("_", " "))
        elif subject in SETS:
            purpose = f"Review {SETS[subject]} for {bits[0]}"
        elif subject.startswith("storyline_"):
            purpose = f"Reconstruct the recorded storyline on {bits[0]}"
    return name, purpose


def read_run(row, index, case):
    if not isinstance(row, dict):
        raise ValueError("expected a query result object")
    query = first(row.get("query"), row.get("query_text"), row.get("powerquery"))
    if not isinstance(query, str) or not query.strip():
        raise ValueError("missing verbatim query text")
    result = first(row.get("result"), row.get("results"), row.get("response"), row.get("data"))
    payload = result if isinstance(result, dict) else {}
    data = payload.get("data")
    nested = data if isinstance(data, dict) else {}
    rows = first(row.get("n_rows"), row.get("row_count"), row.get("rowCount"), row.get("rows_returned"), row.get("rows"),
                 payload.get("n_rows"), payload.get("row_count"), payload.get("rowCount"),
                 payload.get("rows"), payload.get("values"), nested.get("rows"), nested.get("values"),
                 data if isinstance(data, list) else None, result if isinstance(result, list) else None)
    n_rows = count(rows, "rows")
    matches = count(first(row.get("matchCount"), row.get("match_count"), payload.get("matchCount"),
                          nested.get("matchCount")), "matchCount")
    error = first(row.get("error") or None, payload.get("error") or None)
    default_status = "OK" if n_rows is not None or matches is not None else "UNKNOWN"
    status = str(first(row.get("status"), payload.get("status"), "ERROR" if error else default_status)).upper()
    failed = bool(error) or status in {"ERROR", "FAILED", "FAILURE", "TIMEOUT", "CANCELLED", "CANCELED"}
    if failed and not error:
        error = "No error detail recorded"
    scope = row.get("scope") or case.get("scope")
    details = scope if isinstance(scope, dict) else {}
    tenant = first(row.get("tenant"), details.get("tenant"), case.get("console"))
    source = first(row.get("data_source"), row.get("source"), details.get("data_source"), "Singularity Data Lake")
    scope_text = display({k: v for k, v in details.items() if k not in {"tenant", "data_source", "start", "end", "window"}}
                         if isinstance(scope, dict) else scope)
    scope_text = " · ".join(filter(None, [display(source), display(tenant) or "Tenant not recorded", scope_text]))
    run_scope = row.get("scope") if isinstance(row.get("scope"), dict) else {}
    window = row.get("window") or row.get("time_range") or run_scope.get("window") or {}
    if not isinstance(window, dict):
        raise ValueError("window must contain a start and end")
    # A case-wide collection window need not be the window executed for this run.
    start = utc(first(row.get("start"), row.get("startTime"), row.get("start_time"), window.get("start"), run_scope.get("start")))
    end = utc(first(row.get("end"), row.get("endTime"), row.get("end_time"), window.get("end"), run_scope.get("end")))
    label = str(row.get("label") or row.get("name") or row.get("query_name") or f"Run {index}")
    name, purpose = label_and_purpose(label, (case.get("report") or {}).get("hunt_purposes") or {})
    preview = first(row.get("evidence_preview"), payload.get("evidence_preview"), [])
    if not isinstance(preview, list) or any(not isinstance(item, dict) for item in preview):
        raise ValueError("evidence_preview must be a list of redacted row objects")
    flags = [key for key in ("truncated", "partial") if row.get(key, payload.get(key)) is True]
    return dict(query=query, index=index, label=name, purpose=row.get("purpose") or purpose,
                scope=scope_text, start=start, end=end, status=status, failed=failed, error=error,
                rows=n_rows, matches=matches, flags=flags, preview=preview[:3])


def row_note(run):
    if run["failed"]:
        return "No valid result" if run["rows"] is None else f"{run['rows']} reported before error"
    if run["rows"] == 0 or (run["rows"] is None and run["matches"] == 0):
        return "0 rows / empty"
    return str(run["rows"]) if run["rows"] is not None else "Not recorded"


def counted(n, noun):
    return f"{n} {noun if n == 1 else noun + 's'}"


def query_section(number, query, runs):
    purposes = list(dict.fromkeys(r["purpose"] for r in runs if r["purpose"]))
    purpose = " / ".join(purposes) if purposes else "Purpose not recorded"
    scopes = list(dict.fromkeys(r["scope"] for r in runs))
    windows = {(r["start"], r["end"]) for r in runs}
    window = "Individual UTC windows appear in the run table."
    if len(windows) == 1:
        start, end = next(iter(windows))
        window = f"UTC window: {markdown(start)} to {markdown(end)}."
    known = [r["rows"] for r in runs if r["rows"] is not None]
    total = f"{counted(sum(known), 'row')} recorded across runs" if known else "Returned row total not recorded"
    missing = len(runs) - len(known)
    negatives = sum(row_note(r) == "0 rows / empty" for r in runs)
    errors = sum(r["failed"] for r in runs)
    summary = f"{counted(len(runs), 'run')}. {total}."
    if negatives:
        summary += f" {counted(negatives, 'run')} returned 0 rows / empty."
    if errors:
        summary += f" {counted(errors, 'run')} ended in error."
    if missing and known:
        summary += f" Returned row count unrecorded for {counted(missing, 'run')}."
    out = [f"## Q.{number} {markdown(purposes[0] if purposes else runs[0]['label'])}", "",
           f"**Purpose:** {markdown(purpose)}", "", "**Query:**", "", fenced(query), "",
           f"**Scope:** {markdown(' / '.join(scopes))}. {window}", "", f"**Result:** {summary}", "",
           "**Evidence:**", "", "| Run | Label / scope | Start (UTC) | End (UTC) | Status | Rows |",
           "|---:|---|---|---|---|---|"]
    notes = []
    for run in runs:
        index = run["index"]
        label = run["label"] + (f" · {run['scope']}" if len(scopes) > 1 else "")
        status = ", ".join([run["status"], *run["flags"]])
        result = row_note(run)
        if run["matches"] is not None:
            result += f" ({run['matches']} matches)"
        start, end = (re.sub(r"(?<=\d)T(?=\d)", " ", run[key]) for key in ("start", "end"))
        cells = [index, label, start, end, status, result]
        out.append("| " + " | ".join(markdown(v) for v in cells) + " |")
        if run["error"]:
            notes += [f"Run {index} error: {markdown(run['error'])}.", ""]
        if run["preview"]:
            lines = [json.dumps(item, ensure_ascii=False) for item in run["preview"]]
            excerpt = "\n".join(line if len(line) <= 360 else line[:359] + "…" for line in lines)
            notes += [f"Run {index}, redacted excerpt:", "", fenced(excerpt), ""]
    out += ["", *notes]
    if any(not r["failed"] and row_note(r) != "0 rows / empty" and not r["preview"] for r in runs):
        out += ["Runs without an excerpt have no redacted row sample in the supplied log.", ""]
    return out


def generate(path, case):
    groups = {}
    n_runs = 0
    with path.open(encoding="utf-8-sig") as handle:
        for line_no, line in enumerate(handle, 1):
            if not line.strip():
                continue
            try:
                run = read_run(json.loads(line), n_runs + 1, case)
            except (ValueError, TypeError) as exc:
                raise ValueError(f"{path.name}, line {line_no}: {exc}") from exc
            groups.setdefault(run["query"], []).append(run)
            n_runs += 1
    out = ["This appendix documents read-only SentinelOne API and Singularity Data Lake queries. "
           "Each distinct query is reproduced as executed. Run numbers follow the original log order. "
           "Overlapping windows and retries can return the same event more than once.", "",
           f"Recorded runs: {n_runs}. Distinct queries: {len(groups)}.", ""]
    window = case.get("window") or {}
    if window.get("start") and window.get("end"):
        out += [f"Case collection window (UTC): {markdown(utc(window['start']))} to {markdown(utc(window['end']))}.", ""]
    for number, (query, runs) in enumerate(groups.items(), 1):
        out.extend(query_section(number, query, runs))
    return "\n".join(out).rstrip() + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--case-dir", type=Path)
    parser.add_argument("--input", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    try:
        start = args.case_dir or (args.input.resolve().parent if args.input else Path.cwd())
        root, case = load_case(start, explicit=args.case_dir is not None)
        if case is None and args.input:
            current, current_case = load_case(Path.cwd())
            if current_case is not None:
                root, case = current, current_case
        candidates = (root / "raw/pq_log.jsonl", root / "powerquery_results.jsonl", root / "raw/powerquery_results.jsonl")
        source = args.input or next((p for p in candidates if p.is_file()), None)
        if source is None:
            raise ValueError("No query log found. Use --input PATH to select a JSONL file.")
        output = args.output or root / "report/src/annex_queries.md"
        if output.resolve() == source.resolve():
            raise ValueError("The output path must differ from the query log.")
        contents = generate(source, case or {})
        output.parent.mkdir(parents=True, exist_ok=True)
        with NamedTemporaryFile(dir=output.parent, delete=False, mode="w", encoding="utf-8") as tmp:
            temp_path = Path(tmp.name)
            try:
                tmp.write(contents)
                tmp.close()
                os.replace(temp_path, output)
            finally:
                temp_path.unlink(missing_ok=True)
        print(output)
        return 0
    except (ValueError, OSError) as exc:
        print(f"Annex generation stopped: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
