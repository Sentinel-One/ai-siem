#!/usr/bin/env python3
"""Turn SDL PowerQuery monitors (the /monitors config file) into dl-spec/1 drafts.

Usage:
  dl_intake.py monitors monitors.hjson [--provider sdl-monitor]
  dl_monitors.py monitors.hjson

Input: the /monitors file as sdl_get_file returns it (HJSON: comments, bare keys, single quotes and trailing commas are
read), or a JSON list of monitors. Each monitor of type "powerquery" becomes one draft per query; collector monitors,
lookup monitors (pqLookup) and queries that write a lookup (savelookup) are skipped and reported.

The monitor query is already PowerQuery, so the draft keeps it verbatim in both `query` and `source.originalQuery`, with
its SHA-256. Everything the config states is recorded under source.monitor exactly as written: output class, label,
interval, start and end lookback, the emission threshold found after the last `| group`, and severity. Anything the
config does not state stays unknown and is listed under `unresolved`; nothing is defaulted.

Window semantics: a monitor reads [run - startTime, run - endTime]; a scheduled rule reads [run - lookback, run]. A
non-zero endTime therefore shifts the window, and the draft says so (W_WINDOW_SHIFT) rather than silently converting it.

The draft carries no fieldCheck: a monitor's field names were never checked against the tenant by this skill, so the
discovery gate (dl_intake.py probe, coverage --write) applies before any payload or proof. Offline, stdlib only.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
from typing import Any

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from dl_common import FACTS, emit, finding, scheduled_max_lookback  # noqa: E402

MONITORS_SCHEMA = "dl-monitors/1"
OUTPUT_CLASSES = ("pqAlert", "pqEvent", "pqLookup")
UNSUPPORTED_STAGES = ("join", "union", "sql", "dataset", "datasource", "savelookup")


# --------------------------------------------------------------------------- relaxed JSON (HJSON subset)

class _Relaxed:
    """Parses the JSON superset SDL config files use: // and # and /* */ comments, unquoted keys, single-quoted strings,
    trailing commas. Quoteless string values and multi-line ''' strings are not supported (reported as an error)."""

    def __init__(self, text: str):
        self.s, self.i = text, 0

    def err(self, msg: str) -> ValueError:
        line = self.s.count("\n", 0, self.i) + 1
        return ValueError(f"line {line}: {msg}")

    def ws(self) -> None:
        s = self.s
        while self.i < len(s):
            c = s[self.i]
            if c in " \t\r\n,":  # commas are separators; a trailing one is harmless
                self.i += 1
            elif s.startswith("//", self.i) or c == "#":
                nl = s.find("\n", self.i)
                self.i = len(s) if nl < 0 else nl + 1
            elif s.startswith("/*", self.i):
                end = s.find("*/", self.i + 2)
                if end < 0:
                    raise self.err("unterminated /* comment")
                self.i = end + 2
            else:
                return

    def value(self) -> Any:
        self.ws()
        if self.i >= len(self.s):
            raise self.err("unexpected end of input")
        c = self.s[self.i]
        if c == "{":
            return self.obj()
        if c == "[":
            return self.arr()
        if c in "\"'":
            if self.s.startswith("'''", self.i):
                raise self.err("multi-line ''' strings are not supported: convert the file to JSON first")
            return self.string(c)
        m = re.compile(r"-?\d+(\.\d+)?([eE][+-]?\d+)?").match(self.s, self.i)
        if m:
            self.i = m.end()
            return float(m.group()) if (m.group(1) or m.group(2)) else int(m.group())
        for word, val in (("true", True), ("false", False), ("null", None)):
            if self.s.startswith(word, self.i):
                self.i += len(word)
                return val
        raise self.err(f"unexpected {c!r}: quoteless string values are not supported")

    def string(self, q: str) -> str:
        self.i += 1
        out = []
        while self.i < len(self.s):
            c = self.s[self.i]
            if c == "\\":
                nxt = self.s[self.i + 1:self.i + 2]
                if nxt == "u":
                    out.append(chr(int(self.s[self.i + 2:self.i + 6], 16)))
                    self.i += 6
                    continue
                out.append({"n": "\n", "t": "\t", "r": "\r", "b": "\b", "f": "\f"}.get(nxt, nxt))
                self.i += 2
                continue
            if c == q:
                self.i += 1
                return "".join(out)
            out.append(c)
            self.i += 1
        raise self.err("unterminated string")

    def key(self) -> str:
        self.ws()
        c = self.s[self.i:self.i + 1]
        if c in ("\"", "'"):
            return self.string(c)
        m = re.compile(r"[A-Za-z_$][\w$.\-]*").match(self.s, self.i)
        if not m:
            raise self.err(f"expected a key, found {c!r}")
        self.i = m.end()
        return m.group()

    def obj(self) -> dict:
        self.i += 1
        out: dict = {}
        while True:
            self.ws()
            if self.s[self.i:self.i + 1] == "}":
                self.i += 1
                return out
            k = self.key()
            self.ws()
            if self.s[self.i:self.i + 1] != ":":
                raise self.err(f"expected ':' after {k!r}")
            self.i += 1
            out[k] = self.value()

    def arr(self) -> list:
        self.i += 1
        out: list = []
        while True:
            self.ws()
            if self.s[self.i:self.i + 1] == "]":
                self.i += 1
                return out
            out.append(self.value())


def parse_relaxed(text: str) -> Any:
    p = _Relaxed(text.lstrip("﻿"))
    v = p.value()
    p.ws()
    if p.i != len(p.s):
        raise p.err("trailing content after the top-level value")
    return v


# --------------------------------------------------------------------------- monitor semantics

_DUR_RE = re.compile(r"^\s*(\d+(?:\.\d+)?)\s*([a-z]*)\s*$", re.I)
_UNIT_MIN = {"": 1, "m": 1, "min": 1, "mins": 1, "minute": 1, "minutes": 1, "h": 60, "hr": 60, "hrs": 60, "hour": 60,
             "hours": 60, "d": 1440, "day": 1440, "days": 1440, "w": 10080, "week": 10080, "weeks": 10080,
             "s": 1 / 60, "sec": 1 / 60, "secs": 1 / 60, "second": 1 / 60, "seconds": 1 / 60}


def minutes(v: Any) -> float | None:
    """'20 minutes', '1h', '2 days', 15 -> minutes. None when absent or unreadable."""
    if v is None or v == "":
        return None
    if isinstance(v, (int, float)) and not isinstance(v, bool):
        return float(v)
    m = _DUR_RE.match(str(v))
    if not m or m.group(2).lower() not in _UNIT_MIN:
        return None
    return float(m.group(1)) * _UNIT_MIN[m.group(2).lower()]


def _stages(q: str) -> list[str]:
    """Pipe stages outside string literals."""
    out, cur, quote, esc = [], [], None, False
    for c in q:
        if quote:
            cur.append(c)
            if esc:
                esc = False
            elif c == "\\":
                esc = True
            elif c == quote:
                quote = None
        elif c in "\"'":
            quote = c
            cur.append(c)
        elif c == "|":
            out.append("".join(cur).strip())
            cur = []
        else:
            cur.append(c)
    out.append("".join(cur).strip())
    return out


def structure(q: str) -> dict:
    st = _stages(q)
    initial, pipes = st[0], st[1:]
    cmd = lambda s: (s.split(None, 1) or [""])[0].lower()
    groups = [i for i, s in enumerate(pipes) if cmd(s) == "group"]
    post = []
    if groups:
        post = [s for s in pipes[groups[-1] + 1:] if cmd(s) == "filter"]
    return {"initialFilter": initial, "stages": [cmd(s) for s in pipes], "hasGroup": bool(groups),
            "postAggregationFilters": post, "unsupported": sorted({cmd(s) for s in pipes if cmd(s) in UNSUPPORTED_STAGES}),
            "pipes": len(pipes)}


def severity_of(v: Any) -> tuple[str, str | None]:
    """Monitor severity -> rule severity, and how it was mapped. Owners use the numbers loosely, so every mapping is
    marked for review."""
    if v is None or v == "":
        return "", None
    if isinstance(v, (int, float)) and not isinstance(v, bool):
        n = int(v)
        sev = "Low" if n <= 2 else "Medium" if n == 3 else "High" if n <= 5 else "Critical"
        return sev, f"numeric {n}"
    w = str(v).strip().lower()
    table = {"info": "Low", "informational": "Low", "low": "Low", "warning": "Medium", "warn": "Medium",
             "medium": "Medium", "error": "High", "high": "High", "fatal": "Critical", "critical": "Critical"}
    if w in table:
        return table[w], f"word {v!r}"
    return "", f"unrecognised {v!r}"


def _label(attrs: dict) -> tuple[str | None, str | None]:
    for k in OUTPUT_CLASSES:
        if attrs.get(k) not in (None, ""):
            return k, str(attrs[k])
    return None, None


def _safe(s: str) -> str:
    return re.sub(r"[^A-Za-z0-9]+", "-", s).strip("-")[:60] or "monitor"


def monitor_list(obj: Any) -> tuple[list[dict], float | None]:
    if isinstance(obj, dict) and isinstance(obj.get("monitors"), list):
        return [m for m in obj["monitors"] if isinstance(m, dict)], minutes(obj.get("executionIntervalMinutes"))
    if isinstance(obj, list):
        return [m for m in obj if isinstance(m, dict)], None
    return [], None


def draft_for(mon: dict, qd: dict, idx: int, qn: int, nq: int, top_iv: float | None, provider: str) -> tuple[dict | None, list]:
    f: list[dict] = []
    attrs = mon.get("logAttributes") or mon.get("attrs") or {}
    attrs = attrs if isinstance(attrs, dict) else {}
    cls, label = _label(attrs)
    q = str(qd.get("query") or "")
    where = f"monitor {idx}" + (f" query {qn}" if nq > 1 else "") + (f" ({label})" if label else "")
    if not q.strip():
        f.append(finding("E_NO_QUERY", "error", f"{where}: no query text."))
        return None, f
    st = structure(q)
    if cls == "pqLookup" or "savelookup" in st["unsupported"]:
        f.append(finding("I_SKIPPED_LOOKUP", "info", f"{where}: writes a lookup table, not an alert: not a detection."))
        return None, f
    rid = (label or f"monitor-{idx}") + (f"#{qn}" if nq > 1 else "")
    unresolved: list[str] = []
    iv = minutes(qd.get("executionIntervalMinutes")) or minutes(mon.get("executionIntervalMinutes")) or top_iv
    start, end = minutes(qd.get("startTime")), minutes(qd.get("endTime")) or 0.0
    window = (start - end) if start is not None else None
    sev, sev_how = severity_of(attrs.get("severity"))
    mon_rec = {"outputClass": cls, "label": label, "intervalMinutes": iv, "startTime": qd.get("startTime"),
               "endTime": qd.get("endTime"), "windowMinutes": window, "severity": attrs.get("severity"),
               "postAggregationFilters": st["postAggregationFilters"], "stages": st["stages"]}
    for k in ("category", "dlpCategory"):
        if attrs.get(k) not in (None, ""):
            mon_rec[k] = attrs[k]
    if cls is None:
        f.append(finding("W_NO_OUTPUT_CLASS", "warning", f"{where}: logAttributes holds no pqAlert or pqEvent label: "
                         "whether this monitor alerted is unknown."))
    if iv is None:
        unresolved.append("the config states no executionIntervalMinutes: choose runIntervalMinutes (do not assume one)")
    if start is None:
        unresolved.append(f"startTime {qd.get('startTime')!r} is absent or unreadable: choose lookbackWindowMinutes")
    if end and start is None:
        unresolved.append(f"endTime {qd.get('endTime')!r} is set but startTime is not: the window cannot be read")
    elif end:
        f.append(finding("W_WINDOW_SHIFT", "warning", f"{where}: the monitor reads run-{qd.get('startTime')} to "
                         f"run-{qd.get('endTime')}; a scheduled rule's window ends at the run. Its lookback of {start:g} "
                         "minutes covers the same events and the newest ones too, which can alert sooner and on events "
                         "the monitor waited for."))
        unresolved.append(f"window shift: the monitor ends {end:g} minute{'' if end == 1 else 's'} before each run (ingest-lag allowance). Keep a "
                          f"{start:g}-minute lookback, or confirm the {window:g}-minute window is what you want")
    if window is not None and iv is not None and window < iv:
        f.append(finding("W_COVERAGE_GAP", "warning", f"{where}: window {window:g} min is shorter than the interval "
                         f"{iv:g} min: events between runs were never read by the monitor (a design risk, not a measured miss)."))
    if st["unsupported"]:
        unresolved.append(f"stages {', '.join(st['unsupported'])} are not accepted in a scheduled rule body: rewrite as a "
                          "correlation rule or an HA watchdog (dl_classify.py)")
    rtype, sched = "", None
    if st["hasGroup"] and not st["unsupported"]:
        rtype = "scheduled"
        lb = int(round(start)) if start is not None else None
        iv_i = int(round(iv)) if iv is not None else None
        sched = {"threshold": {"operator": "Greater", "value": 0}}
        if lb is not None:
            sched["lookbackWindowMinutes"] = lb
        if iv_i is not None:
            sched["runIntervalMinutes"] = iv_i
            if iv_i < FACTS["scheduled_interval_min"] or 1440 % iv_i:
                f.append(finding("W_INTERVAL", "warning", f"{where}: interval {iv_i} min does not divide a day: pick an "
                                 "accepted runIntervalMinutes."))
            elif lb is not None and lb > scheduled_max_lookback(iv_i):
                f.append(finding("W_LOOKBACK_CAP", "warning", f"{where}: lookback {lb} min is over the measured cap "
                                 f"{scheduled_max_lookback(iv_i)} for interval {iv_i}: dl_payload.py will refuse it."))
        if not st["postAggregationFilters"]:
            unresolved.append("no filter after the last | group: every group row alerts. Confirm that is the "
                              "monitor's intent, or add the emission threshold")
    elif not st["pipes"]:
        rtype = ""
        unresolved.append("no pipes: a candidate single-event rule. Run dl_classify.py; the monitor's interval and window "
                          "do not carry over to an events rule")
    else:
        unresolved.append("pipes but no | group: each matching row is an alert today. Run dl_classify.py; a scheduled "
                          "rule needs a group by an entity")
    if sev_how:
        unresolved.append(f"severity mapped from the monitor's {sev_how} to {sev or 'nothing'}: confirm it")
    else:
        unresolved.append("the monitor states no severity: choose one")
    unresolved += [
        "confirm the source and every field on THIS tenant: dl_intake.py probe, then coverage --write (the payload and "
        "proof plan refuse the draft until it passes)",
        "map 1 to 3 entities to real columns of the final group (host, user, process, IP)",
        "map ATT&CK (the monitor carries none)",
        "write positive and negative test cases (with a benign twin) before any create",
        "the config proves the monitor exists, not that it runs, emits or reaches an analyst: do not disable it until "
        "the rule is proven and the owner agrees",
    ]
    d = {"schema": "dl-spec/1", "status": "draft", "id": f"DL-MON-{_safe(rid)}",
         "title": label or f"Migrated monitor {idx}", "behaviour": "", "severity": sev, "type": rtype, "mitre": [],
         "query": q, "entities": [], "falsePositives": [], "tuning": [],
         "source": {"provider": provider, "recordId": rid, "title": f"SDL monitor {rid}",
                    "license": "tenant-owned (the tenant's own monitor)", "originalQuery": q,
                    "originalQuerySha256": hashlib.sha256(q.encode()).hexdigest(), "language": "PowerQuery",
                    "monitor": mon_rec},
         "unresolved": unresolved, "limitations": []}
    if sched:
        d["scheduled"] = sched
    return d, f


def monitors(obj: Any, provider: str = "sdl-monitor") -> dict:
    mons, top_iv = monitor_list(obj)
    drafts, f = [], []
    if not mons:
        f.append(finding("E_NO_MONITORS", "error", "No monitors found: expected {monitors: [...]} or a list."))
    for idx, mon in enumerate(mons, 1):
        mtype = str(mon.get("type") or "powerquery").lower()
        if mtype != "powerquery":
            f.append(finding("I_SKIPPED_COLLECTOR", "info", f"monitor {idx}: type {mtype!r} collects data; not a detection."))
            continue
        qs = [x for x in (mon.get("queries") or []) if isinstance(x, dict)]
        if not qs and mon.get("query"):
            qs = [mon]
        for qn, qd in enumerate(qs, 1):
            d, ff = draft_for(mon, qd, idx, qn, len(qs), top_iv, provider)
            f += ff
            if d:
                drafts.append(d)
    seen: dict[str, int] = {}
    for d in drafts:
        n = seen.get(d["id"], 0)
        seen[d["id"]] = n + 1
        if n:
            d["id"] = f"{d['id']}-dup{n + 1}"
    return {"schema": MONITORS_SCHEMA, "provider": provider, "count": len(drafts), "drafts": drafts, "findings": f,
            "ok": not any(x["severity"] == "error" for x in f) and bool(drafts)}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="dl_intake.py monitors", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("path", help="the /monitors file (HJSON or JSON), or - for stdin")
    ap.add_argument("--provider", default="sdl-monitor")
    a = ap.parse_args(argv)
    try:
        with (sys.stdin if a.path == "-" else open(a.path, encoding="utf-8-sig")) as fh:
            text = fh.read()
        obj = parse_relaxed(text)
    except (OSError, UnicodeDecodeError, ValueError) as e:
        emit({"schema": MONITORS_SCHEMA, "ok": False, "drafts": [], "findings": [finding("E_PARSE", "error", f"{a.path}: {e}")]})
        return 2
    if isinstance(obj, dict) and obj.get("status") == "notFound" and "monitors" not in obj:  # sdl_get_file found no file
        emit({"schema": MONITORS_SCHEMA, "ok": False, "drafts": [], "findings": [finding(
            "E_MONITORS_NOT_FOUND", "error", f"{a.path}: sdl_get_file found no /monitors file at scope "
            f"{obj.get('scope') or 'the default scope'}. Monitors are filed per scope: retry at the scope that owns them.")]})
        return 1
    if isinstance(obj, dict) and isinstance(obj.get("content"), str):  # an sdl_get_file envelope
        try:
            obj = parse_relaxed(obj["content"])
        except ValueError as e:
            emit({"schema": MONITORS_SCHEMA, "ok": False, "drafts": [], "findings": [finding("E_PARSE", "error", f"content: {e}")]})
            return 2
    out = monitors(obj, a.provider)
    emit(out)
    return 0 if out["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
