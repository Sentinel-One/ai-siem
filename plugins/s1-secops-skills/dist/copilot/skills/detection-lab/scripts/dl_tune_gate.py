#!/usr/bin/env python3
"""Gate a proposed tuning change before it is made: an exclusion, a lookback or schedule change, a threshold, or a
promotion (a monitor to an alerting rule, or an SDL monitor to a native rule).

Usage:
  dl_tune_gate.py check change.json [--profile p.json] [--diff d.json] [--aggregate a.json] [--evidence-dir DIR]

change.json (dl-change/1):
  {"schema": "dl-change/1", "kind": "exclusion|lookback|threshold|promotion|schedule",
   "rule": "<id>" and/or "monitor": "<id>", "before": ..., "after": ..., "rationale": "...", ...}
  exclusion: "field", "values": [...], "benignEvidence": {value: [citation, ...]},
             "removedBreakdown": {dimension: {value: rows removed}} (optional)
  lookback, schedule: lookbackMinutes and intervalMinutes, before and after, either as
             "lookbackMinutes": {"before", "after"} or "after": {"lookbackMinutes", "intervalMinutes"};
             "dedupe": "<suppression or unique key>" (optional)
  threshold: "field", "unitVerified": true or "unitCitation": "<citation>"
  promotion: "after": {"lookbackMinutes", "intervalMinutes"}, "backtest": {"events", "emissions", "days"},
             "variantScope": "<value>" or "variantEquivalence": <dl_sources.py variants output> (multi-variant sources)

--profile is dl_sources.py profile output (dl-source-profile/1). --diff is lab_bridge.mjs diff output
({gate, diff: {coverage: {requiredMissed}}}) or a bare detection-diff/1. --aggregate is an aggregate comparison
({verdict, totals, removedKeys}): counts per group, which cannot show which events a change keeps.

Gates (each check is ok, withheld or blocked, with the figure that decided it):
  exclusion   every excluded value has a benign citation (alert verdict id, query id, analyst disposition), else
              WITHHELD; a removedBreakdown removing several values of another dimension is WITHHELD as broad; a diff
              that loses a required positive is BLOCKED; with no diff and no aggregate, coverage is WITHHELD
  lookback    needs measured latency (else WITHHELD); the new lookback must be at least latency p95 (max when p95 is
  schedule    missing) plus the interval, else BLOCKED. Overlap is reported: with lookback over interval, one event
              is read by up to ceil(lookback / interval) runs, so expect that many emissions without dedupe
  promotion   attribution ok, latency measured and window >= p95 + interval, variants proven equivalent or the rule
              scoped to one, and a backtest with emissions; zero emissions over thousands of events is WITHHELD
  threshold   the field's unit is verified (unitVerified or unitCitation), else WITHHELD

Verdict precedence BLOCKED > WITHHELD > ALLOWED. Output dl-tune-gate/1 {verdict, checks, notes, priorEvidence?}.
Exit 0 ALLOWED, 3 BLOCKED, 4 WITHHELD, 2 bad input. With --evidence-dir, prior records for the same rule or monitor
are listed with their age; stale ones are flagged, and a benign citation naming a stale or superseded record does not
count. Offline, stdlib only.
"""
from __future__ import annotations

import argparse
import math
import os
import sys
from typing import Any

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import dl_evidence  # noqa: E402
from dl_common import emit, load_json  # noqa: E402

CHANGE_SCHEMA = "dl-change/1"
SCHEMA = "dl-tune-gate/1"
KINDS = ("exclusion", "lookback", "threshold", "promotion", "schedule")
EXIT = {"ALLOWED": 0, "BLOCKED": 3, "WITHHELD": 4}
ZERO_EMISSION_EVENTS = 1000     # zero emissions over at least this many source events withholds a promotion
OK, WITHHELD, BLOCKED = "ok", "withheld", "blocked"


def _num(v):
    """A finite, non-negative number, or None (bools, strings that are not numbers, NaN, inf, negatives)."""
    if v is None or isinstance(v, bool):
        return None
    try:
        x = float(v)
    except (TypeError, ValueError):
        return None
    return x if math.isfinite(x) and x >= 0 else None


def _g(x: float) -> str:
    return f"{x:,.0f}" if float(x).is_integer() else f"{x:,.1f}"


def check(name: str, status: str, reason: str, **figures) -> dict:
    out = {"name": name, "status": status, "reason": reason}
    if figures:
        out["figures"] = figures
    return out


def _ba(ch: dict, key: str, which: str) -> Any:
    """A before/after value written as {key: {before, after}} or {before|after: {key}}."""
    v = ch.get(key)
    if isinstance(v, dict) and which in v:
        return v[which]
    side = ch.get(which)
    if isinstance(side, dict) and key in side:
        return side[key]
    return None


def _minutes(v: Any, what: str, positive: bool = True) -> float | None:
    if v is None:
        return None
    x = _num(v)
    if x is None or (positive and x <= 0):
        raise ValueError(f"{what} must be a number of minutes greater than 0, got {v!r}")
    return x


def _citations(v: Any) -> list[str]:
    if isinstance(v, (str, dict)):
        v = [v]
    if not isinstance(v, list):
        return []
    out = []
    for c in v:
        if isinstance(c, dict):
            c = c.get("id") or c.get("citation")
        if isinstance(c, str) and c.strip():
            out.append(c.strip())
    return out


# --------------------------------------------------------------------------- latency and window

def latency_of(profile: Any) -> dict | None:
    lat = profile.get("latency") if isinstance(profile, dict) else None
    if not isinstance(lat, dict):
        return None
    p95, mx = _num(lat.get("p95Minutes")), _num(lat.get("maxMinutes"))
    if p95 is not None:
        bound, basis = p95, "p95"
    elif mx is not None:
        bound, basis = mx, "max"
    else:
        return None
    return {"bound": bound, "basis": basis, "p50": _num(lat.get("p50Minutes")), "samples": _num(lat.get("samples"))}


def window_checks(lookback: float | None, interval: float | None, profile: Any, dedupe: Any, name: str) -> tuple[list, list]:
    """The latency check and the overlap report for a lookback on an interval."""
    checks, notes = [], []
    if lookback is None or interval is None:
        checks.append(check(name, WITHHELD, "window not stated: give the lookback and interval in minutes"))
        return checks, notes
    lat = latency_of(profile)
    if lat is None:
        checks.append(check(name, WITHHELD, "ingestion latency not measured: profile the source "
                            "(dl_sources.py profile-queries with an event-time and a receive-time field) before "
                            "sizing a window", lookbackMinutes=lookback, intervalMinutes=interval))
    else:
        need = lat["bound"] + interval
        extra = f", p50 {_g(lat['p50'])} min" if lat["p50"] is not None else ""
        extra += f", {_g(lat['samples'])} samples" if lat["samples"] is not None else ""
        figs = dict(lookbackMinutes=lookback, intervalMinutes=interval, latencyMinutes=lat["bound"],
                    latencyBasis=lat["basis"], requiredMinutes=need)
        if lookback < need:
            checks.append(check(name, BLOCKED, f"lookback {_g(lookback)} min is under ingestion latency {lat['basis']} "
                                f"{_g(lat['bound'])} min + interval {_g(interval)} min = {_g(need)} min{extra}: late "
                                f"events would never be read; keep the lookback at {_g(need)} min or more and dedupe "
                                "repeats instead", **figs))
        else:
            checks.append(check(name, OK, f"lookback {_g(lookback)} min covers ingestion latency {lat['basis']} "
                                f"{_g(lat['bound'])} min + interval {_g(interval)} min = {_g(need)} min{extra}", **figs))
        if lat["basis"] == "max":
            notes.append("latency p95 not measured: the maximum was used as the bound")
    runs = math.ceil(lookback / interval) if lookback > interval else 1
    if runs > 1:
        why = (f"dedupe declared: {dedupe}" if dedupe else
               "add suppression or a unique key per event rather than shrinking the lookback below latency")
        checks.append(check("overlap", OK, f"each event is read by up to {runs} runs (lookback {_g(lookback)} min / "
                            f"interval {_g(interval)} min): expect up to {runs} emissions per event without dedupe; "
                            f"{why}", expectedMaxEmissionsPerEvent=runs))
        if not dedupe:
            notes.append(f"up to {runs} emissions per event: dedupe (suppression or a unique key), never a shorter lookback")
    return checks, notes


# --------------------------------------------------------------------------- per-kind gates

BENIGN_KINDS = ("disposition", "finding", "proof")


def _evidence_status(store_recs: dict, cite: str, ch: dict | None = None) -> str | None:
    """None when the citation is not a store record id (an alert id, a query id); else the record's status, or
    'not benign evidence' for a record of another kind or about another rule or monitor."""
    rec = store_recs.get(cite)
    if not rec:
        return None
    if rec.get("status") != "current":
        return rec["status"]
    if rec.get("kind") not in BENIGN_KINDS:
        return f"a {rec.get('kind')} record, not benign evidence"
    subj = rec.get("subject") or {}
    want = {k: str(ch[k]) for k in ("rule", "monitor") if ch and ch.get(k)}
    if want and not any(str(subj.get(k)) == v for k, v in want.items()):
        return "about another rule or monitor"
    return "current"


def gate_exclusion(ch: dict, diff: Any, aggregate: Any, store_recs: dict) -> tuple[list, list]:
    checks, notes = [], []
    field, values = ch.get("field"), ch.get("values")
    if not isinstance(field, str) or not field:
        raise ValueError("an exclusion names its field")
    if not isinstance(values, list) or not values:
        raise ValueError("an exclusion lists the values it removes")
    ev = ch.get("benignEvidence") if isinstance(ch.get("benignEvidence"), dict) else {}
    unverified, stale_refs = [], []
    for v in values:
        cites = _citations(ev.get(str(v), ev.get(v) if isinstance(v, str) else None))
        st = {c: _evidence_status(store_recs, c, ch) for c in cites}
        good = [c for c in cites if st[c] in (None, "current")]
        bad = [c for c in cites if st[c] not in (None, "current")]
        stale_refs += [f"{v} ({c}, {st[c]})" for c in bad]
        if not good:
            unverified.append(str(v))
    if unverified:
        reason = f"not verified benign: {', '.join(unverified)}"
        if stale_refs:
            reason += f"; these citations do not count: {', '.join(stale_refs)}"
        checks.append(check("benignEvidence", WITHHELD, reason + " (cite an alert verdict, a query id or an analyst "
                            "disposition for each value)", unverified=unverified))
    else:
        checks.append(check("benignEvidence", OK, f"each of {len(values)} excluded value(s) has a benign citation"))
    bd = ch.get("removedBreakdown")
    if isinstance(bd, dict) and bd:
        broad = []
        for dim, counts in bd.items():
            if dim == field or not isinstance(counts, dict):
                continue
            hit = sorted(((str(k), _num(c)) for k, c in counts.items() if (_num(c) or 0) > 0), key=lambda x: -x[1])
            if len(hit) > 1:
                broad.append(f"{dim} values {', '.join(f'{k} ({_g(c)})' for k, c in hit)}")
        if broad:
            checks.append(check("scope", WITHHELD, f"broad exclusion: removes {'; '.join(broad)}; scope it to the benign "
                                "variant"))
        else:
            checks.append(check("scope", OK, "the removed rows fall in one value of each other dimension measured"))
    else:
        notes.append("removedBreakdown not given: whether the exclusion removes other activity (client types, event "
                     "subtypes) is unmeasured")
    checks.append(_coverage(diff, aggregate, notes))
    return checks, notes


def _coverage(diff: Any, aggregate: Any, notes: list) -> dict:
    if diff is not None:
        if not isinstance(diff, dict):
            return check("coverage", WITHHELD, "the --diff file is not a Detection Diff result")
        d = diff.get("diff") if isinstance(diff.get("diff"), dict) else diff
        cov = d.get("coverage") if isinstance(d.get("coverage"), dict) else None
        missed = cov.get("requiredMissed") if cov else None
        gate = diff.get("gate") if isinstance(diff.get("gate"), dict) else {}
        verdict = gate.get("verdict")
        if isinstance(missed, list) and missed:
            shown = ", ".join(str(x) for x in missed[:10]) + (" ..." if len(missed) > 10 else "")
            return check("coverage", BLOCKED, f"the change loses {len(missed)} required positive(s): {shown}",
                         requiredMissed=len(missed))
        if verdict == "BLOCK":
            return check("coverage", BLOCKED, "the Detection Diff gate blocked the change: "
                         + "; ".join(gate.get("reasons") or []))
        if verdict in ("WITHHELD", "REFUSED"):
            return check("coverage", WITHHELD, "the Detection Diff verdict is withheld: "
                         + ("; ".join(gate.get("reasons") or []) or f"status {d.get('status')}"))
        if not isinstance(missed, list) or d.get("status") != "complete" or verdict not in (None, "PASS"):
            return check("coverage", WITHHELD, "the --diff file does not show coverage: it needs a complete Detection "
                         "Diff (status complete, coverage.requiredMissed) from lab_bridge.mjs diff")
        benign = (d.get("noise") or {}).get("benignRemoved")
        n = len(benign) if isinstance(benign, list) else _num(benign)
        return check("coverage", OK, "no required positive lost" + (f"; {_g(n)} labeled benign row(s) removed"
                                                                     if n is not None else ""))
    if aggregate is not None:
        if not isinstance(aggregate, dict):
            return check("coverage", WITHHELD, "the --aggregate file is not an aggregate comparison")
        notes.append("coverage is aggregate-only: counts per group cannot show which events the change keeps; run "
                     "lab_bridge.mjs diff on labeled rows before claiming no loss")
        av = aggregate.get("verdict")
        reasons = "; ".join(str(r) for r in (aggregate.get("reasons") or []))
        if av == "BLOCK":
            return check("coverage", BLOCKED, "the aggregate comparison blocked the change: " + (reasons or "a "
                         "protected group dropped to 0"))
        if av != "AGGREGATE_ONLY":
            return check("coverage", WITHHELD, f"the aggregate comparison is {av or 'unrecognised'}: "
                         + (reasons or "no protected groups were checked"))
        removed = aggregate.get("removedKeys")
        extra = f"; {len(removed)} group key(s) removed" if isinstance(removed, list) else ""
        return check("coverage", OK, f"aggregate-only: protected groups kept their counts{extra}; no event-level "
                     "coverage")
    return check("coverage", WITHHELD, "coverage not measured: no Detection Diff and no aggregate comparison; a removed "
                 "row is not proven noise and fewer matches is not a better detection")


def gate_window(ch: dict, profile: Any) -> tuple[list, list]:
    kind = ch["kind"]
    lb_b = _minutes(_ba(ch, "lookbackMinutes", "before"), "lookbackMinutes before")
    lb_a = _minutes(_ba(ch, "lookbackMinutes", "after"), "lookbackMinutes after")
    iv_b = _minutes(_ba(ch, "intervalMinutes", "before"), "intervalMinutes before")
    iv_a = _minutes(_ba(ch, "intervalMinutes", "after"), "intervalMinutes after")
    if kind == "lookback" and lb_a is None:
        raise ValueError("a lookback change states the new lookbackMinutes (after)")
    if kind == "schedule" and iv_a is None:
        raise ValueError("a schedule change states the new intervalMinutes (after)")
    lookback = lb_a if lb_a is not None else lb_b
    interval = iv_a if iv_a is not None else iv_b
    if lookback is None or interval is None:
        raise ValueError("state both lookbackMinutes and intervalMinutes (before, after, or both)")
    checks, notes = window_checks(lookback, interval, profile, ch.get("dedupe"), "latency")
    if lb_b is not None and lb_a is not None and lb_a < lb_b:
        notes.append(f"the lookback shrinks from {_g(lb_b)} to {_g(lb_a)} min: duplicates are fixed by dedupe, "
                     "not by reading less")
    return checks, notes


def gate_threshold(ch: dict) -> tuple[list, list]:
    field = ch.get("field") or "the field"
    cite = ch.get("unitCitation")
    if ch.get("unitVerified") is True:
        return [check("unit", OK, f"the unit of {field} is recorded as verified")], []
    if isinstance(cite, str) and cite.strip():
        return [check("unit", OK, f"the unit of {field} is cited: {cite.strip()}")], []
    return [check("unit", WITHHELD, f"the unit of {field} is not verified: record it (unitVerified, unitCitation) "
                  "from vendor documentation, a controlled event or the source owner")], []


def gate_promotion(ch: dict, profile: Any) -> tuple[list, list]:
    checks, notes = [], []
    if not isinstance(profile, dict):
        checks.append(check("attribution", WITHHELD, "source not profiled: run dl_sources.py profile before promotion"))
    else:
        at = profile.get("attribution")
        if not isinstance(at, dict) or at.get("populated") is None:
            checks.append(check("attribution", WITHHELD, "attribution not measured: profile with --attribution"))
        elif at.get("ok") is True:
            checks.append(check("attribution", OK, f"attribution {at.get('display')}"))
        else:
            checks.append(check("attribution", WITHHELD, f"attribution {at.get('display')} is under "
                                f"{_g(_num(at.get('minPct')) or 0)}%: alerts would not say who acted",
                                sharePct=at.get("sharePct")))
    lb = _ba(ch, "lookbackMinutes", "after")
    lb = lb if lb is not None else _ba(ch, "lookbackMinutes", "before")
    iv = _ba(ch, "intervalMinutes", "after")
    iv = iv if iv is not None else _ba(ch, "intervalMinutes", "before")
    wc, wn = window_checks(_minutes(lb, "lookbackMinutes"), _minutes(iv, "intervalMinutes"), profile, ch.get("dedupe"),
                           "latency")
    checks += wc
    notes += wn
    vs = [v for v in (profile.get("variants") or [] if isinstance(profile, dict) else [])
          if isinstance(v, dict) and (_num(v.get("events")) or 0) > 0]
    if len(vs) > 1:
        scope = ch.get("variantScope")
        eqv = ch.get("variantEquivalence") if isinstance(ch.get("variantEquivalence"), dict) else {}
        names = ", ".join(str(v.get("value")) for v in vs[:5])
        if scope is not None and any(str(v.get("value")) == str(scope) for v in vs):
            checks.append(check("variants", OK, f"scoped to variant {scope} of {len(vs)} ({names})"))
        elif eqv.get("equivalent") is True and eqv.get("provenBy"):
            checks.append(check("variants", OK, f"{len(vs)} variants proven equivalent: {eqv.get('provenBy')}"))
        else:
            why = f"variant {scope} is not among them; " if scope is not None else ""
            checks.append(check("variants", WITHHELD, f"{len(vs)} variants ({names}): {why}not proven equivalent; scope "
                                "the rule to one variant or prove equivalence (dl_sources.py variants --proven-by)"))
    elif not isinstance(profile, dict) or not profile.get("variants"):
        notes.append("variants not measured: profile with --discriminator if the source has event subtypes")
    bt = ch.get("backtest")
    if not isinstance(bt, dict):
        checks.append(check("backtest", WITHHELD, "no backtest: record backtest {events, emissions, days} before promotion"))
    else:
        ev, em, days = _num(bt.get("events")), _num(bt.get("emissions")), _num(bt.get("days"))
        if ev is None or em is None:
            checks.append(check("backtest", WITHHELD, "backtest lacks events or emissions"))
        elif em == 0 and ev >= ZERO_EMISSION_EVENTS:
            checks.append(check("backtest", WITHHELD, "zero emissions: check variant and latency before promotion "
                                f"(0 over {_g(ev)} source events" + (f" in {_g(days)} days)" if days else ")"),
                                events=ev, emissions=em))
        else:
            if em == 0:
                notes.append("zero emissions on a small source: the alert proof (prove-it-fires) must show it fires")
            checks.append(check("backtest", OK, f"{_g(em)} emissions over {_g(ev)} source events"
                                + (f" in {_g(days)} days" if days else ""), events=ev, emissions=em))
    return checks, notes


# --------------------------------------------------------------------------- driver

def _prior(store: str, ch: dict, now=None) -> tuple[list, list, dict]:
    notes, seen, prior = [], {}, []
    if not os.path.isdir(dl_evidence.records_dir(store)):
        notes.append(f"no evidence store at {os.path.abspath(store)}")
        return prior, notes, {}
    all_recs = dl_evidence.load_records(store)
    now = now or dl_evidence.utcnow()
    by_id = {r["id"]: dl_evidence.annotate(r, all_recs, now) for r in all_recs}
    for key in ("rule", "monitor"):
        if ch.get(key):
            res = dl_evidence.find(store, subject={key: str(ch[key])}, include_stale=True, now=now)
            for r in res["results"]:
                seen.setdefault(r["id"], r)
    for r in sorted(seen.values(), key=lambda x: x.get("createdAt") or "", reverse=True):
        prior.append({k: r.get(k) for k in ("id", "kind", "title", "createdAt", "ageDays", "validDays", "status",
                                             "citation")})
        if r["status"] != "current":
            notes.append(f"{r['status']} {r['kind']} {r['id']} (age {r['ageDays']} days, valid {r['validDays']}): "
                         "not a current decision; re-verify before relying on it")
    if any(p["status"] == "current" for p in prior):
        notes.append("current evidence exists for this subject: review it before redoing the work")
    return prior, notes, by_id


def gate(ch: Any, profile: Any = None, diff: Any = None, aggregate: Any = None, evidence_dir: str | None = None,
         now=None) -> dict:
    if not isinstance(ch, dict):
        raise ValueError("change must be a JSON object")
    if ch.get("schema") not in (None, CHANGE_SCHEMA):
        raise ValueError(f"change schema {ch.get('schema')!r} is not {CHANGE_SCHEMA}")
    kind = ch.get("kind")
    if kind not in KINDS:
        raise ValueError(f"change kind {kind!r}: use {', '.join(KINDS)}")
    if not ch.get("rule") and not ch.get("monitor"):
        raise ValueError("the change names the rule or monitor it applies to (rule, monitor)")
    if profile is not None and not isinstance(profile, dict):
        raise ValueError("--profile must be a JSON object (dl_sources.py profile output)")
    notes: list[str] = []
    prior, by_id = None, {}
    if evidence_dir:
        prior, pn, by_id = _prior(evidence_dir, ch, now)
        notes += pn
    if kind == "exclusion":
        checks, n = gate_exclusion(ch, diff, aggregate, by_id)
    elif kind in ("lookback", "schedule"):
        checks, n = gate_window(ch, profile)
    elif kind == "threshold":
        checks, n = gate_threshold(ch)
    else:
        checks, n = gate_promotion(ch, profile)
    notes += n
    if not (isinstance(ch.get("rationale"), str) and ch["rationale"].strip()):
        notes.append("no rationale: name the observed noise driver or the measured reason for the change")
    if isinstance(profile, dict) and profile.get("measuredAt"):
        try:
            age = ((now or dl_evidence.utcnow()) - dl_evidence.parse_time(profile["measuredAt"])).total_seconds() / 86400
            if age > dl_evidence.VALID_DAYS["profile"]:
                notes.append(f"the profile is {age:.0f} days old (valid {dl_evidence.VALID_DAYS['profile']}): "
                             "remeasure before relying on it")
        except ValueError:
            notes.append("the profile's measuredAt is not a timestamp: its age is unknown")
    st = {c["status"] for c in checks}
    verdict = "BLOCKED" if BLOCKED in st else "WITHHELD" if WITHHELD in st else "ALLOWED"
    out = {"schema": SCHEMA, "kind": kind, "subject": {k: ch[k] for k in ("rule", "monitor") if ch.get(k)},
           "verdict": verdict, "checks": checks, "notes": notes}
    over = next((c["figures"]["expectedMaxEmissionsPerEvent"] for c in checks if c["name"] == "overlap"), None)
    if over:
        out["expectedMaxEmissionsPerEvent"] = over
    if prior is not None:
        out["priorEvidence"] = prior
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("check")
    c.add_argument("change")
    c.add_argument("--profile")
    c.add_argument("--diff")
    c.add_argument("--aggregate")
    c.add_argument("--evidence-dir")
    c.add_argument("--now", help=argparse.SUPPRESS)
    args = ap.parse_args(argv)
    try:
        r = gate(load_json(args.change), load_json(args.profile) if args.profile else None,
                 load_json(args.diff) if args.diff else None, load_json(args.aggregate) if args.aggregate else None,
                 args.evidence_dir, dl_evidence.parse_time(args.now) if args.now else None)
    except (ValueError, OSError) as e:
        print(str(e), file=sys.stderr)
        return 2
    emit(r)
    return EXIT[r["verdict"]]


if __name__ == "__main__":
    sys.exit(main())
