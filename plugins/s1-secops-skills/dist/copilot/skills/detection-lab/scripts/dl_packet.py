#!/usr/bin/env python3
"""Render the review packet for a detection: design card, evidence ledger,
five-way volume, readiness and certification.

Usage: dl_packet.py spec.json [--score score.json] [--evidence evidence.json]
                   [--ledger ledger.json] [--backtest backtest.json] [--md out.md]

ledger.json (optional) records stages the agent ran outside these scripts:
  {"L1": {"status": "EXECUTED", "citation": "GET cloud-detection/rules isLegacy=false: 0 matches scored >= 0.75"},
   "L2": {"status": "EXECUTED", "citation": "powerquery_run <queryId>: coverage 100% on 4 fields"}, ...}
backtest.json (optional): {"days": n, "historicalMatches": n, "projectedNotificationsPerDay": x,
                           "reviewableCases": n, "sourceEvents": n, "citation": "<queryId>"}

Rules the renderer enforces, not just displays:
  * a stage is EXECUTED only with a citation, otherwise it is shown as PENDING;
  * the five volume figures are never merged; a missing one reads
    "Unknown: missing <what>";
  * CERTIFIED needs a PROVEN proof score, a UAM alert id, a lint pass and a
    valid payload. Anything less is NOT CERTIFIED with the reason;
  * caveats sit next to the certification: licence not stated, backtest source
    events under 100 (noise unmeasured), the spec's limitations, simulated
    evidence, untested on real data;
  * the query reads UNTESTED unless a query id or an alert id backs it;
  * L0 cites the source record (provider, record id, link) when the spec has one,
    and L10 is EXECUTED only when the packet certifies;
  * placement (dl_placement.py) reads the backtest against the alert budget. A
    rule placed anywhere but ALERT gets a caveat with the recommended home (an
    UNMEASURED one has the noise caveat already), and readiness is AUTO only for
    an ALERT placement: a measured backtest within the budget.
"""
from __future__ import annotations

import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from dl_classify import classify  # noqa: E402
from dl_common import emit, field_gate, load_json  # noqa: E402
from dl_lint import lint_spec  # noqa: E402
from dl_mitre import validate  # noqa: E402
from dl_payload import build  # noqa: E402
from dl_placement import advise  # noqa: E402

STAGES = [("L0", "Intake and normalise"), ("L1", "Coverage check"), ("L2", "Telemetry readiness"), ("L3", "Detection design"),
          ("L4", "Rule-type decision"), ("L5", "Lint and build payload"), ("L6", "Backtest"), ("L7", "Tune with Detection Diff"),
          ("L8", "Query proof"), ("L9", "Alert proof"), ("L10", "Review and certify"), ("L11", "Deploy (confirmed)"), ("L12", "Learn")]
VALID = ("EXECUTED", "PENDING", "NOT_AVAILABLE", "SKIPPED")
NOISE_MIN_SOURCE_EVENTS = 100   # below this many source events in the backtest window the noise is unmeasured


def attribution(spec: dict) -> dict | None:
    """Who wrote the source detection and on what terms, from spec.source (dl_intake)."""
    src = spec.get("source") or {}
    if not src.get("provider") and not src.get("url") and not src.get("author"):
        return None
    rev = src.get("revisionId") or src.get("recordVersion") or src.get("modified")
    return {"provider": src.get("provider"), "recordId": src.get("recordId"), "title": src.get("title"),
            "author": src.get("author") or "not stated", "link": src.get("url") or "not stated",
            "licence": src.get("license") or src.get("licence") or "not stated", "language": src.get("language") or "not stated",
            "revision": str(rev) if rev else "not stated"}


def spec_query(spec: dict) -> str | None:
    """The rule body as reviewed: the query, each correlation sub-query, or the First Seen query."""
    subs = (spec.get("correlation") or {}).get("subQueries") or []
    if subs:
        return "\n".join(f"# sub-query {i + 1}\n{q.get('query', '')}" for i, q in enumerate(subs))
    return spec.get("query") or (spec.get("firstSeen") or {}).get("query") or None


def query_backing(score, evidence, backtest) -> list[str]:
    """Query ids and alert ids that show the query ran: without one the query is UNTESTED."""
    ev, bt = evidence or {}, backtest or {}
    out = [f"alert {a}" for a in (score or {}).get("alertIds") or [] if a]
    ids = [ev.get("queryId"), (ev.get("queryProof") or {}).get("queryId"), bt.get("queryId"), bt.get("citation")]
    ids += list(ev.get("queryIds") or [])
    out += [f"query {q}" for q in ids if q]
    return list(dict.fromkeys(out))


def proof_scope(score, evidence) -> str | None:
    """Where the proof ran: 'site <id> (account <id>)' or 'account <id>', from the score or the evidence scope."""
    sc = (score or {}).get("scope") or (evidence or {}).get("scope") or {}
    if not isinstance(sc, dict):
        return None
    acc, site = sc.get("accountId"), sc.get("siteId")
    if site:
        return f"site {site}" + (f" (account {acc})" if acc else "")
    return f"account {acc}" if acc else None


def caveats(spec, score, backtest, evidence) -> list[str]:
    out = []
    att = attribution(spec)
    if att and att["licence"] == "not stated":
        out.append("licence not stated by the source: confirm reuse terms before sharing the rule outside the team")
    if backtest is None:
        out.append("no backtest: noise unmeasured")
    elif backtest.get("sourceEvents") is None:
        out.append(f"backtest source event count not recorded: below {NOISE_MIN_SOURCE_EVENTS} source events the noise is unmeasured")
    elif int(backtest["sourceEvents"]) < NOISE_MIN_SOURCE_EVENTS:
        out.append(f"backtest saw {backtest['sourceEvents']} source events (under {NOISE_MIN_SOURCE_EVENTS}): noise unmeasured")
    out += [f"limitation: {x}" for x in spec.get("limitations") or []]
    kind = (score or {}).get("evidenceKind") or (evidence or {}).get("evidenceKind")
    if score and kind in (None, "simulated"):
        out.append("evidence kind simulated: the proof ran on seeded events, not on a real attack")
    if spec.get("untestedOnRealData"):
        out.append("UNTESTED-ON-REAL-DATA: no source on this tenant carries the rule's fields; the proof seeded the vendor's "
                   "field shape into the rule's dataSource name")
    return out


def packet(spec, score=None, evidence=None, ledger=None, backtest=None) -> dict:
    ledger = dict(ledger or {})
    cls = classify(spec)
    lint = lint_spec(spec, cls["type"])
    lint_err = [f for f in lint if f["severity"] == "error"]
    mit = validate(spec)
    pay = build(spec, account="<accountId>", site=None, rtype=cls["type"])
    att = attribution(spec)
    l0 = f"spec {spec.get('id')}: behaviour statement present"
    if att:
        l0 += "; source " + ", ".join(x for x in (att["provider"], f"record {att['recordId']}" if att["recordId"] else None,
                                                  att["link"] if att["link"] != "not stated" else None) if x)
    auto = {
        "L0": ("EXECUTED", l0) if spec.get("behaviour") else ("PENDING", ""),
        "L3": ("EXECUTED", f"dl_lint: {len(lint_err)} design errors; dl_mitre checked={mit['checked']}") if not lint_err else ("PENDING", ""),
        "L4": ("EXECUTED", f"dl_classify rule {cls['rule']}: {cls['type']}"),
        "L5": ("EXECUTED", f"dl_lint 0 errors; dl_payload ok for {cls['type']}") if (not lint_err and pay["ok"]) else ("PENDING", ""),
        "L7": ("SKIPPED", "not a tuning request") if not spec.get("tuningCase") else ("PENDING", ""),
    }
    gate = field_gate(spec)
    fc = spec.get("fieldCheck") or {}
    if gate["ok"]:
        pop = fc.get("population") or {}
        totals = ", ".join(f"{k} {v.get('__total__')} events" for k, v in pop.items() if isinstance(v, dict))
        auto["L2"] = ("EXECUTED", f"fields discovered from {(fc.get('provenance') or {}).get('origin')} on {fc.get('checkedAt')}: "
                                  f"{len(fc.get('fieldsUsed') or [])} fields present and populated" + (f" ({totals})" if totals else ""))
    if evidence and evidence.get("queryProof"):
        qp = evidence["queryProof"]
        auto["L8"] = ("EXECUTED", f"run {evidence.get('tag')}: positive {qp.get('positiveRows')}, negative {qp.get('negativeRows')}")
    if score and score.get("alertIds"):
        auto["L9"] = ("EXECUTED", f"run {score.get('tag')}: UAM alert(s) {', '.join(str(a) for a in score['alertIds'][:3])}; verdict {score.get('verdict')}")
    if backtest and backtest.get("citation"):
        auto["L6"] = ("EXECUTED", f"{backtest.get('days')} day backtest, {backtest['citation']}")
    reasons = []
    if not gate["ok"]:
        reasons.append(f"field check {gate['status']}: field names not discovered on the tenant")
    if lint_err:
        reasons.append(f"{len(lint_err)} lint error(s)")
    if not pay["ok"]:
        reasons.append("payload invalid: " + "; ".join(pay["errors"]))
    if not score:
        reasons.append("no alert proof")
    elif score.get("verdict") != "PROVEN":
        reasons.append(f"proof verdict {score.get('verdict')} (unknown: {score.get('unknown')}, failed: {score.get('failed')})")
    elif not score.get("alertIds"):
        reasons.append("no UAM alert id")
    cert = "CERTIFIED" if not reasons else "NOT CERTIFIED"
    if cert == "CERTIFIED":
        auto["L10"] = ("EXECUTED", f"certified: verdict {score.get('verdict')}, UAM alert {score['alertIds'][0]}, lint 0 errors, payload ok")
    rows = []
    problems = []
    for sid, name in STAGES:
        st, cit = auto.get(sid, ("PENDING", ""))
        if sid in ledger:
            st = str(ledger[sid].get("status", "PENDING")).upper()
            cit = str(ledger[sid].get("citation") or ledger[sid].get("reason") or "")
        if st not in VALID:
            problems.append(f"{sid}: status {st!r} is not one of {VALID}")
            st = "PENDING"
        if st in ("EXECUTED", "SKIPPED") and not cit.strip():
            problems.append(f"{sid}: {st} without a citation or reason, shown as PENDING")
            st = "PENDING"
        rows.append({"stage": sid, "name": name, "status": st, "citation": cit})

    def vol(v, missing):
        return v if v is not None else f"Unknown: missing {missing}"
    qp = (evidence or {}).get("queryProof") or {}
    volume = {
        "syntheticReplayMatches": vol(qp.get("positiveRows"), "query proof"),
        "historicalTenantMatches": vol((backtest or {}).get("historicalMatches"), "backtest"),
        "projectedNotificationsPerDay": vol((backtest or {}).get("projectedNotificationsPerDay"), "backtest bucketed to the rule cadence"),
        "reviewableCases": vol((backtest or {}).get("reviewableCases"), "case grouping on the backtest"),
        "observedTestAlerts": vol(len(score["alertIds"]) if score else None, "alert proof"),
    }
    backing = query_backing(score, evidence, backtest)
    place = advise(spec, backtest)
    cav = caveats(spec, score, backtest, evidence)
    if place["tier"] not in ("ALERT", "UNMEASURED"):
        cav.append(f"placement {place['tier']}: {place['reason']}; recommended home: "
                   + ", ".join(h["home"] for h in place["homes"]))
    placed = place["tier"] == "ALERT"
    readiness = "AUTO" if cert == "CERTIFIED" and not cls.get("override") and placed else "ASSISTED" if pay["ok"] and not lint_err else "MANUAL"
    return {"schema": "detection-lab-packet/1", "id": spec.get("id"), "title": spec.get("title"), "type": cls["type"],
            "typeReason": cls["reason"], "override": cls.get("override"), "mitre": spec.get("mitre"), "mitreCheck": mit,
            "entities": spec.get("entities"), "falsePositives": spec.get("falsePositives"), "tuning": spec.get("tuning"),
            "lint": lint, "payloadErrors": pay["errors"], "payloadWarnings": pay["warnings"],
            "ledger": rows, "ledgerProblems": problems, "volume": volume,
            "proof": score, "proofScope": proof_scope(score, evidence), "certification": cert, "certificationReasons": reasons, "readiness": readiness,
            "caveats": cav, "attribution": att, "placement": place,
            "limitations": list(spec.get("limitations") or []), "unresolved": list(spec.get("unresolved") or []),
            "query": spec_query(spec), "queryStatus": ("TESTED: " + ", ".join(backing[:3])) if backing else
            "UNTESTED: no query id or alert id backs it",
            "realData": "UNTESTED-ON-REAL-DATA" if spec.get("untestedOnRealData") else None,
            "personaReview": "PENDING: CISO, application owner, principal SOC analyst, SOC leader (references/persona-review.md)"}


def to_md(p: dict) -> str:
    L = [f"# {p['id']}: {p['title']}", "", f"**Certification: {p['certification']}**" + (f" ({'; '.join(p['certificationReasons'])})" if p["certificationReasons"] else ""),
         f"Readiness: {p['readiness']}"]
    if p.get("proof"):
        L.append(f"Proof scope: {p.get('proofScope') or 'not recorded (evidence.scope)'}")
    if p.get("caveats"):
        L += ["", "Caveats:"] + [f"- {c}" for c in p["caveats"]]
    L += ["", "## Design", f"- Rule type: `{p['type']}`. {p['typeReason']}"]
    if p.get("override"):
        L.append(f"- Override: classifier said `{p['override']['classifier']}`, spec forces `{p['override']['requested']}`.")
    L.append("- ATT&CK: " + ", ".join(f"{m['technique']} ({m['tactic']})" for m in p["mitre"] or []) + f" (checked: {p['mitreCheck']['checked']})")
    L.append("- Entities: " + ", ".join(f"`{e['column']}` ({e.get('role', '?')})" for e in p["entities"] or []))
    L += ["- False positives:"] + [f"  - {x}" for x in p["falsePositives"] or []]
    L += ["- Tuning:"] + [f"  - {x}" for x in p["tuning"] or []]
    if p.get("query"):
        L += ["", f"Query ({p['queryStatus']}):", "", "```", p["query"], "```"]
    att = p.get("attribution")
    if att:
        L += ["", "## Attribution", "", f"- Title: {att['title'] or 'not stated'}", f"- Author: {att['author']}",
              f"- Link: {att['link']}", f"- Licence: {att['licence']}", f"- Language: {att['language']}",
              f"- Revision: {att['revision']}"]
    if p.get("limitations"):
        L += ["", "## Limitations", ""] + [f"- {x}" for x in p["limitations"]]
    if p.get("unresolved"):
        L += ["", "## Unresolved", ""] + [f"- {x}" for x in p["unresolved"]]
    L += ["", "## Evidence ledger", "", "| Stage | Status | Citation |", "|---|---|---|"]
    L += [f"| {r['stage']} {r['name']} | {r['status']} | {r['citation'] or ''} |" for r in p["ledger"]]
    if p["ledgerProblems"]:
        L += ["", "Ledger problems: " + "; ".join(p["ledgerProblems"])]
    L += ["", "## Volume (five figures, never merged)", ""]
    L += [f"- {k}: {v}" for k, v in p["volume"].items()]
    pl = p.get("placement")
    if pl:
        L += ["", "## Placement", "", f"**{pl['tier']}**: {pl['reason']}", f"Budget: {pl['budgetPerDay']:g} notifications per day ({pl['budgetSource']})"]
        for h in pl["homes"]:
            L.append(f"- {h['home']}: {h['next']}")
            L += ["", "```", *h.get("queries", []), "```", ""] if h.get("queries") else []
        L += [f"- Note: {n}" for n in pl["notes"]]
    if p.get("proof"):
        L += ["", "## Alert proof", "", f"Verdict: {p['proof']['verdict']}", ""]
        L += [f"- {c['id']}: {'pass' if c['ok'] else 'FAIL' if c['ok'] is False else 'unknown'}. {c['detail']}" for c in p["proof"]["checks"]]
    if p["lint"]:
        L += ["", "## Lint", ""] + [f"- {f['severity']} {f['rule']}: {f['message']}" for f in p["lint"]]
    L += ["", "## Persona review", "", p["personaReview"], ""]
    return "\n".join(L)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("spec")
    ap.add_argument("--score")
    ap.add_argument("--evidence")
    ap.add_argument("--ledger")
    ap.add_argument("--backtest")
    ap.add_argument("--md")
    a = ap.parse_args(argv)
    p = packet(load_json(a.spec), load_json(a.score) if a.score else None, load_json(a.evidence) if a.evidence else None,
               load_json(a.ledger) if a.ledger else None, load_json(a.backtest) if a.backtest else None)
    if a.md:
        with open(a.md, "w", encoding="utf-8") as fh:
            fh.write(to_md(p))
    emit(p)
    return 0


if __name__ == "__main__":
    sys.exit(main())
