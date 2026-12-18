"""
Alert status + analyst-verdict round-trip test, REVERSIBLE.

Exercises the UAM bulk-ops mutation path on an alert this run creates:

    1. INGEST  POST /v1/alerts (S1-Scope <account>[:<site>]) one alert named
               with the run tag, then poll UAM until it surfaces at the scope
    2. Record its exact {status, analystVerdict} and alertHistory counts
    3. STATUS  orig -> next, verify by re-get, restore orig, verify
    4. VERDICT orig -> next, verify by re-get, restore orig, verify
    5. HISTORY the new STATUS and ANALYST_VERDICT events appear in alertHistory
    6. CLEANUP the test alert is left RESOLVED with TRUE_POSITIVE_BENIGN
               (alerts cannot be deleted through the public API)

Only the alert this run ingested is touched. --alert-id names an existing
alert instead (opt-in): it is mutated and restored to its exact prior status
and verdict, and is not resolved afterwards.

Scope
-----
Every UAM call carries a scope: SITE with --site-id, ACCOUNT with
--account-id, and with neither flag the token must reach exactly one account,
which is used. The ingest carries the same account (and site) in S1-Scope.

Blast radius
    The test alert is synthetic (smoke-product / smoke-vendor, a file
    indicator naming a file that does not exist) and ends RESOLVED. The
    alertHistory audit log records every transition, which is what step 5
    asserts. Use --keep to skip the restores and the final resolve.

Usage
-----
    python tests/test_alert_mutation_lifecycle.py --site-id <id>
    python tests/test_alert_mutation_lifecycle.py --account-id <id>
    python tests/test_alert_mutation_lifecycle.py --site-id <id> --alert-id <uam id>
    python tests/test_alert_mutation_lifecycle.py --site-id <id> --keep

Exit code 0 on full round-trip success, non-zero on any step failure.
"""
from __future__ import annotations

import argparse
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional

SCRIPTS_DIR = Path(__file__).resolve().parent.parent / "scripts"
sys.path.insert(0, str(SCRIPTS_DIR))

from s1_client import S1Client  # noqa: E402
import unified_alerts as ua  # noqa: E402
from uam_alert_interface import (  # noqa: E402
    UAMAlertInterfaceClient,
    UAMAlertInterfaceError,
    build_alert_referencing,
    build_file_indicator,
)


RUN_TAG = f"smoke-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}-{uuid.uuid4().hex[:8]}"

NEXT_STATUS = {"NEW": "IN_PROGRESS", "IN_PROGRESS": "NEW", "RESOLVED": "IN_PROGRESS"}
# UNDEFINED is the "no verdict recorded" default; the round trip flips
# between it and TRUE_POSITIVE_BENIGN.
VERDICT_ROUND_TRIP = ("UNDEFINED", "TRUE_POSITIVE_BENIGN")


def _log(msg: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def resolve_scope(client: S1Client, account_id: Optional[str],
                  site_id: Optional[str]) -> Dict[str, Any]:
    """Return {"uam": ScopeSelectorInput, "ingest": "<account>[:<site>]"}."""
    if site_id:
        resp = client.get("/web/api/v2.1/sites", params={"siteIds": site_id, "limit": 1})
        sites = (resp.get("data") or {}).get("sites") or []
        if not sites:
            raise SystemExit(f"--site-id {site_id} is not visible to this token")
        return {"uam": ua.scope([site_id], "SITE"),
                "ingest": f"{sites[0]['accountId']}:{site_id}", "label": "SITE"}
    if not account_id:
        resp = client.get("/web/api/v2.1/accounts", params={"limit": 2})
        accts = resp.get("data") or []
        total = (resp.get("pagination") or {}).get("totalItems") or len(accts)
        if total != 1:
            raise SystemExit(f"token reaches {total} accounts: pass --site-id or --account-id")
        account_id = str(accts[0]["id"])
    return {"uam": ua.scope([account_id], "ACCOUNT"), "ingest": account_id,
            "label": "ACCOUNT"}


def _ingest_alert(client: S1Client, ingest_scope: str) -> None:
    now_ms = int(time.time() * 1000)
    indicator = build_file_indicator(
        indicator_uid=str(uuid.uuid4()),
        file_name=f"{RUN_TAG}.iso",
        device_uid=str(uuid.uuid4()),
        device_hostname=f"{RUN_TAG}-host",
        user_uid=str(uuid.uuid4()),
        now_ms=now_ms,
        message=f"{RUN_TAG} indicator",
    )
    alert = build_alert_referencing(
        alert_uid=str(uuid.uuid4()),
        indicators=[indicator],
        now_ms=now_ms,
        title=f"{RUN_TAG} alert",
        description=f"Smoke-test alert for the status and verdict round trip. "
                    f"run_tag={RUN_TAG}. Safe to resolve.",
    )
    UAMAlertInterfaceClient(bearer_token=client.api_token).post_alerts(
        [alert], scope=ingest_scope)


def _poll_for_alert(client: S1Client, scope_input: Dict[str, Any],
                    timeout_s: int) -> Optional[Dict[str, Any]]:
    deadline = time.time() + timeout_s
    backoff = 3.0
    while True:
        page = ua.list_alerts(client, scope_input=scope_input, first=50)
        for edge in page.get("edges") or []:
            node = edge["node"]
            if RUN_TAG in (node.get("name") or ""):
                return node
        if time.time() >= deadline:
            return None
        time.sleep(backoff)
        backoff = min(backoff * 1.3, 10)


def _apply(client: S1Client, sc: Dict[str, Any], alert_id: str, field: str,
           value: str) -> None:
    """Set status or analystVerdict, then wait until a re-get shows it."""
    if field == "status":
        resp = ua.set_alert_status(client, scope_input=sc, alert_ids=[alert_id], status=value)
    else:
        resp = ua.set_analyst_verdict(client, scope_input=sc, alert_ids=[alert_id],
                                      verdict=value)
    # alertTriggerActions returns ActionsTriggered even when it refuses the
    # write; action_outcome reads the per-alert success and failure lists.
    oc = ua.action_outcome(resp)
    if not oc["applied"]:
        raise RuntimeError(f"{field} -> {value} not applied: "
                           f"{'; '.join(oc['errors']) or oc['typename']}")
    _wait_for_field(client, alert_id, field, value)


def _wait_for_field(client: S1Client, alert_id: str, field: str,
                    expected: str, timeout: int = 30) -> Dict[str, Any]:
    """Poll until alert[field] == expected or timeout."""
    deadline = time.time() + timeout
    backoff = 1.0
    while True:
        a = ua.get_alert(client, alert_id)
        if a.get(field) == expected:
            return a
        if time.time() >= deadline:
            raise RuntimeError(f"timed out waiting for {field}=={expected!r}, "
                               f"last seen {a.get(field)!r}")
        time.sleep(backoff)
        backoff = min(backoff * 1.5, 5)


def _history_counts(client: S1Client, alert_id: str) -> Dict[str, int]:
    hist = ua.alert_history(client, alert_id, first=100)
    counts: Dict[str, int] = {}
    for edge in hist.get("edges") or []:
        t = (edge.get("node") or {}).get("eventType")
        counts[t] = counts.get(t, 0) + 1
    return counts


def _round_trips(client: S1Client, sc: Dict[str, Any], alert_id: str,
                 orig: Dict[str, str], keep: bool) -> int:
    expected = {"STATUS": 0, "ANALYST_VERDICT": 0}
    base = _history_counts(client, alert_id)
    _log(f"HISTORY baseline: STATUS={base.get('STATUS', 0)} "
         f"ANALYST_VERDICT={base.get('ANALYST_VERDICT', 0)}")

    for field, hist_type, nxt in (
        ("status", "STATUS", NEXT_STATUS[orig["status"]]),
        ("analystVerdict", "ANALYST_VERDICT",
         VERDICT_ROUND_TRIP[1] if orig["analystVerdict"] == VERDICT_ROUND_TRIP[0]
         else VERDICT_ROUND_TRIP[0]),
    ):
        _log(f"{field.upper()}: {orig[field]!r} -> {nxt!r}")
        try:
            _apply(client, sc, alert_id, field, nxt)
        except Exception as e:  # noqa: BLE001 - reported as the step failure
            _log(f"{field.upper()} FAILED: {e}")
            return 2 if field == "status" else 4
        expected[hist_type] += 1
        _log(f"{field.upper()} ok: re-get shows {nxt!r}")
        if keep:
            continue
        _log(f"{field.upper()} RESTORE: {nxt!r} -> {orig[field]!r}")
        try:
            _apply(client, sc, alert_id, field, orig[field])
        except Exception as e:  # noqa: BLE001
            _log(f"{field.upper()} RESTORE FAILED: {e}")
            return 3 if field == "status" else 5
        expected[hist_type] += 1
        _log(f"{field.upper()} RESTORE ok: re-get shows {orig[field]!r}")

    # --- history: every transition above is recorded ---
    deadline = time.time() + 60
    while True:
        now = _history_counts(client, alert_id)
        added = {t: now.get(t, 0) - base.get(t, 0) for t in expected}
        if all(added[t] >= expected[t] for t in expected):
            _log(f"HISTORY ok: added STATUS={added['STATUS']} "
                 f"ANALYST_VERDICT={added['ANALYST_VERDICT']} (expected "
                 f"{expected['STATUS']} and {expected['ANALYST_VERDICT']})")
            return 0
        if time.time() >= deadline:
            _log(f"HISTORY FAILED: added {added}, expected {expected}")
            return 6
        time.sleep(3)


def _resolve_own(client: S1Client, sc: Dict[str, Any], alert_id: str) -> bool:
    """Leave the run's own alert RESOLVED / TRUE_POSITIVE_BENIGN; True when the re-get shows it."""
    ok = True
    for field, value in (("status", "RESOLVED"), ("analystVerdict", "TRUE_POSITIVE_BENIGN")):
        try:
            _apply(client, sc, alert_id, field, value)
        except Exception as e:  # noqa: BLE001 - report, never mask
            _log(f"CLEANUP {field} -> {value} FAILED: {e}")
            ok = False
    return ok


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--site-id", default=None, help="ingest and mutate at this site")
    ap.add_argument("--account-id", default=None, help="ingest and mutate at this account")
    ap.add_argument("--alert-id", default=None,
                    help="round-trip this existing alert (UAM id) instead of ingesting one")
    ap.add_argument("--keep", action="store_true",
                    help="skip the restores and the final resolve; leave the mutations applied")
    ap.add_argument("--timeout", type=int, default=120,
                    help="seconds to wait for the ingested alert to surface in UAM")
    args = ap.parse_args()

    client = S1Client(timeout=30)
    scope = resolve_scope(client, args.account_id, args.site_id)
    sc = scope["uam"]
    _log(f"tenant={client.base_url}  run_tag={RUN_TAG}  scope={scope['label']}")

    own = not args.alert_id
    if own:
        _log("INGEST: POST /v1/alerts (S1-Scope at the resolved scope)")
        try:
            _ingest_alert(client, scope["ingest"])
        except UAMAlertInterfaceError as e:
            _log(f"INGEST FAILED: HTTP {e.status} {e.body}")
            return 1
        _log(f"POLL: UAM alerts at the scope for name~={RUN_TAG!r} (up to {args.timeout}s)")
        alert = _poll_for_alert(client, sc, args.timeout)
        if not alert:
            _log("POLL FAILED: ingested alert did not surface at the scope")
            return 1
        _log(f"POLL ok: alert_id={alert['id']}")
    else:
        alert = ua.get_alert(client, args.alert_id)
        if alert.get("id") != args.alert_id:
            _log(f"alert {args.alert_id} not found")
            return 1

    alert_id = alert["id"]
    orig = {"status": alert.get("status"), "analystVerdict": alert.get("analystVerdict")}
    _log(f"alert_id={alert_id}  status={orig['status']!r}  verdict={orig['analystVerdict']!r}")
    if orig["status"] not in NEXT_STATUS or not orig["analystVerdict"]:
        _log("cannot round-trip: status or verdict missing or outside the known values")
        return 1

    rc = 1
    try:
        rc = _round_trips(client, sc, alert_id, orig, args.keep)
    finally:
        if args.keep:
            final = ua.get_alert(client, alert_id)
            _log(f"KEEP flag set. Final status={final.get('status')!r} "
                 f"verdict={final.get('analystVerdict')!r} (originals "
                 f"{orig['status']!r} / {orig['analystVerdict']!r})")
        elif own:
            _log(f"CLEANUP: alert {alert_id} -> RESOLVED / TRUE_POSITIVE_BENIGN")
            if _resolve_own(client, sc, alert_id):
                _log("CLEANUP ok: re-get shows RESOLVED / TRUE_POSITIVE_BENIGN")
            else:
                _log(f"CLEANUP FAILED. Manual cleanup: resolve alert {alert_id}")
                rc = rc or 7
        elif rc != 0:
            # Named alert: put back any field the failed step left changed.
            now = ua.get_alert(client, alert_id)
            for field in ("status", "analystVerdict"):
                if now.get(field) != orig[field]:
                    try:
                        _apply(client, sc, alert_id, field, orig[field])
                        _log(f"RESTORE (finally) ok: {field} back to {orig[field]!r}")
                    except Exception as e:  # noqa: BLE001
                        _log(f"RESTORE (finally) FAILED: {e}. Manual cleanup: set "
                             f"alert {alert_id} {field} to {orig[field]!r}")

    if rc == 0:
        _log("Alert mutation lifecycle: STATUS round-trip -> VERDICT round-trip "
             "-> HISTORY check, ALL OK")
    return rc


if __name__ == "__main__":
    sys.exit(main())
