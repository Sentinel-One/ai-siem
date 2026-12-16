"""
STAR rule lifecycle round-trip test, REVERSIBLE.

"STAR rules" is the product term for streaming Custom Detection rules that
fire on every matching event in real-time. The API has no separate /star-rules
path, they are cloud-detection/rules with queryType=events.

Exercises:

    CREATE  POST   /web/api/v2.1/cloud-detection/rules   (queryType=events, status=Draft)
    LIST    GET    /web/api/v2.1/cloud-detection/rules?name__contains=...&<scope>
    UPDATE  PUT    /web/api/v2.1/cloud-detection/rules/{rule_id}   (read back by id, fatal)
    DELETE  DELETE /web/api/v2.1/cloud-detection/rules   (body: {filter: {ids, <scope>}})
    VERIFY  GET    ?ids=<id>&<scope> (expect 0 hits for the deleted rule id)

Then a First Seen (queryType=uebafirstseen) round trip, also Draft-only:

    CREATE  POST   valid body (s1ql + uebaParams), status=Draft
    REJECT  POST   windowMinutes below 1440, and a pipe in s1ql (expect HTTP 400)
    LIST    GET    ?queryType=uebafirstseen&isLegacy=false&ids=...
    DELETE  DELETE {filter: {ids}}

Skip it with --skip-first-seen on a tenant without custom First Seen rules.

Scope
-----
Every call names one account or site (<scope> above: siteIds or accountIds).
A rule write or list that names neither is treated as global scope, and an
account- or site-level token then gets a misleading 403 (4030010 "No
permissions for requested scope"). --site-id wins, then --account-id; with
neither flag the token must reach exactly one account, which is used. A 403
is a failure, not a skip.

The rule uses status=Draft throughout, it is never activated, so it cannot
fire against live telemetry. The s1ql targets a fictional process name that
will never exist on a real endpoint. Zero blast radius.

Endpoint notes (confirmed via swagger + live API, 2026-05)
----------------------------------------------------------
- No separate /star-rules path exists in the API (returns 404). STAR rules
  are queryType=events on the shared cloud-detection/rules endpoint.
- queryType enum: events, scheduled, correlation, uebafirstseen.
- isLegacy=false is NOT required for events rules (only for scheduled).
- DELETE body: top-level {filter: {ids: [...], siteIds: [...]}}, no "data" wrapper.
  Returns {"data": {"affected": N}}.
- PUT /{rule_id} requires all 5 fields: name, queryType, severity,
  expirationMode, status. s1ql must also be re-supplied.
- "activeResponse" in CREATE body returns HTTP 400 "Unknown field", omit it.
- An omitted queryLang is stored as "1.0" on events rules; set "2.0" when the
  filter uses 2.0 operators (this test's filter uses none).
- treatAsThreat="UNDEFINED" is accepted but stored as null in the response.
- GET nameSubstring returns HTTP 500; search names with name__contains
  (2 or more characters), which works with queryType.

Usage
-----
    python tests/test_star_rule_lifecycle.py --site-id <id>
    python tests/test_star_rule_lifecycle.py --account-id <id>
    python tests/test_star_rule_lifecycle.py --site-id <id> --keep
    python tests/test_star_rule_lifecycle.py --site-id <id> --skip-first-seen

Exit code 0 on success, non-zero on any step failure.
"""
from __future__ import annotations

import argparse
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

SCRIPTS_DIR = Path(__file__).resolve().parent.parent / "scripts"
sys.path.insert(0, str(SCRIPTS_DIR))

from s1_client import S1Client, S1APIError  # noqa: E402

RUN_TAG = f"smoke-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}-{uuid.uuid4().hex[:8]}"
RULE_NAME = f"{RUN_TAG}-star"

RULES_BASE = "/web/api/v2.1/cloud-detection/rules"

# S1QL that matches a process name that will never exist on a real endpoint.
SAFE_S1QL = (
    "EventType = \"Process Creation\""
    " AND ProcessName = \"zzz-smoke-test-star-rule-does-not-exist.exe\""
)


def _log(msg: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def resolve_scope(client: S1Client, account_id: Optional[str],
                  site_id: Optional[str]) -> Dict[str, List[str]]:
    if site_id:
        return {"siteIds": [site_id]}
    if account_id:
        return {"accountIds": [account_id]}
    resp = client.get("/web/api/v2.1/accounts", params={"limit": 2})
    accts = resp.get("data") or []
    total = (resp.get("pagination") or {}).get("totalItems") or len(accts)
    if total != 1:
        raise SystemExit(f"token reaches {total} accounts: pass --site-id or --account-id")
    return {"accountIds": [accts[0]["id"]]}


def _scope_params(scope: Dict[str, List[str]]) -> Dict[str, str]:
    return {k: ",".join(v) for k, v in scope.items()}


def create_star_rule(client: S1Client, scope: Dict[str, List[str]]) -> Dict[str, Any]:
    """
    Create a STAR (events) rule in Draft status, safe, never fires.

    Required fields (confirmed against swagger + live API):
      name, queryType, severity, expirationMode, status (all 5 mandatory).
      s1ql is technically optional per swagger but required in practice.

    Confirmed gotchas (live API, 2026-05):
    - "activeResponse" is rejected as an unknown field, do not include it.
    - "treatAsThreat": "UNDEFINED" is accepted but stored as null in the response.
    - An omitted queryLang is stored as "1.0" on events rules; set "2.0" when the
  filter uses 2.0 operators (this test's filter uses none).
    """
    body = {
        "data": {
            "name": RULE_NAME,
            "description": f"Smoke test. run_tag={RUN_TAG}. Safe to delete.",
            "queryType": "events",
            # queryLang: not set, defaults to "1.0" for events rules (S1QL, not PQ 2.0)
            # activeResponse: NOT included, live API returns HTTP 400 "unknown field"
            "s1ql": SAFE_S1QL,
            "severity": "Low",
            "expirationMode": "Permanent",
            "status": "Draft",          # never activates; safe
            "treatAsThreat": "UNDEFINED",
            "networkQuarantine": False,
        },
        "filter": dict(scope),
    }
    resp = client.post(RULES_BASE, json_body=body)
    data = resp.get("data") or {}
    if not data.get("id"):
        raise RuntimeError(f"CREATE returned no id. Response: {resp}")
    return data


def list_rules_by_name(client: S1Client, scope: Dict[str, List[str]],
                        name_substring: str) -> List[Dict[str, Any]]:
    """
    GET with the name__contains filter (2 or more characters) at the scope.
    nameSubstring returns HTTP 500, alone or with other filters, so it is not used.
    On an HTTP error main() falls back to an ids point-lookup; the rule must be
    visible through one of the two, and cleanup runs in a finally either way.
    """
    params: Dict[str, Any] = {
        "name__contains": name_substring,
        "queryType": "events",
        "isLegacy": "false",
        "limit": 10,
    }
    params.update(_scope_params(scope))
    resp = client.get(RULES_BASE, params=params)
    return [r for r in (resp.get("data") or []) if RUN_TAG in r.get("name", "")]


def get_rule_by_id(client: S1Client, rule_id: str,
                   scope: Dict[str, List[str]]) -> Optional[Dict[str, Any]]:
    params: Dict[str, Any] = {"ids": rule_id, "isLegacy": "false"}
    params.update(_scope_params(scope))
    resp = client.get(RULES_BASE, params=params)
    return next((r for r in (resp.get("data") or []) if r.get("id") == rule_id), None)


def update_star_rule(client: S1Client, rule_id: str,
                     scope: Dict[str, List[str]]) -> Dict[str, Any]:
    """
    PUT /{rule_id}, all 5 required fields must be re-supplied.
    Updates the description to confirm write-back works.
    """
    body = {
        "data": {
            "name": RULE_NAME,
            "description": f"Smoke test UPDATED. run_tag={RUN_TAG}.",
            "queryType": "events",
            "s1ql": SAFE_S1QL,
            "severity": "Low",
            "expirationMode": "Permanent",
            "status": "Draft",
            "treatAsThreat": "UNDEFINED",
            "networkQuarantine": False,
        },
        "filter": dict(scope),
    }
    return client.put(f"{RULES_BASE}/{rule_id}", json_body=body)


def delete_rule(client: S1Client, rule_id: str, scope: Dict[str, List[str]]) -> Any:
    """
    DELETE body uses top-level filter (no "data" wrapper):
    {"filter": {"ids": [...], "siteIds" or "accountIds": [...]}}.
    """
    return client.delete(RULES_BASE, json_body={
        "filter": {"ids": [rule_id], **scope},
    })


def delete_and_confirm(client: S1Client, rule_id: str, scope: Dict[str, List[str]]) -> bool:
    """Delete a rule and confirm it is gone. Retries the delete once: a delete has been
    seen to report affected=1 and leave the rule listed as Disabled, and a second delete
    removed it. Returns True when the rule is absent."""
    for attempt in (1, 2):
        delete_rule(client, rule_id, scope)
        time.sleep(1)
        if not get_rule_by_id(client, rule_id, scope):
            return True
        _log(f"DELETE attempt {attempt}: rule {rule_id} still listed, retrying")
    return False


FIRST_SEEN_S1QL = (
    "event.type = 'Process Creation'"
    " AND tgt.process.name = 'zzz-smoke-test-first-seen-does-not-exist'"
)


def _first_seen_body(scope: Dict[str, List[str]], name: str, s1ql: str = FIRST_SEEN_S1QL,
                     window_minutes: int = 1440) -> Dict[str, Any]:
    return {
        "data": {
            "name": name,
            "description": f"Smoke test. run_tag={RUN_TAG}. Safe to delete.",
            "queryType": "uebafirstseen",
            "queryLang": "2.0",
            "s1ql": s1ql,
            "uebaParams": {
                "entitiesAndFields": [["endpoint.name"], ["tgt.process.name"]],
                "windowMinutes": window_minutes,
            },
            "severity": "Low",
            "expirationMode": "Permanent",
            "status": "Draft",
        },
        "filter": dict(scope),
    }


def run_first_seen(client: S1Client, scope: Dict[str, List[str]]) -> int:
    """First Seen round trip. Returns 0 on success, 10+ on failure (a 403 included)."""
    name = f"{RUN_TAG}-first-seen"
    _log(f"FIRST SEEN CREATE: POST {RULES_BASE} (queryType=uebafirstseen, status=Draft)")
    try:
        created = (client.post(RULES_BASE, json_body=_first_seen_body(scope, name))
                   .get("data") or {})
    except S1APIError as e:
        _log(f"FIRST SEEN CREATE FAILED: HTTP {e.status} {e}")
        return 10
    rule_id = created.get("id")
    if not rule_id:
        _log(f"FIRST SEEN CREATE returned no id: {created}")
        return 10
    _log(f"FIRST SEEN CREATE ok: rule_id={rule_id} "
         f"windowMinutes={(created.get('uebaParams') or {}).get('windowMinutes')}")

    rc = 0
    strays: list = []
    try:
        # Validation cases the API must refuse. Any that is accepted is cleaned up.
        bad_cases = [
            ("windowMinutes below 1440", _first_seen_body(
                scope, f"{name}-badwindow", window_minutes=1000)),
            ("pipe in s1ql", _first_seen_body(
                scope, f"{name}-badpipe",
                s1ql=FIRST_SEEN_S1QL + " | group n=count() by endpoint.name")),
        ]
        for label, body in bad_cases:
            try:
                stray = (client.post(RULES_BASE, json_body=body).get("data") or {})
            except S1APIError as e:
                if e.status == 400:
                    _log(f"FIRST SEEN REJECT ok: {label} -> HTTP 400")
                else:
                    _log(f"FIRST SEEN REJECT unexpected: {label} -> HTTP {e.status} {e}")
                    rc = 11
                continue
            _log(f"FIRST SEEN REJECT FAILED: {label} was accepted (rule_id={stray.get('id')})")
            rc = 11
            if stray.get("id"):
                strays.append(stray["id"])

        time.sleep(1)
        try:
            resp = client.get(RULES_BASE, params={
                "queryType": "uebafirstseen", "isLegacy": "false",
                "ids": rule_id, **_scope_params(scope),
            })
        except S1APIError as e:
            _log(f"FIRST SEEN LIST FAILED: HTTP {e.status} {e}")
            resp = {}
        if any(r.get("id") == rule_id for r in (resp.get("data") or [])):
            _log("FIRST SEEN LIST ok: queryType=uebafirstseen returns the rule")
        else:
            _log("FIRST SEEN LIST FAILED: rule not returned by queryType=uebafirstseen")
            rc = rc or 12
    finally:
        for rid in [rule_id] + strays:
            try:
                if delete_and_confirm(client, rid, scope):
                    _log(f"FIRST SEEN DELETE ok: rule {rid} absent")
                else:
                    _log(f"FIRST SEEN DELETE FAILED: rule still listed. Manual cleanup: rule_id={rid}")
                    rc = rc or 13
            except Exception as e:  # noqa: BLE001 - cleanup must not mask the real error
                _log(f"FIRST SEEN DELETE FAILED: {e}. Manual cleanup: rule_id={rid}")
                rc = rc or 13
    return rc


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--site-id", default=None, help="create the rules at this site")
    ap.add_argument("--account-id", default=None, help="create the rules at this account")
    ap.add_argument("--keep", action="store_true", help="skip delete after run")
    ap.add_argument("--skip-first-seen", action="store_true",
                    help="skip the First Seen (uebafirstseen) round trip")
    args = ap.parse_args()

    client = S1Client(timeout=30)
    scope = resolve_scope(client, args.account_id, args.site_id)
    _log(f"tenant={client.base_url}  run_tag={RUN_TAG}  scope={sorted(scope)[0]}")
    _log(f"rule_name={RULE_NAME!r}")

    # --- 1. CREATE ---
    _log(f"CREATE: POST {RULES_BASE} (queryType=events, status=Draft)")
    try:
        created = create_star_rule(client, scope)
    except S1APIError as e:
        _log(f"CREATE FAILED: HTTP {e.status} {e}")
        return 1
    rule_id = created["id"]
    _log(f"CREATE ok: rule_id={rule_id}  name={created.get('name')!r}  "
         f"status={created.get('status')}  queryType={created.get('queryType')}")

    # Everything after CREATE runs under a finally-guarded cleanup so no step
    # failure (including an unexpected LIST HTTP 500) can orphan the rule.
    deleted = False
    try:
        # --- 2. LIST ---
        time.sleep(1)
        _log(f"LIST: GET {RULES_BASE}?name__contains=<run tag>&queryType=events")
        try:
            hits = list_rules_by_name(client, scope, RUN_TAG)
            if not any(h.get("id") == rule_id for h in hits):
                _log(f"LIST FAILED: rule_id={rule_id} not found in {len(hits)} hit(s)")
                return 2
            _log(f"LIST ok: {len(hits)} hit(s); created rule present")
        except S1APIError as e:
            _log(f"LIST via name__contains failed (HTTP {e.status}); "
                 f"falling back to ids point-lookup")
            if not get_rule_by_id(client, rule_id, scope):
                _log("LIST FAILED: rule not visible via ids lookup either")
                return 2
            _log("LIST fallback ok: rule visible via ids lookup")

        # --- 3. UPDATE ---
        _log(f"UPDATE: PUT {RULES_BASE}/{rule_id}")
        try:
            update_star_rule(client, rule_id, scope)
        except S1APIError as e:
            _log(f"UPDATE FAILED: HTTP {e.status} {e}")
            return 3
        updated = get_rule_by_id(client, rule_id, scope)
        if not updated or "UPDATED" not in (updated.get("description") or ""):
            _log(f"UPDATE FAILED: description not confirmed in read-back "
                 f"(rule returned={bool(updated)})")
            return 3
        _log(f"UPDATE ok: description read back  status={updated.get('status')}")

        # --- 4. DELETE ---
        if args.keep:
            _log(f"KEEP flag set. Leaving rule {rule_id} (name={RULE_NAME!r})")
            deleted = True  # deliberate keep: suppress the finally cleanup
            return 0

        _log(f"DELETE: DELETE {RULES_BASE}  filter.ids=[{rule_id}]")
        try:
            del_resp = delete_rule(client, rule_id, scope)
        except S1APIError as e:
            _log(f"DELETE FAILED: HTTP {e.status} {e}")
            return 4
        affected = (del_resp.get("data") or {}).get("affected")
        if affected != 1:
            _log(f"DELETE FAILED: affected={affected}, expected 1")
            return 4
        _log(f"DELETE ok: affected={affected}")

        # --- 5. VERIFY (the same ids read proved positive at UPDATE) ---
        time.sleep(1)
        remaining = get_rule_by_id(client, rule_id, scope)
        if remaining:
            _log(f"VERIFY note: rule {rule_id} still listed after delete "
                 f"(status={remaining.get('status')}); deleting again")
            try:
                gone = delete_and_confirm(client, rule_id, scope)
            except Exception as e:  # noqa: BLE001 - report, never mask
                gone = False
                _log(f"VERIFY retry raised {e}")
            if not gone:
                _log(f"VERIFY FAILED: rule still listed. Manual cleanup: rule_id={rule_id}")
                return 5
            _log("VERIFY ok: rule absent after a second delete")
        else:
            _log("VERIFY ok: rule absent")
        deleted = True

        _log("STAR rule lifecycle: CREATE -> LIST -> UPDATE -> DELETE -> VERIFY, ALL OK")
        if args.skip_first_seen:
            return 0
        fs_rc = run_first_seen(client, scope)
        if fs_rc == 0:
            _log("First Seen round trip: CREATE -> REJECT x2 -> LIST -> DELETE, ALL OK")
        return fs_rc
    finally:
        if not deleted:
            _log(f"CLEANUP (finally): delete rule {rule_id}")
            try:
                if delete_and_confirm(client, rule_id, scope):
                    _log("CLEANUP ok: rule absent")
                else:
                    _log(f"CLEANUP FAILED: rule still listed. Manual cleanup: rule_id={rule_id}")
            except Exception as e:  # noqa: BLE001 - last-resort cleanup must not mask the real error
                _log(f"CLEANUP FAILED: {e}. Manual cleanup: rule_id={rule_id}")


if __name__ == "__main__":
    sys.exit(main())
