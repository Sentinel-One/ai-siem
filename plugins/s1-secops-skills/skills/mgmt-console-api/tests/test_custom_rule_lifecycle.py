"""
Custom Detection Rule lifecycle round-trip test, REVERSIBLE.

Exercises the full rule CRUD pattern against /cloud-detection/rules, with the
account or site named on every call:

    CREATE  POST   /web/api/v2.1/cloud-detection/rules        (filter: {accountIds|siteIds})
    LIST    GET    /web/api/v2.1/cloud-detection/rules?name__contains=<run_tag>&isLegacy=false&<scope>
    READ    GET    /web/api/v2.1/cloud-detection/rules?ids=<id>&isLegacy=false&<scope>
    UPDATE  PUT    /web/api/v2.1/cloud-detection/rules/{rule_id}   (read back by id)
    DELETE  DELETE /web/api/v2.1/cloud-detection/rules        (body filter: {ids: [...], <scope>})
    VERIFY  GET    /web/api/v2.1/cloud-detection/rules?ids=<id>&isLegacy=false&<scope>

The rule is created with ``status: "Disabled"`` so it never fires against
live telemetry: no alerts generated, no analyst inboxes touched. The server
stores a never-activated rule as status "Draft".

Scope
-----
A rule write or list that names no account or site is treated as global
scope, and an account- or site-level token then gets a 403. The test resolves
one scope: --site-id wins, then --account-id; with neither flag the token must
reach exactly one account, which is used. VERIFY reads by id at that scope,
and the same read is first proven to return the rule, so an absent rule after
DELETE means it is gone, not that the read could not see it.

Usage
-----
    python tests/test_custom_rule_lifecycle.py --site-id <site id>
    python tests/test_custom_rule_lifecycle.py --account-id <account id>
    python tests/test_custom_rule_lifecycle.py --site-id <id> --keep    # leave the rule

Exit code 0 on full round-trip success, non-zero on any step failure. The
created rule is deleted in a finally block unless --keep is set.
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
RULE_NAME = f"{RUN_TAG}-rule"

# A deliberately narrow query that is syntactically valid but unlikely to
# match anything in practice. Since the rule is created in "Disabled" state
# it never evaluates against telemetry anyway: this is belt-and-braces.
SAFE_QUERY = 'EventType = "Process Creation" AND ProcessName = "zzz-smoke-test-does-not-exist.exe"'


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


def _rule_body(name: str, description: str, severity: str,
               scope: Dict[str, List[str]]) -> Dict[str, Any]:
    return {
        "data": {
            "name": name,
            "description": description,
            "severity": severity,
            "expirationMode": "Permanent",
            "queryType": "events",
            "status": "Disabled",
            "s1ql": SAFE_QUERY,
        },
        "filter": dict(scope),
    }


def create_rule(client: S1Client, name: str, scope: Dict[str, List[str]]) -> Dict[str, Any]:
    body = _rule_body(name, f"Smoke-test rule run_tag={RUN_TAG}. Safe to delete.",
                      "Low", scope)
    resp = client.post("/web/api/v2.1/cloud-detection/rules", json_body=body)
    data = resp.get("data") or {}
    if not data.get("id"):
        raise RuntimeError(f"CREATE returned no id. Response keys: {sorted(resp)}")
    return data


def update_rule(client: S1Client, rule_id: str, name: str,
                scope: Dict[str, List[str]], new_description: str) -> Dict[str, Any]:
    body = _rule_body(name, new_description, "Medium", scope)   # severity changes
    return client.put(f"/web/api/v2.1/cloud-detection/rules/{rule_id}",
                      json_body=body)


def list_by_name_contains(client: S1Client, needle: str,
                          scope: Dict[str, List[str]]) -> List[Dict[str, Any]]:
    params: Dict[str, Any] = {"name__contains": needle, "isLegacy": "false",
                              "limit": 100}
    params.update(_scope_params(scope))
    return list(client.iter_items("/web/api/v2.1/cloud-detection/rules", params=params))


def get_by_id(client: S1Client, rule_id: str,
              scope: Dict[str, List[str]]) -> Optional[Dict[str, Any]]:
    params: Dict[str, Any] = {"ids": rule_id, "isLegacy": "false", "limit": 10}
    params.update(_scope_params(scope))
    resp = client.get("/web/api/v2.1/cloud-detection/rules", params=params)
    return next((r for r in (resp.get("data") or []) if r.get("id") == rule_id), None)


def delete_rule(client: S1Client, rule_id: str,
                scope: Dict[str, List[str]]) -> Dict[str, Any]:
    body = {"filter": {"ids": [rule_id], **scope}}
    return client.delete("/web/api/v2.1/cloud-detection/rules", json_body=body)


def _lifecycle(client: S1Client, rule_id: str, scope: Dict[str, List[str]],
               keep: bool) -> int:
    """LIST, READ, UPDATE, DELETE, VERIFY for an already created rule."""
    # --- 2. LIST (name__contains at the scope) ---
    time.sleep(1)
    _log(f"LIST: rules where name__contains={RUN_TAG!r}")
    try:
        hits = list_by_name_contains(client, RUN_TAG, scope)
    except S1APIError as e:
        _log(f"LIST FAILED: HTTP {e.status} {e}")
        return 6
    if not any(h.get("id") == rule_id for h in hits):
        _log(f"LIST FAILED: created rule {rule_id} not listed at its scope; "
             f"{len(hits)} hit(s)")
        return 6
    _log(f"LIST ok: {len(hits)} hit(s); created rule present")

    # --- 3. READ by id (proves the VERIFY read can see the rule) ---
    try:
        rule = get_by_id(client, rule_id, scope)
    except S1APIError as e:
        _log(f"READ FAILED: HTTP {e.status} {e}")
        return 7
    if not rule:
        _log(f"READ FAILED: rule {rule_id} not returned by ids at its scope")
        return 7
    _log(f"READ ok: status={rule.get('status')!r} severity={rule.get('severity')!r}")
    if rule.get("status") not in ("Draft", "Disabled"):
        _log(f"READ FAILED: status {rule.get('status')!r}, expected Draft or Disabled")
        return 7

    # --- 4. UPDATE, then read back ---
    new_desc = f"Smoke-test rule run_tag={RUN_TAG}, updated at " \
               f"{datetime.now(timezone.utc).isoformat(timespec='seconds')}"
    _log(f"UPDATE: PUT /cloud-detection/rules/{rule_id} (severity -> Medium)")
    try:
        update_rule(client, rule_id, RULE_NAME, scope, new_desc)
    except S1APIError as e:
        _log(f"UPDATE FAILED: HTTP {e.status} {e}")
        return 3
    after = get_by_id(client, rule_id, scope) or {}
    if after.get("severity") != "Medium" or after.get("description") != new_desc:
        _log(f"UPDATE FAILED: read-back severity={after.get('severity')!r}, "
             f"description updated={after.get('description') == new_desc}")
        return 3
    _log("UPDATE ok: severity and description read back")

    if keep:
        _log(f"KEEP flag set. Leaving rule {rule_id} (name={RULE_NAME!r})")
        return 0

    # --- 5. DELETE ---
    _log(f"DELETE: rule_id={rule_id}")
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

    # --- 6. VERIFY by id at the same scope ---
    time.sleep(1)
    if get_by_id(client, rule_id, scope):
        _log(f"VERIFY FAILED: rule {rule_id} still present after delete")
        return 5
    _log("VERIFY ok: rule removed")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--keep", action="store_true",
                    help="do not delete the test rule after the run")
    ap.add_argument("--account-id", help="create the rule at this account")
    ap.add_argument("--site-id", help="create the rule at this site")
    args = ap.parse_args()

    client = S1Client(timeout=30)
    scope = resolve_scope(client, args.account_id, args.site_id)
    _log(f"tenant={client.base_url}  run_tag={RUN_TAG}  scope={sorted(scope)[0]}")

    # --- 1. CREATE ---
    _log(f"CREATE: POST /cloud-detection/rules (status=Disabled) name={RULE_NAME!r}")
    try:
        created = create_rule(client, RULE_NAME, scope)
    except S1APIError as e:
        _log(f"CREATE FAILED: HTTP {e.status} {e}")
        return 2
    rule_id = created["id"]
    _log(f"CREATE ok: rule_id={rule_id}  status={created.get('status')!r}")

    rc = 1
    try:
        rc = _lifecycle(client, rule_id, scope, args.keep)
    finally:
        if not args.keep and rc != 0:
            _log(f"CLEANUP (finally): delete rule {rule_id}")
            try:
                delete_rule(client, rule_id, scope)
                time.sleep(1)
                if get_by_id(client, rule_id, scope):
                    _log(f"CLEANUP FAILED: rule still listed. Manual cleanup: rule_id={rule_id}")
                else:
                    _log("CLEANUP ok: rule absent")
            except Exception as e:  # noqa: BLE001 - cleanup must not mask the real error
                _log(f"CLEANUP FAILED: {e}. Manual cleanup: rule_id={rule_id}")
    if rc == 0:
        _log("Custom-rule lifecycle: CREATE -> LIST -> READ -> UPDATE -> DELETE -> VERIFY, ALL OK")
    return rc


if __name__ == "__main__":
    sys.exit(main())
