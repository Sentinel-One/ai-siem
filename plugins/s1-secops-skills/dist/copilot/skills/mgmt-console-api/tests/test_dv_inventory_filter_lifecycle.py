"""
Deep Visibility and Inventory saved-filter lifecycle round-trip test, REVERSIBLE.

Runs two independent round trips at one site or account, each with its own
cleanup:

Deep Visibility saved filter (Filters tag)
    CREATE  POST   /web/api/v2.1/filters/dv
            (body: {data: {name, filterFields: {query, timeRange}}, filter: {siteIds|accountIds}})
    LIST    GET    /web/api/v2.1/filters/dv?ids=<id>&siteIds|accountIds=<scope>
    UPDATE  PUT    /web/api/v2.1/filters/dv/{filter_id}   (same body shape, filter required)
    DELETE  DELETE /web/api/v2.1/filters/dv/{filter_id}?siteIds|accountIds=<scope>
    VERIFY  GET    by ids and by name, at the same scope (expect 0 hits)

Inventory saved filter (the Inventory page's Save filter, Load filter, Rename
and Delete)
    CREATE  POST   /web/api/v2.1/saved-filters/filters
            (body: {name, fields, scopeId, scopeName: site|account,
                    resourceType: inventoryinventoryTable, isPrivate: false})
    LIST    GET    /web/api/v2.1/saved-filters/filters?resourceType=inventoryinventoryTable&siteIds|accountIds=<scope>
    UPDATE  PUT    /web/api/v2.1/saved-filters/filters/{id}   (body: {name})
    DELETE  DELETE /web/api/v2.1/saved-filters/filters/{id}
    VERIFY  LIST at the same scope (expect 0 hits)

The saved-filters routes take the token as `Authorization: Bearer <token>`;
with `ApiToken` they answer HTTP 401 "No token provided". The client picks the
scheme by path.

Both filters carry the run tag in their name and match nothing (a process
or asset name built from the run tag). Neither has protection or detection
impact.

Scope
-----
Every create, update and list names the site or account. Without it the
console treats the call as global scope: the Deep Visibility create and
update answer HTTP 400 "filter: Missing data for required field", and a list
without a scope returns none of the site's or account's filters. Any 403 or
404 fails the test: it is never a skip. The Deep Visibility create also
requires `filterFields.timeRange` ("Query and timeframe must be provided").

The Deep Visibility DELETE response carries an `alternative` field naming
/sdl/v2/api/saved-searches/batch-delete, with deprecation fields beside it.

Each DELETE runs in a `finally` block, so a failed LIST or UPDATE still
cleans up.

Usage
-----
    python tests/test_dv_inventory_filter_lifecycle.py --site-id <site id>
    python tests/test_dv_inventory_filter_lifecycle.py --account-id <account id>
    python tests/test_dv_inventory_filter_lifecycle.py --site-id <id> --keep    # leave the filters

With neither flag, the token must reach exactly one account, which is used.

Exit codes: 0 both round trips OK. Deep Visibility: 1 create, 2 list,
3 update, 4 delete, 5 still present. Inventory: 11 create, 12 list, 13 update,
14 delete, 15 still present. When both fail, the Deep Visibility code wins.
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
DV_NAME = f"{RUN_TAG}-dv"
INV_NAME = f"{RUN_TAG}-inventory"

DV_BASE = "/web/api/v2.1/filters/dv"
INV_BASE = "/web/api/v2.1/saved-filters/filters"
INV_RESOURCE = "inventoryinventoryTable"


def _log(msg: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def resolve_scope(client: S1Client, account_id: Optional[str], site_id: Optional[str]) -> Dict[str, list]:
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


def _scope_params(scope: Dict[str, list]) -> Dict[str, str]:
    return {k: ",".join(v) for k, v in scope.items()}


def _list(client: S1Client, base: str, params: Dict[str, Any]) -> List[Dict[str, Any]]:
    return list(client.iter_items(base, params={"limit": 50, **params}))


# ----------------------------------------------------------- Deep Visibility
def _dv_body(name: str, scope: Dict[str, list]) -> Dict[str, Any]:
    return {"data": {"name": name,
                     "filterFields": {"query": f'SrcProcName = "{name}-no-match"',
                                      "timeRange": "Last 24 Hours"}},
            "filter": scope}


def dv_lifecycle(client: S1Client, scope: Dict[str, list], keep: bool) -> int:
    sp = _scope_params(scope)
    _log(f"DV CREATE: POST {DV_BASE} name={DV_NAME!r}")
    try:
        created = client.post(DV_BASE, json_body=_dv_body(DV_NAME, scope)).get("data") or {}
    except S1APIError as e:
        _log(f"DV CREATE FAILED: HTTP {e.status} {e}")
        return 1
    fid = created.get("id")
    if not fid:
        _log("DV CREATE FAILED: response carried no filter id")
        return 1
    _log(f"DV CREATE ok: filter_id={fid} scopeLevel={created.get('scopeLevel')}")

    rc = 0
    new_name = f"{DV_NAME}-updated"
    try:
        time.sleep(1)
        hits = [h for h in _list(client, DV_BASE, {"ids": fid, **sp}) if h.get("id") == fid]
        if len(hits) != 1 or hits[0].get("name") != DV_NAME:
            _log(f"DV LIST FAILED: {len(hits)} hit(s) for filter {fid} at its scope")
            rc = 2
        else:
            _log("DV LIST ok: 1 hit by id at its scope")

        if not rc:
            _log(f"DV UPDATE: PUT {DV_BASE}/{fid} name -> {new_name!r}")
            try:
                client.put(f"{DV_BASE}/{fid}", json_body=_dv_body(new_name, scope))
                after = [h for h in _list(client, DV_BASE, {"ids": fid, **sp}) if h.get("id") == fid]
                query = ((after[0].get("filterFields") or {}).get("query") or "") if after else ""
                if len(after) != 1 or after[0].get("name") != new_name or new_name not in query:
                    _log("DV UPDATE FAILED: read-back name or query does not match")
                    rc = 3
                else:
                    _log("DV UPDATE ok: read-back name and query match")
            except S1APIError as e:
                _log(f"DV UPDATE FAILED: HTTP {e.status} {e}")
                rc = 3
    finally:
        if keep:
            _log(f"KEEP flag set. Leaving DV filter {fid}")
        else:
            rc = dv_cleanup(client, fid, scope) or rc
    return rc


def dv_cleanup(client: S1Client, fid: str, scope: Dict[str, list]) -> int:
    sp = _scope_params(scope)
    _log(f"DV DELETE: {DV_BASE}/{fid}")
    try:
        resp = client.delete(f"{DV_BASE}/{fid}", params=sp)
    except S1APIError as e:
        _log(f"DV DELETE FAILED: HTTP {e.status} {e}")
        _log(f"Manual cleanup: dv filter_id={fid}")
        return 4
    note = " (response names a replacement: 'alternative')" if resp.get("alternative") else ""
    _log(f"DV DELETE ok: success={(resp.get('data') or {}).get('success')}{note}")

    time.sleep(1)
    remaining = [h for h in _list(client, DV_BASE, {"ids": fid, **sp}) if h.get("id") == fid]
    remaining += [h for h in _list(client, DV_BASE, {"query": RUN_TAG, **sp}) if h.get("id") == fid]
    if remaining:
        _log(f"DV VERIFY FAILED: filter {fid} still present after delete")
        return 5
    _log("DV VERIFY ok: filter removed (0 hits by id, 0 by name)")
    return 0


# ----------------------------------------------------------------- Inventory
def _inv_list(client: S1Client, fid: str, scope: Dict[str, list]) -> List[Dict[str, Any]]:
    params = {"resourceType": INV_RESOURCE, "limit": 100, "includeParent": "true", **_scope_params(scope)}
    resp = client.get(INV_BASE, params=params)
    rows = resp.get("data") if isinstance(resp, dict) else resp
    return [r for r in (rows or []) if r.get("id") == fid]


def inventory_lifecycle(client: S1Client, scope: Dict[str, list], keep: bool) -> int:
    """Inventory saved filter, through the route the Inventory page uses."""
    level = "site" if "siteIds" in scope else "account"
    body = {"name": INV_NAME,
            "fields": {"name__FULLTEXT__exactMatch": {
                "name": "Asset Name", "selectedValues": [f"{INV_NAME}-no-match"],
                "displayValues": [f"{INV_NAME}-no-match"], "isNegated": False}},
            "scopeId": next(iter(scope.values()))[0], "scopeName": level,
            "resourceType": INV_RESOURCE, "isPrivate": False}
    _log(f"INVENTORY CREATE: POST {INV_BASE} name={INV_NAME!r} resourceType={INV_RESOURCE}")
    try:
        created = client.post(INV_BASE, json_body=body)
    except S1APIError as e:
        _log(f"INVENTORY CREATE FAILED: HTTP {e.status} {e}")
        return 11
    created = created.get("data", created) if isinstance(created, dict) else {}
    fid = created.get("id")
    if not fid or created.get("scopeName") != level:
        _log(f"INVENTORY CREATE FAILED: id={'yes' if fid else 'no'} scopeName={created.get('scopeName')!r}")
        return 11
    _log(f"INVENTORY CREATE ok: filter_id={fid}")

    rc = 0
    new_name = f"{INV_NAME}-updated"
    try:
        hits = _inv_list(client, fid, scope)
        if len(hits) != 1 or hits[0].get("name") != INV_NAME:
            _log(f"INVENTORY LIST FAILED: {len(hits)} hit(s) for filter {fid} at its scope")
            rc = 12
        else:
            _log("INVENTORY LIST ok: 1 hit by id at its scope")

        if not rc:
            _log(f"INVENTORY UPDATE: PUT {INV_BASE}/{fid} name -> {new_name!r}")
            try:
                client.put(f"{INV_BASE}/{fid}", json_body={"name": new_name})
                after = _inv_list(client, fid, scope)
                if len(after) != 1 or after[0].get("name") != new_name:
                    _log("INVENTORY UPDATE FAILED: read-back name does not match")
                    rc = 13
                else:
                    _log("INVENTORY UPDATE ok: read-back name matches")
            except S1APIError as e:
                _log(f"INVENTORY UPDATE FAILED: HTTP {e.status} {e}")
                rc = 13
    finally:
        if keep:
            _log(f"KEEP flag set. Leaving Inventory filter {fid}")
        else:
            rc = inventory_cleanup(client, fid, scope) or rc
    return rc


def inventory_cleanup(client: S1Client, fid: str, scope: Dict[str, list]) -> int:
    _log(f"INVENTORY DELETE: {INV_BASE}/{fid}")
    try:
        # The route refuses a JSON content type with no body (HTTP 400 FST_ERR_CTP_EMPTY_JSON_BODY).
        client.delete(f"{INV_BASE}/{fid}", json_body={})
    except S1APIError as e:
        _log(f"INVENTORY DELETE FAILED: HTTP {e.status} {e}")
        _log(f"Manual cleanup: saved filter id={fid}")
        return 14
    _log("INVENTORY DELETE ok")
    time.sleep(1)
    if _inv_list(client, fid, scope):
        _log(f"INVENTORY VERIFY FAILED: filter {fid} still present after delete")
        return 15
    _log("INVENTORY VERIFY ok: filter removed (0 hits by id)")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--account-id", help="create the filters at this account")
    ap.add_argument("--site-id", help="create the filters at this site")
    ap.add_argument("--keep", action="store_true", help="skip delete after run")
    args = ap.parse_args()

    client = S1Client(timeout=30)
    scope = resolve_scope(client, args.account_id, args.site_id)
    _log(f"run_tag={RUN_TAG}  scope={sorted(scope)[0]}")

    dv_rc = dv_lifecycle(client, scope, args.keep)
    inv_rc = inventory_lifecycle(client, scope, args.keep)
    _log(f"RESULT: dv rc={dv_rc}  inventory rc={inv_rc}")
    if dv_rc or inv_rc:
        return dv_rc or inv_rc
    _log("Deep Visibility + Inventory filter lifecycle: CREATE -> LIST -> UPDATE -> DELETE -> VERIFY, ALL OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
