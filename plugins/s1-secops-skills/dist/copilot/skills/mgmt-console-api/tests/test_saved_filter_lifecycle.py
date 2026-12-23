"""
Saved-filter lifecycle round-trip test, REVERSIBLE.

Demonstrates that the skill can exercise CREATE → UPDATE → LIST → DELETE →
VERIFY for a console "saved filter" (Filters tag) without leaving state
behind.

    CREATE  POST   /web/api/v2.1/filters      (body: {data: {name, filterFields}, filter: {accountIds|siteIds}})
    LIST    GET    /web/api/v2.1/filters?ids=<id>&accountIds|siteIds=<scope>
    UPDATE  PUT    /web/api/v2.1/filters/{filter_id}
    DELETE  DELETE /web/api/v2.1/filters/{filter_id}
    VERIFY  GET    /web/api/v2.1/filters?ids=<id>&accountIds|siteIds=<scope>

A saved filter is an Endpoints saved-search definition filed at the account or
site it is created in. It has no protection or detection impact.

The create MUST name its scope in a top-level `filter` (accountIds or siteIds).
Without it the console treats the create as global scope: an account- or
site-level token gets HTTP 403 4030020 "This operation is limited to Admin
users", even when its role is Admin.

Usage
-----
    python tests/test_saved_filter_lifecycle.py --site-id <site id>
    python tests/test_saved_filter_lifecycle.py --account-id <account id>
    python tests/test_saved_filter_lifecycle.py --site-id <id> --keep    # leave the filter

With neither flag, the token must reach exactly one account, which is used.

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

from s1_client import S1Client, S1APIError  # noqa: E402


RUN_TAG = f"smoke-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}-{uuid.uuid4().hex[:8]}"
FILTER_NAME = f"{RUN_TAG}-filter"


def _log(msg: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def create_filter(client: S1Client, name: str, scope: Dict[str, list]) -> str:
    # Minimal non-matching filter: a harmless UUID that won't match any agent.
    body = {
        "data": {
            "name": name,
            "filterFields": {
                "computerName__contains": f"zz-no-match-{uuid.uuid4().hex[:6]}",
            },
        },
        "filter": scope,
    }
    resp = client.post("/web/api/v2.1/filters", json_body=body)
    data = resp.get("data") or {}
    fid = data.get("id")
    if not fid:
        raise RuntimeError(f"CREATE returned no id. Response: {resp}")
    return fid


def update_filter(client: S1Client, filter_id: str, new_name: str) -> None:
    body = {
        "data": {
            "name": new_name,
            "filterFields": {
                "computerName__contains": f"zz-no-match-{uuid.uuid4().hex[:6]}",
            },
        },
    }
    client.put(f"/web/api/v2.1/filters/{filter_id}", json_body=body)


def list_by_id(client: S1Client, filter_id: str, scope: Dict[str, list]) -> list:
    params = {"ids": filter_id, "limit": 50}
    params.update({k: ",".join(v) for k, v in scope.items()})
    return list(client.iter_items("/web/api/v2.1/filters", params=params))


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


def delete_filter(client: S1Client, filter_id: str) -> Dict[str, Any]:
    return client.delete(f"/web/api/v2.1/filters/{filter_id}")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--keep", action="store_true",
                    help="do not delete the test filter after")
    ap.add_argument("--account-id", help="create the filter at this account")
    ap.add_argument("--site-id", help="create the filter at this site")
    args = ap.parse_args()

    client = S1Client(timeout=30)
    scope = resolve_scope(client, args.account_id, args.site_id)
    _log(f"tenant={client.base_url}  run_tag={RUN_TAG}  scope={sorted(scope)[0]}")

    # --- 1. CREATE ---
    _log(f"CREATE: POST /filters name={FILTER_NAME!r}")
    try:
        fid = create_filter(client, FILTER_NAME, scope)
    except S1APIError as e:
        _log(f"CREATE FAILED: HTTP {e.status} {e}")
        return 2
    _log(f"CREATE ok: filter_id={fid}")

    # --- 2. LIST (ids, at the same scope) ---
    time.sleep(1)
    _log(f"LIST: filters where ids={fid}")
    hits = list_by_id(client, fid, scope)
    if not any(h.get("id") == fid for h in hits) or not any(h.get("name") == FILTER_NAME for h in hits):
        _log(f"LIST FAILED: created filter {fid} not listed at its scope")
        _log(f"Hits ({len(hits)}): {[h.get('id') for h in hits]}")
        # don't bail out: cleanup below will still remove it
        list_ok = False
    else:
        list_ok = True
        _log(f"LIST ok: {len(hits)} hit(s); created filter present")

    # --- 3. UPDATE ---
    new_name = f"{FILTER_NAME}-updated"
    _log(f"UPDATE: PUT /filters/{fid}  name -> {new_name!r}")
    try:
        update_filter(client, fid, new_name)
    except S1APIError as e:
        _log(f"UPDATE FAILED: HTTP {e.status} {e}")
        _log(f"Manual cleanup: filter_id={fid}")
        return 3
    _log("UPDATE ok")

    # --- 4. DELETE ---
    if args.keep:
        _log(f"KEEP flag set. Leaving filter {fid} (name={new_name!r})")
        return 0

    _log(f"DELETE: /filters/{fid}")
    try:
        del_resp = delete_filter(client, fid)
    except S1APIError as e:
        _log(f"DELETE FAILED: HTTP {e.status} {e}")
        _log(f"Manual cleanup: filter_id={fid}")
        return 4
    affected = (del_resp.get("data") or {}).get("affected")
    _log(f"DELETE ok: affected={affected}")

    # --- 5. VERIFY ---
    time.sleep(1)
    remaining = [h for h in list_by_id(client, fid, scope)
                 if h.get("id") == fid]
    if remaining:
        _log(f"VERIFY FAILED: filter {fid} still present after delete")
        return 5
    _log("VERIFY ok: filter removed")

    if not list_ok:
        _log("LIST stage failed earlier: the created filter was not listed at its scope.")
        return 6

    _log("Saved-filter lifecycle: CREATE → LIST → UPDATE → DELETE → VERIFY, ALL OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
