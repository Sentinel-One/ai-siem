"""
Blocklist (restrictions) lifecycle round-trip test, REVERSIBLE.

Exercises the Restrictions v2.1 endpoint surface at one site or account:

    CREATE  POST   /web/api/v2.1/restrictions
            (body: {data: {type: black_hash, osType, value, description}, filter: {siteIds|accountIds}})
    LIST    GET    /web/api/v2.1/restrictions?value=<sha1>&siteIds|accountIds=<scope>
    LIST    GET    /web/api/v2.1/restrictions?ids=<id>&siteIds|accountIds=<scope>
    DELETE  DELETE /web/api/v2.1/restrictions  (body: {data: {ids: [<id>], type: black_hash}})
    VERIFY  GET    by ids and by value, at the same scope (expect 0 hits)

The blocklist entry is a SHA1 derived from the run tag (the SHA1 of the run
tag string), so it names no real file and blocks nothing. The description
carries the run tag.

Scope
-----
The create and every list name the site or account. Without it the console
treats the call as global scope, and a site- or account-level token gets a
misleading HTTP 403. Any 403 fails the test: it is never a skip. The DELETE
body takes only the entry id and type; the spec gives it no scope filter, so
the id comes from this run's create and is checked against the run tag first.

The DELETE runs in a `finally` block, so a failed LIST still cleans up.

Usage
-----
    python tests/test_restriction_lifecycle.py --site-id <site id>
    python tests/test_restriction_lifecycle.py --account-id <account id>
    python tests/test_restriction_lifecycle.py --site-id <id> --keep    # leave the entry

With neither flag, the token must reach exactly one account, which is used.

Exit codes: 0 full round trip, 1 create failed, 2 list failed, 3 delete
failed, 4 entry still present after delete.
"""
from __future__ import annotations

import argparse
import hashlib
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
# Synthetic SHA1: the hash of the run tag string, never a real file hash.
RUN_SHA1 = hashlib.sha1(RUN_TAG.encode("utf-8")).hexdigest()
DESCRIPTION = f"Smoke test. run_tag={RUN_TAG}. Safe to delete."

BASE = "/web/api/v2.1/restrictions"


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


def create_entry(client: S1Client, scope: Dict[str, list]) -> Dict[str, Any]:
    body = {
        "data": {
            "type": "black_hash",
            "osType": "windows",
            "value": RUN_SHA1,
            "description": DESCRIPTION,
        },
        "filter": scope,
    }
    resp = client.post(BASE, json_body=body)
    data = resp.get("data")
    item = (data[0] if data else {}) if isinstance(data, list) else (data or {})
    if not item.get("id"):
        raise RuntimeError(f"CREATE returned no id. Response keys: {sorted(resp)}")
    return item


def _mine(items: List[Dict[str, Any]], entry_id: Optional[str] = None) -> List[Dict[str, Any]]:
    """Entries this run created: run-tag SHA1 (and the id, when given)."""
    return [h for h in items
            if (h.get("value") or "").lower() == RUN_SHA1
            and (entry_id is None or h.get("id") == entry_id)]


def list_by_value(client: S1Client, scope: Dict[str, list]) -> List[Dict[str, Any]]:
    params = {"value": RUN_SHA1, "type": "black_hash", "limit": 100, **_scope_params(scope)}
    return list(client.iter_items(BASE, params=params))


def list_by_id(client: S1Client, entry_id: str, scope: Dict[str, list]) -> List[Dict[str, Any]]:
    params = {"ids": entry_id, "limit": 100, **_scope_params(scope)}
    return [h for h in client.iter_items(BASE, params=params) if h.get("id") == entry_id]


def cleanup(client: S1Client, entry_id: str, scope: Dict[str, list]) -> int:
    """Delete the entry and prove it is gone. Returns 0 or an exit code."""
    _log(f"DELETE: restriction_id={entry_id}")
    try:
        del_resp = client.delete(BASE, json_body={"data": {"ids": [entry_id], "type": "black_hash"}})
    except S1APIError as e:
        _log(f"DELETE FAILED: HTTP {e.status} {e}")
        _log(f"Manual cleanup: restriction_id={entry_id}")
        return 3
    affected = (del_resp.get("data") or {}).get("affected")
    _log(f"DELETE ok: affected={affected}")

    time.sleep(1)
    remaining = list_by_id(client, entry_id, scope) + _mine(list_by_value(client, scope))
    if remaining:
        _log(f"VERIFY FAILED: restriction {entry_id} still present after delete "
             f"({len(remaining)} hit(s))")
        return 4
    _log("VERIFY ok: restriction removed (0 hits by id, 0 by value)")
    if affected is not None and affected != 1:
        _log(f"DELETE FAILED: expected affected=1, got {affected}")
        return 3
    return 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--account-id", help="create the blocklist entry at this account")
    ap.add_argument("--site-id", help="create the blocklist entry at this site")
    ap.add_argument("--keep", action="store_true", help="skip delete after run")
    args = ap.parse_args()

    client = S1Client(timeout=30)
    scope = resolve_scope(client, args.account_id, args.site_id)
    _log(f"run_tag={RUN_TAG}  scope={sorted(scope)[0]}  sha1=sha1(run_tag)")

    # Precondition: nothing at this scope carries the run-tag SHA1 yet.
    pre = _mine(list_by_value(client, scope))
    if pre:
        _log(f"PRECONDITION FAILED: {len(pre)} entry(ies) already carry the run-tag SHA1")
        return 1

    # --- 1. CREATE ---
    _log(f"CREATE: POST {BASE} type=black_hash osType=windows")
    try:
        created = create_entry(client, scope)
    except S1APIError as e:
        _log(f"CREATE FAILED: HTTP {e.status} {e}")
        return 1
    entry_id = created["id"]
    _log(f"CREATE ok: restriction_id={entry_id}")

    rc = 0
    try:
        # --- 2. LIST by value and by id, at the same scope ---
        time.sleep(1)
        _log(f"LIST: GET {BASE}?value=<run sha1>")
        by_value = _mine(list_by_value(client, scope), entry_id)
        by_id = list_by_id(client, entry_id, scope)
        desc_ok = any(RUN_TAG in (h.get("description") or "") for h in by_id)
        if len(by_value) != 1 or len(by_id) != 1 or not desc_ok:
            _log(f"LIST FAILED: by value {len(by_value)} hit(s), by id {len(by_id)} hit(s), "
                 f"run tag in description={desc_ok}")
            rc = 2
        else:
            _log(f"LIST ok: listed by value and by id; type={by_id[0].get('type')} "
                 f"osType={by_id[0].get('osType')} "
                 f"scope={sorted((by_id[0].get('scope') or {}).keys())}")
    finally:
        # --- 3/4. DELETE + VERIFY ---
        if args.keep:
            _log(f"KEEP flag set. Leaving restriction {entry_id}")
        else:
            rc = cleanup(client, entry_id, scope) or rc

    if rc:
        return rc
    _log("Restriction lifecycle: CREATE -> LIST -> DELETE -> VERIFY, ALL OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
