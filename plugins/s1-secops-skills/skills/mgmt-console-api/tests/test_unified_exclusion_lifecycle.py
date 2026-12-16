"""
Unified Exclusion lifecycle round-trip test, REVERSIBLE.

Exercises the Exclusions v2.1 endpoint surface:

    CREATE  POST   /web/api/v2.1/unified-exclusions
            (filter: {siteIds|accountIds, scopeLevel: site|account, scopeLevelId})
    LIST    GET    /web/api/v2.1/unified-exclusions?ids=<id>&siteIds|accountIds=<scope>
    DELETE  DELETE /web/api/v2.1/unified-exclusions  (body: {data: {exclusions: [{id, type}]}})
    VERIFY  GET    by ids and by name, at the same scope (expect 0 hits)

The exclusion is an EDR path exclusion for a fictional path that will never
exist on a real endpoint. Zero blast radius.

Scope
-----
The create and every list name the site or account. Without it the console
treats the call as global scope, and a site- or account-level token gets a
misleading HTTP 403. Any 403 fails the test: it is never a skip. The DELETE
body takes only exclusion ids and types; the spec gives it no scope filter.

The DELETE runs in a `finally` block, so a failed LIST still cleans up.

Usage
-----
    python tests/test_unified_exclusion_lifecycle.py --site-id <site id>
    python tests/test_unified_exclusion_lifecycle.py --account-id <account id>
    python tests/test_unified_exclusion_lifecycle.py --site-id <id> --keep

With neither flag, the token must reach exactly one account, which is used.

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
EXCLUSION_NAME = f"{RUN_TAG}-exc"

EXCL_BASE = "/web/api/v2.1/unified-exclusions"

# A harmless fictional path, won't match any real file.
SAFE_PATH_VALUE = f"/zzz-smoke-test/{RUN_TAG}/does-not-exist.bin"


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


def create_exclusion(client: S1Client, scope: Dict[str, list]) -> Dict[str, Any]:
    # Confirmed required fields from swagger EDR schema: exclusionName, modeType,
    # osType, reason, threatType, type. pathExclusionType valid: file/folder/subfolders.
    # Path value goes in "value" not "pathValue".
    body = {
        "data": {
            "exclusionName": EXCLUSION_NAME,
            "description": f"Smoke test. run_tag={RUN_TAG}. Safe to delete.",
            "threatType": "EDR",
            "osType": "linux",
            "type": "path",
            "value": SAFE_PATH_VALUE,
            "pathExclusionType": "file",
            "modeType": "suppression",
            "engines": "suppress",   # required when modeType=suppression; mutually exclusive with interactionLevel
            "reason": "internal_testing",
            "recommendation": "NONE",
        },
        "filter": {
            **scope,
            "scopeLevel": "site" if "siteIds" in scope else "account",  # required by live API
            "scopeLevelId": next(iter(scope.values()))[0],  # required for non-tenant scopeLevel
        },
    }
    resp = client.post(EXCL_BASE, json_body=body)
    # POST /unified-exclusions returns data as a list, not a single object.
    items = resp.get("data")
    if isinstance(items, list):
        item = items[0] if items else {}
    else:
        item = items or {}
    if not item.get("id"):
        raise RuntimeError(f"CREATE returned no id. Response: {resp}")
    return item


def list_by_id(client: S1Client, exclusion_id: str, scope: Dict[str, list]) -> List[Dict[str, Any]]:
    params = {"ids": exclusion_id, "limit": 100, **_scope_params(scope)}
    return [h for h in client.iter_items(EXCL_BASE, params=params)
            if h.get("id") == exclusion_id]


def list_by_name(client: S1Client, name_fragment: str, scope: Dict[str, list]) -> List[Dict[str, Any]]:
    params = {"exclusionName__contains": name_fragment, "limit": 100, **_scope_params(scope)}
    return list(client.iter_items(EXCL_BASE, params=params))


def delete_exclusion(client: S1Client, exclusion_id: str) -> Any:
    # DELETE body uses data.exclusions[{id, type}] envelope.
    # type must match the exclusion's pathExclusionType stored value; "suppress" maps to
    # the "path" type identifier in the delete schema.
    body = {
        "data": {
            "exclusions": [{"id": exclusion_id, "type": "path"}]
        }
    }
    return client.delete(EXCL_BASE, json_body=body)


def cleanup(client: S1Client, excl_id: str, scope: Dict[str, list]) -> int:
    """Delete the exclusion and prove it is gone. Returns 0 or an exit code."""
    _log(f"DELETE: exclusion_id={excl_id}")
    try:
        del_resp = delete_exclusion(client, excl_id)
    except S1APIError as e:
        _log(f"DELETE FAILED: HTTP {e.status} {e}")
        _log(f"Manual cleanup: exclusion_id={excl_id}")
        return 3
    affected = (del_resp.get("data") or {}).get("affected")
    _log(f"DELETE ok: affected={affected}")

    time.sleep(1)
    remaining = list_by_id(client, excl_id, scope) + [
        h for h in list_by_name(client, RUN_TAG, scope) if h.get("id") == excl_id]
    if remaining:
        _log(f"VERIFY FAILED: exclusion {excl_id} still present after delete")
        return 4
    _log("VERIFY ok: exclusion removed")
    if affected != 1:
        _log(f"DELETE FAILED: expected affected=1, got {affected}")
        return 3
    return 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--account-id", help="create the exclusion at this account")
    ap.add_argument("--site-id", help="create the exclusion at this site")
    ap.add_argument("--keep", action="store_true", help="skip delete after run")
    args = ap.parse_args()

    client = S1Client(timeout=30)
    scope = resolve_scope(client, args.account_id, args.site_id)
    _log(f"tenant={client.base_url}  run_tag={RUN_TAG}  scope={sorted(scope)[0]}")
    _log(f"exclusion_name={EXCLUSION_NAME!r}")

    # --- 1. CREATE ---
    _log(f"CREATE: POST {EXCL_BASE}")
    try:
        created = create_exclusion(client, scope)
    except S1APIError as e:
        _log(f"CREATE FAILED: HTTP {e.status} {e}")
        return 1
    excl_id = created["id"]
    _log(f"CREATE ok: exclusion_id={excl_id}  name={created.get('exclusionName')!r}")

    rc = 0
    try:
        # --- 2. LIST (ids, at the same scope) ---
        time.sleep(1)
        _log(f"LIST: GET {EXCL_BASE}?ids={excl_id}")
        hits = list_by_id(client, excl_id, scope)
        list_ok = any(h.get("exclusionName") == EXCLUSION_NAME for h in hits)
        if not list_ok:
            _log(f"LIST FAILED: exclusion_id={excl_id} not listed at its scope "
                 f"({len(hits)} hit(s))")
            rc = 2
        else:
            _log(f"LIST ok: {len(hits)} hit(s); created exclusion present")
    finally:
        # --- 3/4. DELETE + VERIFY ---
        if args.keep:
            _log(f"KEEP flag set. Leaving exclusion {excl_id} (name={EXCLUSION_NAME!r})")
        else:
            rc = cleanup(client, excl_id, scope) or rc

    if rc:
        return rc
    _log("Unified exclusion lifecycle: CREATE → LIST → DELETE → VERIFY, ALL OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
