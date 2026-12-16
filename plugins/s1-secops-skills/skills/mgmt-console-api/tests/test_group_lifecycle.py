"""
Static group lifecycle round-trip test, REVERSIBLE.

Exercises the Groups v2.1 endpoint surface in one site:

    CREATE  POST   /web/api/v2.1/groups            (body: {data: {name, siteId, inherits: true, description}})
    READ    GET    /web/api/v2.1/groups/{group_id}
    LIST    GET    /web/api/v2.1/groups?groupIds=<id>&siteIds=<site>   (the list takes groupIds, not ids)
    RENAME  PUT    /web/api/v2.1/groups/{group_id} (body: {data: {name}})
    DELETE  DELETE /web/api/v2.1/groups/{group_id}
    VERIFY  GET    by groupIds and by name, in the same site (expect 0 hits)

The group is STATIC (no filterId), inherits the site policy, and no agent is
moved into it, so it changes no endpoint. The test checks it holds 0 agents
before deleting it.

Scope
-----
A group always lives in a site. --site-id names it. With --account-id, or
with neither flag (the token must then reach exactly one account), the
account must hold exactly one site, which is used; otherwise the test exits
non-zero and asks for --site-id. Every list names the site.

The DELETE runs in a `finally` block, so a failed READ, LIST or RENAME still
cleans up.

Usage
-----
    python tests/test_group_lifecycle.py --site-id <site id>
    python tests/test_group_lifecycle.py --account-id <account id>   # account with one site
    python tests/test_group_lifecycle.py --site-id <id> --keep       # leave the group

Exit codes: 0 full round trip, 1 create failed, 2 read or list failed,
3 rename failed, 4 delete failed, 5 group still present after delete.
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
GROUP_NAME = f"{RUN_TAG}-group"
GROUP_NAME_RENAMED = f"{GROUP_NAME}-renamed"

BASE = "/web/api/v2.1/groups"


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


def resolve_site(client: S1Client, scope: Dict[str, list]) -> str:
    """A group lives in a site: the named site, or the account's only site."""
    if "siteIds" in scope:
        return scope["siteIds"][0]
    resp = client.get("/web/api/v2.1/sites",
                      params={"accountIds": scope["accountIds"][0], "limit": 2})
    sites = (resp.get("data") or {}).get("sites") or []
    total = (resp.get("pagination") or {}).get("totalItems") or len(sites)
    if total != 1:
        raise SystemExit(f"a group lives in a site and the account holds {total} sites: "
                         f"pass --site-id")
    return sites[0]["id"]


def list_by_id(client: S1Client, group_id: str, site_id: str) -> List[Dict[str, Any]]:
    params = {"groupIds": group_id, "siteIds": site_id, "limit": 50}
    return [g for g in client.iter_items(BASE, params=params) if g.get("id") == group_id]


def list_by_name(client: S1Client, site_id: str) -> List[Dict[str, Any]]:
    params = {"query": RUN_TAG, "siteIds": site_id, "limit": 50}
    return [g for g in client.iter_items(BASE, params=params)
            if RUN_TAG in (g.get("name") or "")]


def cleanup(client: S1Client, group_id: str, site_id: str) -> int:
    """Delete the group and prove it is gone. Returns 0 or an exit code."""
    _log(f"DELETE: {BASE}/{group_id}")
    try:
        del_resp = client.delete(f"{BASE}/{group_id}")
    except S1APIError as e:
        _log(f"DELETE FAILED: HTTP {e.status} {e}")
        _log(f"Manual cleanup: group_id={group_id}")
        return 4
    _log(f"DELETE ok: success={(del_resp.get('data') or {}).get('success')}")

    time.sleep(1)
    remaining = list_by_id(client, group_id, site_id) + [
        g for g in list_by_name(client, site_id) if g.get("id") == group_id]
    if remaining:
        _log(f"VERIFY FAILED: group {group_id} still present after delete")
        return 5
    try:
        client.get(f"{BASE}/{group_id}")
        _log(f"VERIFY FAILED: GET {BASE}/{group_id} still answers after delete")
        return 5
    except S1APIError as e:
        _log(f"VERIFY ok: group removed (0 hits by id and name; GET by id HTTP {e.status})")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--account-id", help="use this account's only site")
    ap.add_argument("--site-id", help="create the group in this site")
    ap.add_argument("--keep", action="store_true", help="skip delete after run")
    args = ap.parse_args()

    client = S1Client(timeout=30)
    scope = resolve_scope(client, args.account_id, args.site_id)
    site_id = resolve_site(client, scope)
    _log(f"run_tag={RUN_TAG}  scope={sorted(scope)[0]}  group lives in a site")

    # --- 1. CREATE (static: no filterId; inherits the site policy) ---
    body = {"data": {"name": GROUP_NAME, "siteId": site_id, "inherits": True,
                     "description": f"Smoke test. run_tag={RUN_TAG}. Safe to delete."}}
    _log(f"CREATE: POST {BASE} name={GROUP_NAME!r} static, inherits=true")
    try:
        created = client.post(BASE, json_body=body).get("data") or {}
    except S1APIError as e:
        _log(f"CREATE FAILED: HTTP {e.status} {e}")
        return 1
    group_id = created.get("id")
    if not group_id:
        _log("CREATE FAILED: response carried no group id")
        return 1
    _log(f"CREATE ok: group_id={group_id} type={created.get('type')} "
         f"totalAgents={created.get('totalAgents')}")

    rc = 0
    try:
        # --- 2. READ + LIST ---
        time.sleep(1)
        got = client.get(f"{BASE}/{group_id}").get("data") or {}
        listed = list_by_id(client, group_id, site_id)
        read_ok = (got.get("id") == group_id and got.get("name") == GROUP_NAME
                   and got.get("siteId") == site_id and got.get("type") == "static"
                   and not got.get("filterId"))
        if not read_ok or len(listed) != 1:
            _log(f"READ/LIST FAILED: read ok={read_ok} (type={got.get('type')}), "
                 f"listed {len(listed)} hit(s)")
            rc = 2
        else:
            _log(f"READ ok: name matches, type=static, no filterId; LIST ok: 1 hit by id")

        # --- 3. RENAME ---
        if not rc:
            _log(f"RENAME: PUT {BASE}/{group_id} name -> {GROUP_NAME_RENAMED!r}")
            try:
                client.put(f"{BASE}/{group_id}", json_body={"data": {"name": GROUP_NAME_RENAMED}})
                after = client.get(f"{BASE}/{group_id}").get("data") or {}
                if after.get("name") != GROUP_NAME_RENAMED:
                    _log("RENAME FAILED: read-back name does not match")
                    rc = 3
                elif after.get("type") != "static" or (after.get("totalAgents") or 0) != 0:
                    _log(f"RENAME FAILED: type={after.get('type')} "
                         f"totalAgents={after.get('totalAgents')} after rename")
                    rc = 3
                else:
                    _log("RENAME ok: read-back name matches; still static with 0 agents")
            except S1APIError as e:
                _log(f"RENAME FAILED: HTTP {e.status} {e}")
                rc = 3
    finally:
        # --- 4/5. DELETE + VERIFY ---
        if args.keep:
            _log(f"KEEP flag set. Leaving group {group_id}")
        else:
            rc = cleanup(client, group_id, site_id) or rc

    if rc:
        return rc
    _log("Group lifecycle: CREATE -> READ -> LIST -> RENAME -> DELETE -> VERIFY, ALL OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
