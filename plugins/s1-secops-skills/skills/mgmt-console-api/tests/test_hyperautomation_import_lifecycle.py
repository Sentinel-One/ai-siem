"""
Hyperautomation workflow import lifecycle test, REVERSIBLE.

Builds a minimal workflow JSON from scratch, imports it at one account or
site, verifies it is listed there, then deletes it:

    BUILD   (construct minimal workflow dict in memory)
    IMPORT  POST   /web/api/v2.1/hyper-automate/api/public/workflow-import-export/import?<scope>
    LIST    GET    /web/api/v2.1/hyper-automate/api/public/workflows?workflow_ids=<id>&<scope>
    DELETE  DELETE /web/api/v2.1/hyper-automate/api/v1/workflows/{id}?<scope>
    VERIFY  GET    (expect the workflow absent from the list)

<scope> is the query parameter accountIds=<id> or siteIds=<id>, as the API
spec defines it for these endpoints. An import that names no scope is treated
as global scope and an account- or site-level token gets HTTP 403
"Insufficient permissions". --site-id wins, then --account-id; with neither
flag the token must reach exactly one account, which is used. A 403 is a
failure, not a skip. IMPORT also checks the workflow's scope_level and
scope_id are the requested scope.

The workflow contains only a Manual Trigger and is never activated, so it
cannot fire against live data. Delete is a soft, recoverable delete (the
console offers a "Restore workflow" action). The test deletes only the
workflow it imported, matched by the returned id and the run tag in its
name; existing workflows are never touched. Cleanup runs in a finally block.

Note on token type
------------------
Per the Hyperautomation skill: workflows imported with a Service User token
are invisible to human users in the UI. Use a personal Console User API token
as S1_CONSOLE_API_TOKEN (or in its own keychain profile selected with
S1_PROFILE) for this test if you need the result to be visible in the UI. The test itself verifies the
import programmatically regardless of token type.

Usage
-----
    python tests/test_hyperautomation_import_lifecycle.py --site-id <id>
    python tests/test_hyperautomation_import_lifecycle.py --account-id <id>
    python tests/test_hyperautomation_import_lifecycle.py --site-id <id> --keep

Exit code 0 on success, non-zero on any step failure.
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
WORKFLOW_NAME = f"{RUN_TAG}-wf"

HA_PUBLIC = "/web/api/v2.1/hyper-automate/api/public"
HA_V1 = "/web/api/v2.1/hyper-automate/api/v1"


def _log(msg: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def resolve_scope(client: S1Client, account_id: Optional[str],
                  site_id: Optional[str]) -> Dict[str, str]:
    """Return the query-parameter scope: {"siteIds": id} or {"accountIds": id}."""
    if site_id:
        return {"siteIds": site_id}
    if account_id:
        return {"accountIds": account_id}
    resp = client.get("/web/api/v2.1/accounts", params={"limit": 2})
    accts = resp.get("data") or []
    total = (resp.get("pagination") or {}).get("totalItems") or len(accts)
    if total != 1:
        raise SystemExit(f"token reaches {total} accounts: pass --site-id or --account-id")
    return {"accountIds": str(accts[0]["id"])}


def _build_minimal_workflow(name: str) -> Dict[str, Any]:
    """Build the minimal valid workflow JSON: one Manual Trigger, no downstream actions."""
    return {
        "name": name,
        "description": f"Smoke test. run_tag={RUN_TAG}. Safe to delete.",
        "actions": [
            {
                "action": {
                    "type": "manual_trigger",
                    "tag": "core_action",
                    "connection_id": None,
                    "connection_name": None,
                    "use_connection_name": False,
                    "integration_id": None,
                    "data": {
                        "name": "Manual Trigger",
                        "action_type": "manual_trigger",
                        "trigger_type": "static",
                        "dynamic_properties": {},
                        "static_payload": "{}",
                    },
                    "state": "active",
                    "description": None,
                    "client_data": {
                        "position": {"x": 0.0, "y": 0.0},
                        "dimensions": {"width": 256.0, "height": 100.0},
                        "collapsed": False,
                    },
                    "snippet_workflow_id": None,
                    "snippet_version_id": None,
                },
                "export_id": 0,
                "connected_to": [],
                "parent_action": None,
            }
        ],
    }


def import_workflow(client: S1Client, workflow_json: Dict[str, Any],
                    scope: Dict[str, str]) -> Dict[str, Any]:
    resp = client.post(f"{HA_PUBLIC}/workflow-import-export/import",
                       json_body={"data": workflow_json}, params=scope)
    # The public import response carries the workflow at top level: "id",
    # "version_id", "name", "state", "scope_level", "scope_id".
    if not resp.get("id"):
        raise RuntimeError(f"IMPORT returned no id. Response keys: {sorted(resp)}")
    return resp


def find_own_workflow(client: S1Client, scope: Dict[str, str],
                      workflow_id: str) -> Optional[Dict[str, Any]]:
    """Return this run's workflow, matched by id AND run tag, or None.

    Lists with workflow_ids=<id> at the scope; the list item id and
    workflow.id both equal the id the import returned.
    """
    resp = client.get(f"{HA_PUBLIC}/workflows",
                      params={**scope, "workflow_ids": workflow_id, "limit": 10})
    for item in resp.get("data") or []:
        wf = item.get("workflow") or {}
        wid = wf.get("id") or item.get("id")
        if wid == workflow_id and RUN_TAG in (wf.get("name") or ""):
            return item
    return None


def delete_workflow(client: S1Client, workflow_id: str, scope: Dict[str, str]) -> Any:
    """
    DELETE /api/v1/workflows/{id}?accountIds=<acct> or ?siteIds=<site>  -> 204.

    A soft, recoverable delete (the console offers "Restore workflow"). A 404
    "Object not found" means the id is not under that scope or is already
    deleted. The older POST /workflows/archive returns 500 and is not used.
    """
    return client.delete(f"{HA_V1}/workflows/{workflow_id}", params=scope)


def _verify_gone(client: S1Client, scope: Dict[str, str], workflow_id: str,
                 timeout: int = 30) -> bool:
    deadline = time.time() + timeout
    while True:
        if not find_own_workflow(client, scope, workflow_id):
            return True
        if time.time() >= deadline:
            return False
        time.sleep(3)


def _lifecycle(client: S1Client, scope: Dict[str, str], imported: Dict[str, Any],
               keep: bool) -> int:
    workflow_id = imported["id"]
    want_level = "site" if "siteIds" in scope else "account"
    want_id = next(iter(scope.values()))
    if (imported.get("scope_level") != want_level
            or str(imported.get("scope_id")) != want_id):
        _log(f"IMPORT FAILED: workflow landed at scope_level="
             f"{imported.get('scope_level')!r}, not the requested {want_level}")
        return 2
    _log(f"IMPORT scope ok: scope_level={want_level}  state={imported.get('state')!r}")

    # --- 2. LIST (by id at the scope, name carries the run tag) ---
    time.sleep(2)
    _log(f"LIST: GET {HA_PUBLIC}/workflows?workflow_ids=<id>&<scope>")
    try:
        item = find_own_workflow(client, scope, workflow_id)
    except S1APIError as e:
        _log(f"LIST FAILED: HTTP {e.status} {e}")
        return 3
    if not item:
        _log(f"LIST FAILED: workflow {workflow_id} not listed at its scope")
        return 3
    _log(f"LIST ok: workflow present  state={(item.get('workflow') or {}).get('state')!r}")

    if keep:
        _log(f"KEEP flag set. Leaving workflow {workflow_id} (name={WORKFLOW_NAME!r})")
        return 0

    # --- 3. DELETE ---
    _log(f"DELETE: DELETE {HA_V1}/workflows/{workflow_id}?{sorted(scope)[0]}=<scope>")
    try:
        delete_workflow(client, workflow_id, scope)
    except S1APIError as e:
        _log(f"DELETE FAILED: HTTP {e.status} {e}")
        return 4
    _log("DELETE ok")

    # --- 4. VERIFY (the same read returned it at LIST) ---
    if not _verify_gone(client, scope, workflow_id):
        _log(f"VERIFY FAILED: workflow {workflow_id} still listed after delete")
        return 5
    _log("VERIFY ok: workflow absent from the list after delete")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--account-id", default=None, help="import the workflow at this account")
    ap.add_argument("--site-id", default=None, help="import the workflow at this site")
    ap.add_argument("--keep", action="store_true", help="skip delete after run")
    args = ap.parse_args()

    client = S1Client(timeout=30)
    scope = resolve_scope(client, args.account_id, args.site_id)
    _log(f"tenant={client.base_url}  run_tag={RUN_TAG}  scope={sorted(scope)[0]}")
    _log(f"workflow_name={WORKFLOW_NAME!r}")

    # --- 1. BUILD + IMPORT ---
    wf_json = _build_minimal_workflow(WORKFLOW_NAME)
    _log(f"IMPORT: POST {HA_PUBLIC}/workflow-import-export/import?{sorted(scope)[0]}=<scope>")
    try:
        imported = import_workflow(client, wf_json, scope)
    except S1APIError as e:
        _log(f"IMPORT FAILED: HTTP {e.status} {e}")
        return 1
    workflow_id = imported["id"]
    _log(f"IMPORT ok: workflow_id={workflow_id}  version_id={imported.get('version_id')}")

    rc = 1
    try:
        rc = _lifecycle(client, scope, imported, args.keep)
    finally:
        if rc != 0 and not args.keep:
            # Only this run's workflow: delete by the id the import returned.
            _log(f"CLEANUP (finally): delete workflow {workflow_id}")
            try:
                delete_workflow(client, workflow_id, scope)
            except Exception as e:  # noqa: BLE001 - cleanup must not mask the real error
                _log(f"CLEANUP delete raised {e}")
            try:
                gone = _verify_gone(client, scope, workflow_id)
            except Exception as e:  # noqa: BLE001
                gone = False
                _log(f"CLEANUP read raised {e}")
            _log("CLEANUP ok: workflow absent" if gone else
                 f"CLEANUP FAILED. Manual cleanup: ha_delete_workflow id={workflow_id}")
    if rc == 0:
        _log("Hyperautomation workflow lifecycle: IMPORT -> LIST -> DELETE -> VERIFY, ALL OK")
    return rc


if __name__ == "__main__":
    sys.exit(main())
