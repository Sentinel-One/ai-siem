"""
Hyperautomation run lifecycle test, REVERSIBLE.

Part 1, integrations and connections:

    LIST     GET    /web/api/v2.1/hyper-automate/api/v1/connections/scope?<scope>      (read only)
    LIST     GET    /web/api/v2.1/hyper-automate/api/v1/integrations/all?<scope>       (read only)
    CREATE   POST   /web/api/v2.1/hyper-automate/api/v1/connections?<scope>
    READ     GET    /web/api/v2.1/hyper-automate/api/v1/connections/{id}?<scope>
    UPDATE   PATCH  /web/api/v2.1/hyper-automate/api/v1/connections/{id}?<scope>   (rename, as the console's Edit Connection does)
    DELETE   DELETE /web/api/v2.1/hyper-automate/api/v1/connections/{id}?<scope>
    VERIFY   (absent from connections/scope, and the connection reads state != active)

The connection is created under an integration whose default connection data
has no authentication type and a fixed host (picked from integrations/all, not
hard-coded), so no credential is sent or stored. Creating a connection does
not call the host. Delete is a soft delete: the connection leaves the scope's
list and reads back with state "disabled".

Part 2, a workflow from import to a completed run:

    IMPORT     POST   .../api/public/workflow-import-export/import?<scope>
    PUBLISH    POST   .../api/v1/workflows/{id}/publish?<scope>            (state inactive)
    ACTIVATE   POST   .../api/public/workflows/{id}/{version_id}/activation?<scope>  (state active)
    RUN        POST   .../api/public/workflow-execution/manual/{id}/{version_id}?<scope>  body {"data": {}}
    STATUS     GET    .../api/public/workflow-execution/{execution_id}?<scope>   until terminal
    OUTPUT     GET    .../api/public/workflow-execution/output/{execution_id}/raw?<scope>
    LIST       GET    .../api/public/workflow-execution?workflow_id=<id>&<scope>
    DEACTIVATE POST   .../api/public/workflows/{id}/deactivate?<scope>
    DELETE     DELETE .../api/v1/workflows/{id}?<scope>
    VERIFY     GET    .../api/public/workflows?workflow_ids=<id>&<scope>   (expect absent)

The workflow is a Manual Trigger followed by one Variable action that sets
run_tag to this run's tag and marks it as output, so the run proves itself by
its execution output. It touches nothing outside the workflow. The run must
end Completed with 2 executed actions, no error actions, and output equal to
the run tag.

<scope> is accountIds=<id> or siteIds=<id>, sent on every call, so nothing
this test writes is taken as global scope. --site-id wins, then --account-id; with neither flag the token must reach
exactly one account (GET /web/api/v2.1/accounts limit 2, totalItems), which is
used. Otherwise the test exits with a SystemExit message.

Only objects this run created are deleted, matched by the returned id and the
run tag in the name. Cleanup runs in a finally block: deactivate and delete
the workflow, delete the connection.

Usage
-----
    python tests/test_hyperautomation_run_lifecycle.py --site-id <site id>
    python tests/test_hyperautomation_run_lifecycle.py --account-id <account id>
    python tests/test_hyperautomation_run_lifecycle.py

Exit code 0 on full success, non-zero on any step failure
(2 list reads, 3 connection, 4 import, 5 publish, 6 activate, 7 run,
8 deactivate, 9 delete or verify, 10 cleanup left something behind).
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
WORKFLOW_NAME = f"{RUN_TAG}-run-wf"
CONNECTION_NAME = f"{RUN_TAG}-conn"

HA_PUBLIC = "/web/api/v2.1/hyper-automate/api/public"
HA_V1 = "/web/api/v2.1/hyper-automate/api/v1"
RUN_TIMEOUT_S = 180
TERMINAL_STATES = {"Completed", "Failed", "Error", "Cancelled", "Canceled", "Stopped", "TimedOut"}


class StepError(RuntimeError):
    def __init__(self, rc: int, msg: str):
        super().__init__(msg)
        self.rc = rc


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


def _scope_level(scope: Dict[str, str]) -> str:
    return "site" if "siteIds" in scope else "account"


def _scope_id(scope: Dict[str, str]) -> str:
    return next(iter(scope.values()))


def _as_list(resp: Any) -> List[Dict[str, Any]]:
    """connections/scope and integrations/all return a bare JSON array."""
    if isinstance(resp, list):
        return resp
    if isinstance(resp, dict) and isinstance(resp.get("data"), list):
        return resp["data"]
    return []


# ----------------------------------------------------------- connections
def list_connections(client: S1Client, scope: Dict[str, str]) -> List[Dict[str, Any]]:
    return _as_list(client.get(f"{HA_V1}/connections/scope", params=scope))


def list_integrations(client: S1Client, scope: Dict[str, str]) -> List[Dict[str, Any]]:
    return _as_list(client.get(f"{HA_V1}/integrations/all", params=scope))


def pick_credential_free_integration(integrations: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """An integration whose default connection has no auth type and a fixed host.

    Webhook (inbound) integrations are skipped: they have no host and open an
    inbound URL while they exist.
    """
    for it in integrations:
        d = it.get("default_connection_data") or {}
        meta = it.get("auth_form_metadata") or {}
        url = d.get("url") or ""
        if (d.get("authentication_type") is None and url and "<<" not in url
                and d.get("protocol") and meta.get("action_type") != "http_trigger"):
            return it
    return None


def create_connection(client: S1Client, scope: Dict[str, str],
                      integration: Dict[str, Any]) -> Dict[str, Any]:
    d = integration.get("default_connection_data") or {}
    body = {"data": {
        "name": CONNECTION_NAME,
        "description": f"Smoke test. run_tag={RUN_TAG}. Safe to delete.",
        "integration_id": integration["id"],
        "scope_id": _scope_id(scope),
        "scope_level": _scope_level(scope),
        "is_default": False,
        "is_pna": False,
        "protocol": d["protocol"],
        "url": d["url"],
        "authentication_type": None,
        "authentication_data": None,
    }}
    resp = client.post(f"{HA_V1}/connections", json_body=body, params=scope)
    if not isinstance(resp, dict) or not resp.get("id"):
        raise StepError(3, f"connection CREATE returned no id (keys={sorted(resp) if isinstance(resp, dict) else type(resp).__name__})")
    return resp


def read_connection(client: S1Client, scope: Dict[str, str], cid: str) -> Dict[str, Any]:
    return client.get(f"{HA_V1}/connections/{cid}", params=scope)


def rename_connection(client: S1Client, scope: Dict[str, str], conn: Dict[str, Any], name: str) -> Dict[str, Any]:
    """PATCH carries the editable fields, as the console's Edit Connection sends them."""
    body = {"data": {k: conn.get(k) for k in (
        "id", "integration_id", "is_default", "url", "protocol", "port",
        "authentication_type", "authentication_data", "is_pna")}}
    body["data"]["name"] = name
    return client.request("PATCH", f"{HA_V1}/connections/{conn['id']}", params=scope, json_body=body)


def delete_connection(client: S1Client, scope: Dict[str, str], cid: str) -> None:
    client.delete(f"{HA_V1}/connections/{cid}", params=scope)


def connection_gone(client: S1Client, scope: Dict[str, str], cid: str) -> bool:
    if any(c.get("id") == cid for c in list_connections(client, scope)):
        return False
    try:
        state = read_connection(client, scope, cid).get("state")
    except S1APIError as e:
        return e.status == 404
    return state != "active"


def connection_part(client: S1Client, scope: Dict[str, str], state: Dict[str, Any]) -> None:
    try:
        conns = list_connections(client, scope)
        integrations = list_integrations(client, scope)
    except S1APIError as e:
        raise StepError(2, f"LIST FAILED: HTTP {e.status} {e}")
    _log(f"LIST ok: connections at scope={len(conns)}  integrations={len(integrations)}")
    if not integrations:
        raise StepError(2, "LIST FAILED: integrations/all returned no integrations")

    integ = pick_credential_free_integration(integrations)
    if not integ:
        raise StepError(3, "CONNECTION FAILED: no integration with a credential-free default "
                           "connection and a fixed host; a connection here needs a secret")
    _log(f"CONNECTION: POST {HA_V1}/connections?{sorted(scope)[0]}=<scope>  "
         f"integration={integ.get('product_key')}  authentication_type=None")
    try:
        created = create_connection(client, scope, integ)
    except S1APIError as e:
        raise StepError(3, f"CONNECTION CREATE FAILED: HTTP {e.status} {e}")
    cid = created["id"]
    state["connection_id"] = cid
    if (created.get("scope_level") != _scope_level(scope)
            or str(created.get("scope_id")) != _scope_id(scope)
            or created.get("name") != CONNECTION_NAME):
        raise StepError(3, f"CONNECTION CREATE FAILED: landed at scope_level="
                           f"{created.get('scope_level')!r} name match={created.get('name') == CONNECTION_NAME}")
    _log(f"CONNECTION CREATE ok: connection_id={cid}  state={created.get('state')!r}")

    got = read_connection(client, scope, cid)
    if got.get("id") != cid or got.get("name") != CONNECTION_NAME or got.get("state") != "active":
        raise StepError(3, f"CONNECTION READ FAILED: id match={got.get('id') == cid} "
                           f"state={got.get('state')!r}")
    if not any(c.get("id") == cid for c in list_connections(client, scope)):
        raise StepError(3, "CONNECTION READ FAILED: not listed in connections/scope")
    _log("CONNECTION READ ok: by id and in connections/scope, state='active', "
         f"authentication_type={got.get('authentication_type')!r}")

    renamed = f"{CONNECTION_NAME}-updated"
    try:
        rename_connection(client, scope, got, renamed)
    except S1APIError as e:
        raise StepError(3, f"CONNECTION UPDATE FAILED: HTTP {e.status} {e}")
    after = read_connection(client, scope, cid)
    if after.get("name") != renamed or after.get("url") != got.get("url"):
        raise StepError(3, f"CONNECTION UPDATE FAILED: read-back name match={after.get('name') == renamed}")
    _log("CONNECTION UPDATE ok: PATCH rename reads back, url unchanged")

    try:
        delete_connection(client, scope, cid)
    except S1APIError as e:
        raise StepError(3, f"CONNECTION DELETE FAILED: HTTP {e.status} {e}")
    if not connection_gone(client, scope, cid):
        raise StepError(3, "CONNECTION VERIFY FAILED: still listed or still active after delete")
    state["connection_id"] = None
    _log("CONNECTION DELETE ok: absent from connections/scope, reads state != 'active'")


# ------------------------------------------------------------- workflow
def _action(export_id: int, typ: str, data: Dict[str, Any], targets: List[int]) -> Dict[str, Any]:
    return {
        "action": {
            "type": typ,
            "tag": "core_action",
            "connection_id": None,
            "connection_name": None,
            "use_connection_name": False,
            "integration_id": None,
            "data": data,
            "state": "active",
            "description": None,
            "client_data": {
                "position": {"x": 0.0, "y": 190.0 * export_id},
                "dimensions": {"width": 256.0, "height": 100.0},
                "collapsed": False,
            },
            "snippet_workflow_id": None,
            "snippet_version_id": None,
        },
        "export_id": export_id,
        "connected_to": [{"target": t, "custom_handle": None} for t in targets],
        "parent_action": None,
    }


def build_workflow() -> Dict[str, Any]:
    """Manual Trigger -> one Variable action whose output is the run tag."""
    trigger = {"name": "Manual Trigger", "action_type": "manual_trigger",
               "trigger_type": "static", "dynamic_properties": {}, "static_payload": "{}"}
    variable = {"name": "Echo Run Tag", "action_type": "variable",
                "variables": [{"name": "run_tag", "value": RUN_TAG,
                               "should_use_as_output": True, "is_secret": False}],
                "variables_scope": "local", "expire_in_unit": None, "expire_in_value": None,
                "expire_method": None, "workflows_acl": None}
    return {
        "name": WORKFLOW_NAME,
        "description": f"Smoke test. run_tag={RUN_TAG}. Safe to delete.",
        "actions": [_action(0, "manual_trigger", trigger, [1]),
                    _action(1, "variable", variable, [])],
    }


def find_own_workflow(client: S1Client, scope: Dict[str, str],
                      workflow_id: str) -> Optional[Dict[str, Any]]:
    """This run's workflow object, matched by id AND run tag, or None."""
    resp = client.get(f"{HA_PUBLIC}/workflows",
                      params={**scope, "workflow_ids": workflow_id, "limit": 10})
    for item in resp.get("data") or []:
        wf = item.get("workflow") or {}
        if (wf.get("id") or item.get("id")) == workflow_id and RUN_TAG in (wf.get("name") or ""):
            return wf
    return None


def wait_state(client: S1Client, scope: Dict[str, str], workflow_id: str,
               want: str, timeout: int = 30) -> Optional[Dict[str, Any]]:
    deadline = time.time() + timeout
    while True:
        wf = find_own_workflow(client, scope, workflow_id)
        if wf and wf.get("state") == want:
            return wf
        if time.time() >= deadline:
            return wf
        time.sleep(2)


def workflow_gone(client: S1Client, scope: Dict[str, str], workflow_id: str,
                  timeout: int = 30) -> bool:
    deadline = time.time() + timeout
    while True:
        if not find_own_workflow(client, scope, workflow_id):
            return True
        if time.time() >= deadline:
            return False
        time.sleep(3)


def workflow_part(client: S1Client, scope: Dict[str, str], state: Dict[str, Any]) -> None:
    q = f"{sorted(scope)[0]}=<scope>"
    _log(f"IMPORT: POST {HA_PUBLIC}/workflow-import-export/import?{q}  name={WORKFLOW_NAME!r}")
    try:
        imp = client.post(f"{HA_PUBLIC}/workflow-import-export/import",
                          json_body={"data": build_workflow()}, params=scope)
    except S1APIError as e:
        raise StepError(4, f"IMPORT FAILED: HTTP {e.status} {e}")
    wid = imp.get("id")
    if not wid:
        raise StepError(4, f"IMPORT FAILED: no id (keys={sorted(imp)})")
    state["workflow_id"] = wid
    if imp.get("scope_level") != _scope_level(scope) or str(imp.get("scope_id")) != _scope_id(scope):
        raise StepError(4, f"IMPORT FAILED: landed at scope_level={imp.get('scope_level')!r}")
    _log(f"IMPORT ok: workflow_id={wid}  version_id={imp.get('version_id')}  state={imp.get('state')!r}")

    # --- PUBLISH ---
    try:
        client.post(f"{HA_V1}/workflows/{wid}/publish", json_body={}, params=scope)
    except S1APIError as e:
        raise StepError(5, f"PUBLISH FAILED: HTTP {e.status} {e}")
    wf = wait_state(client, scope, wid, "inactive")
    if not wf or wf.get("state") != "inactive":
        raise StepError(5, f"PUBLISH FAILED: state={(wf or {}).get('state')!r}, expected 'inactive'")
    version_id = wf.get("version_id") or imp.get("version_id")
    _log(f"PUBLISH ok: state='inactive'  version_id={version_id}")

    # --- ACTIVATE ---
    try:
        client.post(f"{HA_PUBLIC}/workflows/{wid}/{version_id}/activation",
                    json_body={"data": {}}, params=scope)
    except S1APIError as e:
        raise StepError(6, f"ACTIVATE FAILED: HTTP {e.status} {e}")
    state["active"] = True
    wf = wait_state(client, scope, wid, "active")
    if not wf or wf.get("state") != "active":
        raise StepError(6, f"ACTIVATE FAILED: state={(wf or {}).get('state')!r}, expected 'active'")
    version_id = wf.get("version_id") or version_id
    _log(f"ACTIVATE ok: state='active'  version_id={version_id}")

    # --- RUN now ---
    try:
        ex = client.post(f"{HA_PUBLIC}/workflow-execution/manual/{wid}/{version_id}",
                         json_body={"data": {}}, params=scope)
    except S1APIError as e:
        raise StepError(7, f"RUN FAILED: HTTP {e.status} {e}")
    eid = ex.get("id") or (ex.get("data") or {}).get("id")
    if not eid:
        raise StepError(7, f"RUN FAILED: no execution id (keys={sorted(ex)})")
    _log(f"RUN ok: execution_id={eid}  state={ex.get('state')!r}")

    # --- STATUS until terminal ---
    deadline = time.time() + RUN_TIMEOUT_S
    t0 = time.time()
    while True:
        e = client.get(f"{HA_PUBLIC}/workflow-execution/{eid}", params=scope)
        if e.get("state") in TERMINAL_STATES or time.time() >= deadline:
            break
        time.sleep(3)
    summary = {k: e.get(k) for k in ("state", "executed_actions", "error_actions",
                                     "has_execution_output")}
    if e.get("workflow_id") != wid:
        raise StepError(7, "STATUS FAILED: execution belongs to another workflow")
    if e.get("state") != "Completed" or e.get("executed_actions") != 2 or e.get("error_actions"):
        raise StepError(7, f"STATUS FAILED after {int(time.time() - t0)}s: {summary}")
    _log(f"STATUS ok after {int(time.time() - t0)}s: {summary}")

    # --- OUTPUT ---
    try:
        out = client.get(f"{HA_PUBLIC}/workflow-execution/output/{eid}/raw", params=scope)
    except S1APIError as e:
        raise StepError(7, f"OUTPUT FAILED: HTTP {e.status} {e}")
    if (out.get("ExecutionOutput") or {}).get("run_tag") != RUN_TAG:
        raise StepError(7, f"OUTPUT FAILED: ExecutionOutput keys={sorted(out.get('ExecutionOutput') or {})}, "
                           "run_tag does not equal this run's tag")
    _log("OUTPUT ok: ExecutionOutput.run_tag equals the run tag")

    lst = client.get(f"{HA_PUBLIC}/workflow-execution",
                     params={**scope, "workflow_id": wid, "limit": 10})
    rows = [r for r in lst.get("data") or [] if r.get("id") == eid]
    if not rows:
        raise StepError(7, "EXECUTION LIST FAILED: the execution is not listed for its workflow")
    _log(f"EXECUTION LIST ok: execution listed  state={rows[0].get('state')!r}")

    # --- DEACTIVATE ---
    try:
        client.post(f"{HA_PUBLIC}/workflows/{wid}/deactivate", json_body={}, params=scope)
    except S1APIError as e:
        raise StepError(8, f"DEACTIVATE FAILED: HTTP {e.status} {e}")
    wf = find_own_workflow(client, scope, wid)
    if not wf or wf.get("state") == "active":
        raise StepError(8, f"DEACTIVATE FAILED: state={(wf or {}).get('state')!r}")
    state["active"] = False
    _log(f"DEACTIVATE ok: state={wf.get('state')!r}")

    # --- DELETE + VERIFY ---
    try:
        client.delete(f"{HA_V1}/workflows/{wid}", params=scope)
    except S1APIError as e:
        raise StepError(9, f"DELETE FAILED: HTTP {e.status} {e}")
    if not workflow_gone(client, scope, wid):
        raise StepError(9, "VERIFY FAILED: workflow still listed after delete")
    state["workflow_id"] = None
    _log("DELETE ok: workflow absent from the list")


def cleanup(client: S1Client, scope: Dict[str, str], state: Dict[str, Any]) -> bool:
    """Remove what this run created (ids from this run only). True when nothing is left."""
    clean = True
    wid = state.get("workflow_id")
    if wid:
        _log(f"CLEANUP (finally): workflow {wid}")
        try:
            if state.get("active") or (find_own_workflow(client, scope, wid) or {}).get("state") == "active":
                client.post(f"{HA_PUBLIC}/workflows/{wid}/deactivate", json_body={}, params=scope)
        except Exception as e:  # noqa: BLE001 - cleanup must not mask the real error
            _log(f"CLEANUP deactivate raised {e}")
        try:
            client.delete(f"{HA_V1}/workflows/{wid}", params=scope)
        except Exception as e:  # noqa: BLE001
            _log(f"CLEANUP delete raised {e}")
        try:
            gone = workflow_gone(client, scope, wid)
        except Exception as e:  # noqa: BLE001
            gone = False
            _log(f"CLEANUP read raised {e}")
        _log("CLEANUP ok: workflow absent" if gone else
             f"CLEANUP FAILED. Manual cleanup: deactivate and delete workflow {wid}")
        clean = clean and gone
    cid = state.get("connection_id")
    if cid:
        _log(f"CLEANUP (finally): connection {cid}")
        try:
            delete_connection(client, scope, cid)
        except Exception as e:  # noqa: BLE001
            _log(f"CLEANUP connection delete raised {e}")
        try:
            gone = connection_gone(client, scope, cid)
        except Exception as e:  # noqa: BLE001
            gone = False
            _log(f"CLEANUP connection read raised {e}")
        _log("CLEANUP ok: connection deleted" if gone else
             f"CLEANUP FAILED. Manual cleanup: delete connection {cid}")
        clean = clean and gone
    return clean


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--account-id", default=None, help="run at this account")
    ap.add_argument("--site-id", default=None, help="run at this site")
    args = ap.parse_args()

    client = S1Client(timeout=60)
    scope = resolve_scope(client, args.account_id, args.site_id)
    _log(f"tenant={client.base_url}  run_tag={RUN_TAG}  scope={sorted(scope)[0]}")

    state: Dict[str, Any] = {"connection_id": None, "workflow_id": None, "active": False}
    rc = 0
    try:
        for part in (connection_part, workflow_part):
            try:
                part(client, scope, state)
            except StepError as e:
                _log(str(e))
                rc = rc or e.rc
            except S1APIError as e:
                _log(f"{part.__name__} FAILED: HTTP {e.status} {e}")
                rc = rc or 1
    finally:
        if not cleanup(client, scope, state):
            rc = rc or 10
    if rc == 0:
        _log("Hyperautomation run lifecycle: LIST -> CONNECTION CREATE/READ/UPDATE/DELETE -> IMPORT -> "
             "PUBLISH -> ACTIVATE -> RUN -> STATUS -> OUTPUT -> DEACTIVATE -> DELETE, ALL OK")
    return rc


if __name__ == "__main__":
    sys.exit(main())
