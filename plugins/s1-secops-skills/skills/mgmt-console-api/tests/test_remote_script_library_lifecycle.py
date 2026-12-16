"""
RemoteOps script library lifecycle test, REVERSIBLE.

Uploads a benign script to the RemoteOps (Remote Script Orchestration) script
library at one site or account, reads it back, edits its name and
description, deletes it and proves it is gone:

    UPLOAD   POST   /web/api/v2.1/remote-scripts            (multipart/form-data: file + form fields)
    READ     GET    /web/api/v2.1/remote-scripts?ids=<id>&siteIds|accountIds=<scope>
    CONTENT  GET    /web/api/v2.1/remote-scripts/script-content?scriptId=<id>
    EDIT     PUT    /web/api/v2.1/remote-scripts/{id}       (JSON body {"data": {...}})
    DELETE   DELETE /web/api/v2.1/remote-scripts            (body {"filter": {"ids": [<id>], siteIds|accountIds}})
    VERIFY   GET    (expect no row by id, and script-content 404)

The upload is multipart/form-data; a JSON body is refused ("scriptName:
Missing data for required field"). The script is a two-line Linux shell
script that only echoes the run tag. It is never executed: this test never
calls /remote-scripts/execute and touches no endpoint.

Every call names its scope (scopeLevel and scopeId on the upload, siteIds or
accountIds on the reads and the delete), so nothing this test writes is taken
as global scope. A delete that matches no script returns HTTP 400 with the
body {"data": {"affected": 0}}; the test asserts affected == 1 on its own
delete. --site-id wins, then --account-id; with neither flag the token must reach
exactly one account (GET /web/api/v2.1/accounts limit 2, totalItems), which is
used. Otherwise the test exits with a SystemExit message.

Only the script this run uploaded is deleted, matched by the returned id and
the run tag in its name. Cleanup runs in a finally block.

Usage
-----
    python tests/test_remote_script_library_lifecycle.py --site-id <site id>
    python tests/test_remote_script_library_lifecycle.py --account-id <account id>
    python tests/test_remote_script_library_lifecycle.py

Needs Remote Script Orchestration upload, view, edit and delete.

Exit code 0 on full round-trip success, non-zero on any step failure
(2 upload, 3 read, 4 edit, 5 delete, 6 verify, 7 cleanup left the script).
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
SCRIPT_NAME = f"{RUN_TAG}-script"
SCRIPT_BODY = f"#!/bin/sh\necho {RUN_TAG}\n"

RS = "/web/api/v2.1/remote-scripts"
SCRIPT_TYPE = "action"
OS_TYPES = ["linux"]
TIMEOUT_S = 60


def _log(msg: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def resolve_scope(client: S1Client, account_id: Optional[str],
                  site_id: Optional[str]) -> Dict[str, str]:
    """Return {"scopeLevel": "site"|"account", "scopeId": <id>}."""
    if site_id:
        return {"scopeLevel": "site", "scopeId": site_id}
    if account_id:
        return {"scopeLevel": "account", "scopeId": account_id}
    resp = client.get("/web/api/v2.1/accounts", params={"limit": 2})
    accts = resp.get("data") or []
    total = (resp.get("pagination") or {}).get("totalItems") or len(accts)
    if total != 1:
        raise SystemExit(f"token reaches {total} accounts: pass --site-id or --account-id")
    return {"scopeLevel": "account", "scopeId": str(accts[0]["id"])}


def _filter_key(scope: Dict[str, str]) -> str:
    return "siteIds" if scope["scopeLevel"] == "site" else "accountIds"


def upload_script(client: S1Client, scope: Dict[str, str]) -> Dict[str, Any]:
    """Multipart upload. Returns data of the created script; raises S1APIError on >= 400."""
    form = {
        "scriptName": SCRIPT_NAME,
        "scriptType": SCRIPT_TYPE,
        "osTypes": ",".join(OS_TYPES),
        "scopeLevel": scope["scopeLevel"],
        "scopeId": scope["scopeId"],
        "inputRequired": "false",
        "scriptDescription": f"Smoke test. run_tag={RUN_TAG}. Echo only, never executed.",
        "scriptRuntimeTimeoutSeconds": str(TIMEOUT_S),
    }
    files = {"file": (f"{RUN_TAG}.sh", SCRIPT_BODY.encode(), "text/x-sh")}
    # The session carries Content-Type: application/json; None drops it so
    # requests writes the multipart boundary itself.
    resp = client.session.post(client.base_url + RS, data=form, files=files,
                               headers={"Content-Type": None,
                                        "Authorization": client.auth_header_for(RS)},
                               timeout=client.timeout, verify=client.verify_tls)
    try:
        body = resp.json()
    except ValueError:
        body = resp.text[:300]
    if resp.status_code >= 400:
        detail = body
        if isinstance(body, dict):
            detail = (body.get("errors") or [{}])[0].get("detail") or body
        raise S1APIError(resp.status_code, str(detail), body)
    data = (body or {}).get("data") if isinstance(body, dict) else None
    if not isinstance(data, dict) or not data.get("id"):
        raise RuntimeError(f"UPLOAD returned no id (keys={sorted(body) if isinstance(body, dict) else type(body).__name__})")
    return data


def find_own_script(client: S1Client, scope: Dict[str, str], script_id: str) -> Optional[Dict[str, Any]]:
    """This run's script by id AND run tag in its name, or None."""
    resp = client.get(RS, params={"ids": script_id, _filter_key(scope): scope["scopeId"], "limit": 10})
    for row in resp.get("data") or []:
        if str(row.get("id")) == script_id and RUN_TAG in (row.get("scriptName") or ""):
            return row
    return None


def edit_script(client: S1Client, script_id: str, name: str, description: str) -> Dict[str, Any]:
    body = {"data": {
        "scriptName": name,
        "scriptDescription": description,
        "scriptType": SCRIPT_TYPE,
        "osTypes": OS_TYPES,
        "inputRequired": False,
        "inputInstructions": "",
        "inputExample": "",
        "scriptRuntimeTimeoutSeconds": TIMEOUT_S,
    }}
    return client.put(f"{RS}/{script_id}", json_body=body)


def delete_script(client: S1Client, scope: Dict[str, str], script_id: str) -> Any:
    body = {"filter": {"ids": [script_id], _filter_key(scope): [scope["scopeId"]]}}
    resp = client.delete(RS, json_body=body)
    return (resp.get("data") or {}).get("affected")


def script_gone(client: S1Client, scope: Dict[str, str], script_id: str) -> bool:
    if find_own_script(client, scope, script_id):
        return False
    try:
        client.get(f"{RS}/script-content", params={"scriptId": script_id})
    except S1APIError as e:
        return e.status == 404
    return False


def _lifecycle(client: S1Client, scope: Dict[str, str], script_id: str,
               uploaded: Dict[str, Any], state: Dict[str, Any]) -> int:
    if (uploaded.get("scopeLevel") != scope["scopeLevel"]
            or str(uploaded.get("scopeId")) != scope["scopeId"]
            or uploaded.get("scriptName") != SCRIPT_NAME):
        _log(f"UPLOAD FAILED: landed at scopeLevel={uploaded.get('scopeLevel')!r}, "
             f"name match={uploaded.get('scriptName') == SCRIPT_NAME}")
        return 2
    _log(f"UPLOAD scope ok: scopeLevel={scope['scopeLevel']}  scriptType={uploaded.get('scriptType')!r}  "
         f"osTypes={uploaded.get('osTypes')}  version={uploaded.get('version')!r}")

    # --- 2. READ (by id at the scope, and the content) ---
    row = find_own_script(client, scope, script_id)
    if not row:
        _log(f"READ FAILED: script {script_id} not listed at its scope")
        return 3
    try:
        content = (client.get(f"{RS}/script-content", params={"scriptId": script_id})
                   .get("data") or {}).get("scriptContent")
    except S1APIError as e:
        _log(f"READ FAILED: script-content HTTP {e.status} {e}")
        return 3
    if content != SCRIPT_BODY:
        _log("READ FAILED: script-content does not equal the uploaded script")
        return 3
    _log("READ ok: listed by id at its scope; script-content equals the uploaded script")

    # --- 3. EDIT name and description ---
    new_name = f"{SCRIPT_NAME}-edited"
    new_desc = f"Smoke test edited. run_tag={RUN_TAG}."
    _log(f"EDIT: PUT {RS}/{script_id}  name -> {new_name!r}")
    try:
        edit_script(client, script_id, new_name, new_desc)
    except S1APIError as e:
        _log(f"EDIT FAILED: HTTP {e.status} {e}")
        return 4
    row = find_own_script(client, scope, script_id)
    if not row or row.get("scriptName") != new_name or row.get("scriptDescription") != new_desc:
        _log(f"EDIT FAILED: read back name match={bool(row) and row.get('scriptName') == new_name} "
             f"description match={bool(row) and row.get('scriptDescription') == new_desc}")
        return 4
    _log(f"EDIT ok: name and description read back changed  version={row.get('version')!r}")

    # --- 4. DELETE ---
    _log(f"DELETE: DELETE {RS} filter ids=[{script_id}] {_filter_key(scope)}=<scope>")
    try:
        affected = delete_script(client, scope, script_id)
    except S1APIError as e:
        _log(f"DELETE FAILED: HTTP {e.status} {e}")
        return 5
    if affected != 1:
        _log(f"DELETE FAILED: affected={affected}, expected 1")
        return 5
    _log("DELETE ok: affected=1")

    # --- 5. VERIFY ---
    time.sleep(1)
    if not script_gone(client, scope, script_id):
        _log(f"VERIFY FAILED: script {script_id} still listed or its content still readable")
        return 6
    state["deleted"] = True
    _log("VERIFY ok: no row by id at its scope; script-content returns 404")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--account-id", default=None, help="upload the script at this account")
    ap.add_argument("--site-id", default=None, help="upload the script at this site")
    args = ap.parse_args()

    client = S1Client(timeout=60)
    scope = resolve_scope(client, args.account_id, args.site_id)
    _log(f"tenant={client.base_url}  run_tag={RUN_TAG}  scopeLevel={scope['scopeLevel']}")

    # --- 1. UPLOAD ---
    _log(f"UPLOAD: POST {RS} (multipart) name={SCRIPT_NAME!r} type={SCRIPT_TYPE} os={OS_TYPES}")
    try:
        uploaded = upload_script(client, scope)
    except S1APIError as e:
        _log(f"UPLOAD FAILED: HTTP {e.status} {e}")
        return 2
    script_id = str(uploaded["id"])
    _log(f"UPLOAD ok: script_id={script_id}")

    state: Dict[str, Any] = {"deleted": False}
    rc = 1
    try:
        rc = _lifecycle(client, scope, script_id, uploaded, state)
    finally:
        if not state["deleted"]:
            # Only this run's script: by the id the upload returned.
            _log(f"CLEANUP (finally): delete script {script_id}")
            try:
                delete_script(client, scope, script_id)
            except Exception as e:  # noqa: BLE001 - cleanup must not mask the real error
                _log(f"CLEANUP delete raised {e}")
            try:
                gone = script_gone(client, scope, script_id)
            except Exception as e:  # noqa: BLE001
                gone = False
                _log(f"CLEANUP read raised {e}")
            _log("CLEANUP ok: script gone" if gone else
                 f"CLEANUP FAILED. Manual cleanup: delete remote script {script_id}")
            if not gone:
                rc = rc or 7
    if rc == 0:
        _log("RemoteOps script library lifecycle: UPLOAD -> READ -> EDIT -> DELETE -> VERIFY, ALL OK")
    return rc


if __name__ == "__main__":
    sys.exit(main())
