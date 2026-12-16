"""
Threat triage lifecycle test on one existing threat, REVERSIBLE.

Exercises the Threats and Threat Notes v2.1 write surface on a threat that
already exists in the scope, and puts every changed value back:

    FIND     GET    /web/api/v2.1/threats?siteIds|accountIds=<scope>          (no threat: exit 1)
    NOTE     POST   /web/api/v2.1/threats/notes
             (body: {data: {text}, filter: {ids: [<threat>], siteIds|accountIds}})
    READ     GET    /web/api/v2.1/threats/{threat_id}/notes                     (note found by run tag)
    EDIT     PUT    /web/api/v2.1/threats/{threat_id}/notes/{note_id}           (body: {data: {text}})
    DELETE   DELETE /web/api/v2.1/threats/{threat_id}/notes/{note_id}
    VERIFY   GET    /web/api/v2.1/threats/{threat_id}/notes                     (note id gone)
    VERDICT  POST   /web/api/v2.1/threats/analyst-verdict
             (body: {data: {analystVerdict}, filter: {ids: [<threat>], siteIds|accountIds}})
    STATUS   POST   /web/api/v2.1/threats/incident
             (body: {data: {incidentStatus}, filter: {ids: [<threat>], siteIds|accountIds}})
    RESTORE  the same two POSTs with the original values, then read back

The threat's original analystVerdict and incidentStatus are read first. The
new values are chosen to stay away from closing values: the verdict moves to
"suspicious" (or "undefined" when it already is suspicious) and the status to
"in_progress" (or "unresolved" when it already is in progress). The restore
runs in a `finally` block and is proven by reading the threat back: the test
fails unless both values equal the originals exactly. The note carries the
run tag and is deleted by the id this run found for it; no other note is
touched.

Threat choice: --threat-id when given (it must be listed in the scope),
else the newest threat with incidentStatus "unresolved", else the newest
threat in the scope.

Scope
-----
The threat search and every write name the site or account (writes also name
the threat id in `filter.ids`). Without a scope the console treats a write as
global scope, and a site- or account-level token gets a misleading HTTP 403.
Any 403 fails the test: it is never a skip. When the scope holds no threat
the test exits 1 with "no threat in scope"; it never looks outside the scope.

Usage
-----
    python tests/test_threat_triage_lifecycle.py --site-id <site id>
    python tests/test_threat_triage_lifecycle.py --account-id <account id>
    python tests/test_threat_triage_lifecycle.py --account-id <id> --threat-id <threat id>

With neither flag, the token must reach exactly one account, which is used.

Exit codes: 0 full round trip and exact restore, 1 no threat in scope,
2 note create failed, 3 note read or edit failed, 4 note delete failed or
note still present, 5 verdict or status change failed, 6 restore failed or
read-back differs from the original values.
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
NOTE_TEXT = f"Smoke test note. run_tag={RUN_TAG}. Safe to delete."
NOTE_TEXT_EDITED = f"Smoke test note, edited. run_tag={RUN_TAG}. Safe to delete."

THREATS = "/web/api/v2.1/threats"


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


def _poll(read, done, timeout: float = 30.0):
    """Re-read until done(result) or timeout; returns the last result."""
    deadline = time.time() + timeout
    while True:
        result = read()
        if done(result) or time.time() >= deadline:
            return result
        time.sleep(1)


def find_threat(client: S1Client, scope: Dict[str, list],
                threat_id: Optional[str]) -> Optional[Dict[str, Any]]:
    params = {"limit": 50, "sortBy": "createdAt", "sortOrder": "desc", **_scope_params(scope)}
    if threat_id:
        params["ids"] = threat_id
    resp = client.get(THREATS, params=params)
    threats = resp.get("data") or []
    total = (resp.get("pagination") or {}).get("totalItems")
    _log(f"FIND: {total} threat(s) in scope")
    if threat_id:
        return next((t for t in threats if t.get("id") == threat_id), None)
    unresolved = [t for t in threats
                  if (t.get("threatInfo") or {}).get("incidentStatus") == "unresolved"]
    return (unresolved or threats or [None])[0]


def read_state(client: S1Client, threat_id: str, scope: Dict[str, list]) -> Dict[str, Any]:
    resp = client.get(THREATS, params={"ids": threat_id, **_scope_params(scope)})
    hit = next((t for t in resp.get("data") or [] if t.get("id") == threat_id), None)
    info = (hit or {}).get("threatInfo") or {}
    return {"analystVerdict": info.get("analystVerdict"),
            "incidentStatus": info.get("incidentStatus")}


def _filter(threat_id: str, scope: Dict[str, list]) -> Dict[str, Any]:
    return {"ids": [threat_id], **scope}


def set_verdict(client: S1Client, threat_id: str, scope: Dict[str, list], verdict: str) -> Any:
    resp = client.post(f"{THREATS}/analyst-verdict", json_body={
        "data": {"analystVerdict": verdict}, "filter": _filter(threat_id, scope)})
    return (resp.get("data") or {}).get("affected")


def set_status(client: S1Client, threat_id: str, scope: Dict[str, list], status: str) -> Any:
    resp = client.post(f"{THREATS}/incident", json_body={
        "data": {"incidentStatus": status}, "filter": _filter(threat_id, scope)})
    return (resp.get("data") or {}).get("affected")


def list_notes(client: S1Client, threat_id: str) -> List[Dict[str, Any]]:
    return list(client.iter_items(f"{THREATS}/{threat_id}/notes", params={"limit": 100}))


def run_notes(client: S1Client, threat_id: str, scope: Dict[str, list]) -> int:
    _log("NOTE CREATE: POST /threats/notes (filter ids=[threat] + scope)")
    try:
        resp = client.post(f"{THREATS}/notes", json_body={
            "data": {"text": NOTE_TEXT}, "filter": _filter(threat_id, scope)})
    except S1APIError as e:
        _log(f"NOTE CREATE FAILED: HTTP {e.status} {e}")
        return 2
    _log(f"NOTE CREATE ok: affected={(resp.get('data') or {}).get('affected')}")

    mine = _poll(lambda: [n for n in list_notes(client, threat_id)
                          if RUN_TAG in (n.get("text") or "")], bool)
    if len(mine) != 1 or not mine[0].get("id"):
        _log(f"NOTE READ FAILED: {len(mine)} note(s) with the run tag on the threat")
        rc = 3
        note_id = mine[0].get("id") if len(mine) == 1 else None
    else:
        note_id = mine[0]["id"]
        _log(f"NOTE READ ok: note_id={note_id}")
        rc = 0

    try:
        if not rc:
            _log(f"NOTE EDIT: PUT /threats/{threat_id}/notes/{note_id}")
            try:
                client.put(f"{THREATS}/{threat_id}/notes/{note_id}",
                           json_body={"data": {"text": NOTE_TEXT_EDITED}})
                edited = _poll(lambda: [n for n in list_notes(client, threat_id)
                                        if n.get("id") == note_id],
                               lambda r: len(r) == 1 and r[0].get("text") == NOTE_TEXT_EDITED)
                if len(edited) != 1 or edited[0].get("text") != NOTE_TEXT_EDITED:
                    _log("NOTE EDIT FAILED: read-back text does not match")
                    rc = 3
                else:
                    _log("NOTE EDIT ok: read-back text matches")
            except S1APIError as e:
                _log(f"NOTE EDIT FAILED: HTTP {e.status} {e}")
                rc = 3
    finally:
        rc = delete_note(client, threat_id, note_id) or rc
    return rc


def delete_note(client: S1Client, threat_id: str, note_id: Optional[str]) -> int:
    if not note_id:
        leftovers = [n.get("id") for n in list_notes(client, threat_id)
                     if RUN_TAG in (n.get("text") or "")]
        if leftovers:
            _log(f"Manual cleanup: run-tag note id(s) {leftovers} on threat {threat_id}")
            return 4
        return 0
    _log(f"NOTE DELETE: /threats/{threat_id}/notes/{note_id}")
    try:
        client.delete(f"{THREATS}/{threat_id}/notes/{note_id}")
    except S1APIError as e:
        _log(f"NOTE DELETE FAILED: HTTP {e.status} {e}")
        _log(f"Manual cleanup: note_id={note_id} on threat {threat_id}")
        return 4
    remaining = _poll(lambda: [n for n in list_notes(client, threat_id)
                               if n.get("id") == note_id or RUN_TAG in (n.get("text") or "")],
                      lambda r: not r)
    if remaining:
        _log(f"NOTE VERIFY FAILED: {len(remaining)} run-tag note(s) still present")
        return 4
    _log("NOTE VERIFY ok: note removed")
    return 0


def run_triage(client: S1Client, threat_id: str, scope: Dict[str, list],
               original: Dict[str, Any]) -> int:
    new_verdict = "undefined" if original["analystVerdict"] == "suspicious" else "suspicious"
    new_status = "unresolved" if original["incidentStatus"] == "in_progress" else "in_progress"
    try:
        _log(f"VERDICT: POST /threats/analyst-verdict {original['analystVerdict']} -> {new_verdict}")
        affected = set_verdict(client, threat_id, scope, new_verdict)
        _log(f"STATUS: POST /threats/incident {original['incidentStatus']} -> {new_status}")
        affected_s = set_status(client, threat_id, scope, new_status)
    except S1APIError as e:
        _log(f"VERDICT/STATUS FAILED: HTTP {e.status} {e}")
        return 5
    want = {"analystVerdict": new_verdict, "incidentStatus": new_status}
    got = _poll(lambda: read_state(client, threat_id, scope), lambda s: s == want)
    if got != want:
        _log(f"VERDICT/STATUS FAILED: read-back {got}, expected {want} "
             f"(affected {affected}/{affected_s})")
        return 5
    _log(f"VERDICT/STATUS ok: read-back {got} (affected {affected}/{affected_s})")
    return 0


def restore(client: S1Client, threat_id: str, scope: Dict[str, list],
            original: Dict[str, Any]) -> int:
    _log(f"RESTORE: analystVerdict -> {original['analystVerdict']}, "
         f"incidentStatus -> {original['incidentStatus']}")
    try:
        if read_state(client, threat_id, scope)["analystVerdict"] != original["analystVerdict"]:
            set_verdict(client, threat_id, scope, original["analystVerdict"])
        if read_state(client, threat_id, scope)["incidentStatus"] != original["incidentStatus"]:
            set_status(client, threat_id, scope, original["incidentStatus"])
    except S1APIError as e:
        _log(f"RESTORE FAILED: HTTP {e.status} {e}")
        _log(f"Manual restore: threat {threat_id} to {original}")
        return 6
    got = _poll(lambda: read_state(client, threat_id, scope), lambda s: s == original)
    if got != original:
        _log(f"RESTORE FAILED: read-back {got}, original {original}")
        _log(f"Manual restore: threat {threat_id} to {original}")
        return 6
    _log(f"RESTORE ok: read-back equals the original values {got}")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--account-id", help="use a threat in this account")
    ap.add_argument("--site-id", help="use a threat in this site")
    ap.add_argument("--threat-id", help="use this threat (must be in the scope)")
    args = ap.parse_args()

    client = S1Client(timeout=30)
    scope = resolve_scope(client, args.account_id, args.site_id)
    _log(f"run_tag={RUN_TAG}  scope={sorted(scope)[0]}")

    threat = find_threat(client, scope, args.threat_id)
    if not threat:
        what = f"threat {args.threat_id} is not" if args.threat_id else "no threat is"
        _log(f"NO THREAT IN SCOPE: {what} listed at this {sorted(scope)[0][:-3]}; "
             f"nothing was changed")
        return 1
    threat_id = threat["id"]
    original = read_state(client, threat_id, scope)
    if not original["analystVerdict"] or not original["incidentStatus"]:
        _log(f"FIND FAILED: threat {threat_id} read-back has no verdict/status: {original}")
        return 1
    _log(f"THREAT: threat_id={threat_id} original={original}")

    rc = 0
    try:
        rc = run_notes(client, threat_id, scope)
        rc = run_triage(client, threat_id, scope, original) or rc
    finally:
        rc = restore(client, threat_id, scope, original) or rc

    if rc:
        return rc
    _log("Threat triage lifecycle: NOTE add/read/edit/delete, VERDICT + STATUS set and "
         "restored exactly, ALL OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
