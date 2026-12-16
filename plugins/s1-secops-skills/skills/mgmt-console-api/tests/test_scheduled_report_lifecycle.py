"""
Scheduled default-report task lifecycle round-trip, REVERSIBLE.

Exercises /web/api/v2.1/report-tasks CRUD for scheduled reports:

    CREATE  POST  /web/api/v2.1/report-tasks
          body: {data: {name, scheduleType, insightTypes, fromDate, toDate},
                 filter: {siteIds|accountIds: [...]}}
    LIST   GET   /web/api/v2.1/report-tasks?name=<task name>&siteIds|accountIds=<scope>
    UPDATE PUT   /web/api/v2.1/report-tasks/{id}
    CHECK  GET   /web/api/v2.1/report-tasks?ids=<id>&siteIds|accountIds=<scope>  (new name)
    DELETE POST  /web/api/v2.1/reports/delete-tasks
          body: {filter: {ids: [...], siteIds|accountIds: [...]}}   (affected must be 1)
    VERIFY GET   /web/api/v2.1/report-tasks?ids=<id>&siteIds|accountIds=<scope>  (expect 0)
    REPORT GET   /web/api/v2.1/reports?siteIds|accountIds=<scope>  (names starting with the task name)
    DELETE POST  /web/api/v2.1/reports/delete-reports
          body: {filter: {ids: [...], siteIds|accountIds: [...]}}
    VERIFY GET   /web/api/v2.1/reports?ids=<ids>&siteIds|accountIds=<scope>  (expect 0)

Every call names its site or account. Without it the console treats the call
as global scope, and a site- or account-level token gets a misleading HTTP 403.

Quirks worth knowing (baked in):
  * CREATE response is `{data: {success: true}}`: no id returned.
    The new task is found by its unique per-run NAME at the test scope, and
    every later step addresses it by id.
  * DELETE uses `POST /reports/delete-tasks` (not a true DELETE verb), and
    the body wrapper is `filter`, not `data`.
  * The schema requires `fromDate`/`toDate` even for "manually" scheduled
    reports (they're the report's content window, not the run window).
  * Scope fields (`siteIds`, etc.) belong in the top-level `filter`, NOT
    inside `data`; the server rejects them as "Unknown field" if placed
    inside data.

  * Creating a `scheduleType="manually"` task still generates one report
    right away. It is listed under /reports with the task's current name
    (after the UPDATE, the new name), and deleting the task leaves it in
    place, so the test deletes it separately once generation finishes.
  * While any report is generating, CREATE at that account returns HTTP 400
    "A report is still in progress". CREATE retries on that error for up to
    two minutes.

Cleanup runs in a `finally` block once the task id is known: the task is
deleted by id, then every report whose name starts with this run's task name
is deleted by id.

Usage
-----
    python tests/test_scheduled_report_lifecycle.py --site-id <site id>
    python tests/test_scheduled_report_lifecycle.py --account-id <account id>
    python tests/test_scheduled_report_lifecycle.py --site-id <id> --keep

With neither flag, the token must reach exactly one account, which is used.

Exit code 0 on full round-trip success, non-zero on any step failure.
"""
from __future__ import annotations

import argparse
import sys
import time
import uuid
from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import Any, Dict, List, Optional

SCRIPTS_DIR = Path(__file__).resolve().parent.parent / "scripts"
sys.path.insert(0, str(SCRIPTS_DIR))

from s1_client import S1Client, S1APIError  # noqa: E402


RUN_TAG = f"smoke-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}-{uuid.uuid4().hex[:8]}"
TASK_NAME = f"{RUN_TAG}-report"
REPORTS = "/web/api/v2.1/reports"
IN_PROGRESS = "still in progress"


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


def create_task(client: S1Client, name: str, scope: Dict[str, list]) -> Dict[str, Any]:
    now = datetime.now(timezone.utc)
    body = {
        "data": {
            "name": name,
            "scheduleType": "manually",
            "insightTypes": [
                {"report_id_name": "executive_insights", "report_args": []},
            ],
            "fromDate": (now - timedelta(days=1)).isoformat(timespec="seconds"),
            "toDate":   now.isoformat(timespec="seconds"),
        },
        "filter": dict(scope),
    }
    return client.post("/web/api/v2.1/report-tasks", json_body=body)


def list_by_name(client: S1Client, name: str, scope: Dict[str, list]) -> List[Dict[str, Any]]:
    params = {"name": name, "limit": 50, **_scope_params(scope)}
    return [t for t in client.iter_items("/web/api/v2.1/report-tasks", params=params)
            if t.get("name") == name]


def list_by_id(client: S1Client, task_id: str, scope: Dict[str, list]) -> List[Dict[str, Any]]:
    params = {"ids": task_id, "limit": 50, **_scope_params(scope)}
    return [t for t in client.iter_items("/web/api/v2.1/report-tasks", params=params)
            if t.get("id") == task_id]


def update_task(client: S1Client, task_id: str, new_name: str) -> Dict[str, Any]:
    # PUT /report-tasks/{id} uses a different, narrower schema than POST:
    # `insightTypes`, `fromDate`, `toDate`, `scheduleType` are rejected as
    # "Unknown field" in the UPDATE body. Only the mutable metadata fields
    # (name, frequency, day, recipients, attachmentTypes) are accepted. We
    # update `name` as the minimal provable change.
    body = {"data": {"name": new_name}}
    return client.put(f"/web/api/v2.1/report-tasks/{task_id}", json_body=body)


def delete_tasks(client: S1Client, ids: List[str], scope: Dict[str, list]) -> Dict[str, Any]:
    body = {"filter": {"ids": ids, **scope}}
    return client.post("/web/api/v2.1/reports/delete-tasks", json_body=body)


def create_task_with_retry(client: S1Client, name: str, scope: Dict[str, list],
                           wait_s: int = 120) -> Dict[str, Any]:
    deadline = time.time() + wait_s
    while True:
        try:
            return create_task(client, name, scope)
        except S1APIError as e:
            if e.status != 400 or IN_PROGRESS not in str(e) or time.time() > deadline:
                raise
            _log("CREATE: a report is generating at this account; retrying in 15s")
            time.sleep(15)


def list_run_reports(client: S1Client, scope: Dict[str, list], since: str) -> List[Dict[str, Any]]:
    """Generated reports at the scope whose name starts with this run's task name."""
    params = {"createdAt__gte": since, "sortBy": "createdAt", "sortOrder": "desc",
              "limit": 100, **_scope_params(scope)}
    return [r for r in client.iter_items(REPORTS, params=params)
            if str(r.get("name") or "").startswith(TASK_NAME)]


def cleanup_reports(client: S1Client, scope: Dict[str, list], since: str) -> int:
    """Delete the report(s) the task generated and prove they are gone. Returns 0 or an exit code."""
    _log("REPORT: waiting for the generated report")
    reports: List[Dict[str, Any]] = []
    deadline = time.time() + 90
    while time.time() < deadline:
        reports = list_run_reports(client, scope, since)
        if reports and not any(r.get("status") == "in_process" for r in reports):
            break
        time.sleep(5)
    if not reports:
        _log("REPORT: no generated report found within 90s")
        return 0
    ids = [r["id"] for r in reports]
    _log(f"REPORT: {len(ids)} generated report(s), status="
         f"{sorted({str(r.get('status')) for r in reports})}")
    _log(f"DELETE: POST /reports/delete-reports  filter.ids={ids}")
    try:
        dresp = client.post(f"{REPORTS}/delete-reports",
                            json_body={"filter": {"ids": ids, **scope}})
    except S1APIError as e:
        _log(f"DELETE FAILED: HTTP {e.status} {e}")
        _log(f"Manual cleanup: report ids={ids}")
        return 6
    affected = (dresp.get("data") or {}).get("affected")
    _log(f"DELETE ok: affected={affected}")

    time.sleep(1)
    params = {"ids": ",".join(ids), "limit": 100, **_scope_params(scope)}
    left = [r for r in client.iter_items(REPORTS, params=params) if r.get("id") in ids]
    left += [r for r in list_run_reports(client, scope, since) if r.get("id") not in ids]
    if left:
        _log(f"VERIFY FAILED: {len(left)} generated report(s) still present")
        return 7
    _log("VERIFY ok: generated report(s) removed")
    if affected != len(ids):
        _log(f"DELETE FAILED: expected affected={len(ids)}, got {affected}")
        return 6
    return 0


def cleanup(client: S1Client, task_id: str, scope: Dict[str, list]) -> int:
    """Delete the task by id at its scope and prove it is gone. Returns 0 or an exit code."""
    _log(f"DELETE: POST /reports/delete-tasks  filter.ids=[{task_id}]")
    try:
        dresp = delete_tasks(client, [task_id], scope)
    except S1APIError as e:
        _log(f"DELETE FAILED: HTTP {e.status} {e}")
        _log(f"Manual cleanup: task_id={task_id}")
        return 4
    affected = (dresp.get("data") or {}).get("affected")
    _log(f"DELETE ok: affected={affected}")

    time.sleep(1)
    if list_by_id(client, task_id, scope):
        _log(f"VERIFY FAILED: task {task_id} still present after delete")
        return 5
    _log("VERIFY ok: task removed")
    if affected != 1:
        _log(f"DELETE FAILED: expected affected=1, got {affected}")
        return 4
    return 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--keep", action="store_true",
                    help="do not delete the test task at the end")
    ap.add_argument("--account-id", help="create the task at this account")
    ap.add_argument("--site-id", help="create the task at this site")
    args = ap.parse_args()

    client = S1Client(timeout=30)
    scope = resolve_scope(client, args.account_id, args.site_id)
    _log(f"tenant={client.base_url}  run_tag={RUN_TAG}  scope={sorted(scope)[0]}")
    _log(f"task_name={TASK_NAME!r}")

    # Lower bound for finding this run's generated report; the unique name
    # prefix does the real matching, so a little clock skew is harmless.
    since = (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat(timespec="seconds")

    # --- 1. CREATE ---
    _log("CREATE: POST /report-tasks")
    try:
        cresp = create_task_with_retry(client, TASK_NAME, scope)
    except S1APIError as e:
        _log(f"CREATE FAILED: HTTP {e.status} {e}")
        return 2
    created_ok = bool((cresp.get("data") or {}).get("success"))
    if not created_ok:
        _log(f"CREATE unexpected response: {cresp}")

    # --- 2. LIST (resolve id from the unique name, at the same scope) ---
    # Runs even after an unexpected CREATE response, so a task that was in
    # fact created is still found and removed.
    time.sleep(1)
    _log(f"LIST: /report-tasks?name={TASK_NAME!r} at the test scope")
    try:
        hits = list_by_name(client, TASK_NAME, scope)
    except S1APIError as e:
        _log(f"LIST FAILED: HTTP {e.status} {e}")
        _log(f"Manual cleanup may be needed: name={TASK_NAME!r}")
        return 2
    if len(hits) != 1:
        _log(f"LIST FAILED: expected 1 task named {TASK_NAME!r}, found {len(hits)}")
        for t in hits:
            cleanup(client, t["id"], scope)
        cleanup_reports(client, scope, since)
        return 2
    task_id = hits[0]["id"]
    _log(f"{'CREATE ok, ' if created_ok else ''}LIST ok: task_id={task_id}")

    rc = 0 if created_ok else 2
    try:
        # --- 3. UPDATE ---
        new_name = f"{TASK_NAME}-updated"
        _log(f"UPDATE: PUT /report-tasks/{task_id}  name → {new_name!r}")
        try:
            update_task(client, task_id, new_name)
        except S1APIError as e:
            _log(f"UPDATE FAILED: HTTP {e.status} {e}")
            return 3
        # Check by id: a PUT that did not rename must not pass.
        time.sleep(1)
        names = [t.get("name") for t in list_by_id(client, task_id, scope)]
        if names != [new_name]:
            _log(f"UPDATE FAILED: task {task_id} name after PUT is not the new name "
                 f"({len(names)} hit(s))")
            rc = rc or 3
        else:
            _log("UPDATE ok: name changed")
    finally:
        # --- 4/5. DELETE + VERIFY (task, then its generated report) ---
        if args.keep:
            _log(f"KEEP flag set. Leaving task {task_id} and its generated report")
        else:
            rc = cleanup(client, task_id, scope) or rc
            rc = cleanup_reports(client, scope, since) or rc

    if rc:
        return rc
    _log("Scheduled-report lifecycle: CREATE → LIST → UPDATE → DELETE → VERIFY "
         "(task and report), ALL OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
