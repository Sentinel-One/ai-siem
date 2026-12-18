"""
Detection rule activate/deactivate lifecycle test, REVERSIBLE.

Exercises the full enable/disable surface for BOTH rule types:
  - Scheduled (PowerQuery 2.0): queryType=scheduled, queryLang=2.0
  - Events (S1QL): queryType=events

Both rules live at ONE scope (a site or an account) and every call names it:

    CREATE     POST   /web/api/v2.1/cloud-detection/rules          (status=Disabled, filter: <scope>)
    READ       GET    ?ids=<id>&isLegacy=false&<scope>             (must return the rule)
    ENABLE     PUT    /web/api/v2.1/cloud-detection/rules/enable   (filter: {ids, <scope>}, affected == 1)
    VERIFY_ON  GET    poll until status is Active
    DISABLE    PUT    /web/api/v2.1/cloud-detection/rules/disable  (filter: {ids, <scope>}, affected == 1)
    VERIFY_OFF GET    poll until status is no longer Active
    DELETE     DELETE /web/api/v2.1/cloud-detection/rules          (filter: {ids, <scope>}, affected == 1)
    VERIFY     GET    ?ids=<id>&isLegacy=false&<scope>             (expect 0 hits)

A rule write or list that names no account or site is treated as global
scope, and an account- or site-level token then gets a 403 or acts on 0
rules. --site-id wins, then --account-id; with neither flag the token must
reach exactly one account, which is used. READ proves the VERIFY read can see
the rule, so an empty VERIFY means it is gone.

A rule can take up to about 3 minutes to move from Activating to Active, so
VERIFY_ON polls (--activate-timeout, default 300 s). The scheduled rule runs
on a 1440-minute window with a threshold it cannot reach, and the events
rule matches a process name that does not exist, so neither can raise an
alert while enabled. A finally block disables and then deletes every rule
the run created, so a failed step never leaves an Active rule behind.

Usage
-----
    python tests/test_detection_rule_activate_lifecycle.py --site-id <id>
    python tests/test_detection_rule_activate_lifecycle.py --account-id <id>
    python tests/test_detection_rule_activate_lifecycle.py --site-id <id> --keep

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

RULES_BASE = "/web/api/v2.1/cloud-detection/rules"

# Scheduled: PowerQuery that counts a fictitious datasource, will never match.
SCHEDULED_QUERY = (
    "dataSource.name = 'EndpointSecurityWin'"
    " | filter AgentName = 'zzz-smoke-test-does-not-exist'"
    " | group count = count() by AgentName"
    " | filter count > 9999"
)

# Events: S1QL that matches a process that doesn't exist.
EVENTS_QUERY = (
    "EventType = \"Process Creation\""
    " AND ProcessName = \"zzz-smoke-test-does-not-exist.exe\""
)

Scope = Dict[str, List[str]]


class StepError(RuntimeError):
    def __init__(self, rc: int, msg: str):
        super().__init__(msg)
        self.rc = rc


def _log(msg: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def resolve_scope(client: S1Client, account_id: Optional[str],
                  site_id: Optional[str]) -> Scope:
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


# ---------------------------------------------------------------------------
# CREATE helpers
# ---------------------------------------------------------------------------

def create_scheduled_rule(client: S1Client, name: str, scope: Scope) -> Dict[str, Any]:
    body = {
        "data": {
            "name": name,
            "description": f"Smoke test. run_tag={RUN_TAG}. Safe to delete.",
            "queryType": "scheduled",
            "queryLang": "2.0",         # required, HTTP 400 without it
            "severity": "Low",
            "expirationMode": "Permanent",
            "status": "Disabled",
            "treatAsThreat": "UNDEFINED",
            "networkQuarantine": False,
            "scheduledParams": {
                "query": SCHEDULED_QUERY,
                "runIntervalMinutes": 1440,     # 24h, never fires during test
                "lookbackWindowMinutes": 1440,
                "threshold": {"value": 9999, "operator": "Greater"},
                "alertPerRow": False,
                "disableStreaksLogic": False,
            },
        },
        "filter": dict(scope),
    }
    resp = client.post(RULES_BASE, json_body=body)
    data = resp.get("data") or {}
    if not data.get("id"):
        raise RuntimeError(f"CREATE (scheduled) returned no id. Response keys: {sorted(resp)}")
    return data


def create_events_rule(client: S1Client, name: str, scope: Scope) -> Dict[str, Any]:
    body = {
        "data": {
            "name": name,
            "description": f"Smoke test. run_tag={RUN_TAG}. Safe to delete.",
            "severity": "Low",
            "expirationMode": "Permanent",
            "queryType": "events",
            "status": "Disabled",
            "s1ql": EVENTS_QUERY,
        },
        "filter": dict(scope),
    }
    resp = client.post(RULES_BASE, json_body=body)
    data = resp.get("data") or {}
    if not data.get("id"):
        raise RuntimeError(f"CREATE (events) returned no id. Response keys: {sorted(resp)}")
    return data


# ---------------------------------------------------------------------------
# ENABLE / DISABLE / GET / DELETE (isLegacy is a GET parameter only)
# ---------------------------------------------------------------------------

def enable_rule(client: S1Client, rule_id: str, scope: Scope) -> Dict[str, Any]:
    return client.put(f"{RULES_BASE}/enable",
                      json_body={"filter": {"ids": [rule_id], **scope}})


def disable_rule(client: S1Client, rule_id: str, scope: Scope) -> Dict[str, Any]:
    return client.put(f"{RULES_BASE}/disable",
                      json_body={"filter": {"ids": [rule_id], **scope}})


def get_rule(client: S1Client, rule_id: str, scope: Scope) -> Optional[Dict[str, Any]]:
    params: Dict[str, Any] = {"ids": rule_id, "isLegacy": "false"}
    params.update({k: ",".join(v) for k, v in scope.items()})
    resp = client.get(RULES_BASE, params=params)
    return next((r for r in (resp.get("data") or []) if r.get("id") == rule_id), None)


def delete_rule(client: S1Client, rule_id: str, scope: Scope) -> Dict[str, Any]:
    return client.delete(RULES_BASE, json_body={"filter": {"ids": [rule_id], **scope}})


def _affected(resp: Dict[str, Any]) -> Any:
    return (resp.get("data") or {}).get("affected")


def _status(rule: Optional[Dict[str, Any]]) -> str:
    return ((rule or {}).get("status") or "").lower()


def _poll_status(client: S1Client, rule_id: str, scope: Scope, done, timeout: int) -> str:
    """Poll the rule's status until done(status) is true or timeout; return the last status."""
    deadline = time.time() + timeout
    wait = 2
    while True:
        status = _status(get_rule(client, rule_id, scope))
        if done(status) or time.time() >= deadline:
            return status
        time.sleep(wait)
        wait = min(wait * 1.5, 15)


# ---------------------------------------------------------------------------
# Per-rule lifecycle
# ---------------------------------------------------------------------------

def run_rule_lifecycle(client: S1Client, label: str, rule_id: str, scope: Scope,
                       keep: bool, activate_timeout: int) -> None:
    """Raises StepError on any failure. Leaves cleanup of a failed rule to the caller."""
    # READ
    rule = get_rule(client, rule_id, scope)
    if not rule:
        raise StepError(9, f"[{label}] READ FAILED: rule not returned by ids at its scope")
    _log(f"[{label}] READ ok: status={_status(rule)!r}")

    # ENABLE
    _log(f"[{label}] ENABLE: PUT {RULES_BASE}/enable")
    try:
        affected = _affected(enable_rule(client, rule_id, scope))
    except S1APIError as e:
        raise StepError(10, f"[{label}] ENABLE FAILED: HTTP {e.status} {e}")
    if affected != 1:
        raise StepError(10, f"[{label}] ENABLE FAILED: affected={affected}, expected 1")
    _log(f"[{label}] ENABLE ok: affected={affected}")

    # VERIFY ON: "activating" is the transitional status; wait for "active".
    t0 = time.time()
    status = _poll_status(client, rule_id, scope, lambda s: s == "active", activate_timeout)
    if status != "active":
        raise StepError(10, f"[{label}] VERIFY_ON FAILED: status={status!r} after "
                            f"{int(time.time() - t0)}s (expected 'active')")
    _log(f"[{label}] VERIFY_ON ok: status={status!r} after {int(time.time() - t0)}s")

    # DISABLE
    _log(f"[{label}] DISABLE: PUT {RULES_BASE}/disable")
    try:
        affected = _affected(disable_rule(client, rule_id, scope))
    except S1APIError as e:
        raise StepError(11, f"[{label}] DISABLE FAILED: HTTP {e.status} {e}")
    if affected != 1:
        raise StepError(11, f"[{label}] DISABLE FAILED: affected={affected}, expected 1")
    _log(f"[{label}] DISABLE ok: affected={affected}")

    # VERIFY OFF
    status = _poll_status(client, rule_id, scope,
                          lambda s: s not in ("active", "activating", "enabled"), 60)
    if status in ("active", "activating", "enabled", ""):
        raise StepError(11, f"[{label}] VERIFY_OFF FAILED: status={status!r} after disable")
    _log(f"[{label}] VERIFY_OFF ok: status={status!r}")

    if keep:
        _log(f"[{label}] KEEP flag set. Leaving rule {rule_id} (disabled)")
        return

    # DELETE
    _log(f"[{label}] DELETE: rule_id={rule_id}")
    try:
        affected = _affected(delete_rule(client, rule_id, scope))
    except S1APIError as e:
        raise StepError(12, f"[{label}] DELETE FAILED: HTTP {e.status} {e}")
    if affected != 1:
        raise StepError(12, f"[{label}] DELETE FAILED: affected={affected}, expected 1")
    _log(f"[{label}] DELETE ok: affected={affected}")

    # VERIFY GONE (the same ids read returned the rule at READ)
    time.sleep(1)
    if get_rule(client, rule_id, scope):
        raise StepError(13, f"[{label}] VERIFY_GONE FAILED: rule still present after delete")
    _log(f"[{label}] VERIFY_GONE ok: rule removed")


def cleanup_rule(client: S1Client, label: str, rule_id: str, scope: Scope) -> bool:
    """Disable, then delete, then confirm absence. Returns True when the rule is gone."""
    _log(f"[{label}] CLEANUP (finally): disable then delete rule {rule_id}")
    try:
        disable_rule(client, rule_id, scope)
    except Exception as e:  # noqa: BLE001 - still try the delete
        _log(f"[{label}] CLEANUP disable raised {e}")
    for attempt in (1, 2):
        try:
            delete_rule(client, rule_id, scope)
        except Exception as e:  # noqa: BLE001 - report, never mask
            _log(f"[{label}] CLEANUP delete attempt {attempt} raised {e}")
        time.sleep(1)
        try:
            if not get_rule(client, rule_id, scope):
                _log(f"[{label}] CLEANUP ok: rule absent")
                return True
        except Exception as e:  # noqa: BLE001
            _log(f"[{label}] CLEANUP read raised {e}")
    _log(f"[{label}] CLEANUP FAILED. Manual cleanup: disable and delete rule_id={rule_id}")
    return False


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------

def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--site-id", default=None, help="create both rules at this site")
    ap.add_argument("--account-id", default=None, help="create both rules at this account")
    ap.add_argument("--activate-timeout", type=int, default=300,
                    help="seconds to wait for a rule to become Active (default 300)")
    ap.add_argument("--keep", action="store_true", help="skip delete after run")
    args = ap.parse_args()

    client = S1Client(timeout=30)
    scope = resolve_scope(client, args.account_id, args.site_id)
    _log(f"tenant={client.base_url}  run_tag={RUN_TAG}  scope={sorted(scope)[0]}")

    overall = 0
    for label, suffix, create in (
        ("scheduled", "sched-act", create_scheduled_rule),
        ("events", "events-act", create_events_rule),
    ):
        name = f"{RUN_TAG}-{suffix}"
        _log(f"=== {label.upper()} RULE: {name} ===")
        try:
            rule_id = create(client, name, scope)["id"]
        except S1APIError as e:
            _log(f"CREATE ({label}) FAILED: HTTP {e.status} {e}")
            overall = max(overall, 2)
            continue
        _log(f"CREATE ({label}) ok: rule_id={rule_id}")
        finished = False
        try:
            run_rule_lifecycle(client, label, rule_id, scope, args.keep,
                               args.activate_timeout)
            finished = True
        except StepError as e:
            _log(str(e))
            overall = max(overall, e.rc)
        finally:
            if not finished:
                if not cleanup_rule(client, label, rule_id, scope):
                    overall = max(overall, 14)

    if overall == 0:
        _log("Detection rule activate lifecycle: ALL OK (scheduled + events)")
    else:
        _log(f"Detection rule activate lifecycle: FAILED (exit={overall})")
    return overall


if __name__ == "__main__":
    sys.exit(main())
