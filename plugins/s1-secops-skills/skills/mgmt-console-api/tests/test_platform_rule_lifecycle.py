"""
Platform (managed) detection rule enable/disable lifecycle test, REVERSIBLE.

Enables ONE Low-severity platform rule that is Disabled at one site or
account, proves it reaches Active, disables it again, proves it is Disabled,
and puts the scope's inheritance setting back exactly as it was found:

    SETTINGS  GET  /web/api/v2.1/detection-library/platform-rules/settings?scopeLevel=<l>&scopeId=<id>
    INHERIT   PUT  /web/api/v2.1/detection-library/platform-rules/settings
                   (flat body {scopeId, scopeLevel, disableInheritance: true}, only when it was false)
    PICK      GET  /web/api/v2.1/detection-library/platform-rules?scopeLevel&scopeId&severities=Low&statuses=Disabled
    ENABLE    PUT  /web/api/v2.1/detection-library/platform-rules/enable
                   (flat body {platformRuleIds: [<id>], scopeId, scopeLevel})
    POLL      GET  /web/api/v2.1/detection-library/platform-rules?platformRuleIds=<id>&<scope>  until Active
    DISABLE   PUT  /web/api/v2.1/detection-library/platform-rules/disable  (same flat body)
    VERIFY    GET  (expect Disabled)
    RESTORE   PUT  settings disableInheritance back to its original value, then read it back

Platform rules are SentinelOne-managed detections; they live only under
/detection-library/*, never under /cloud-detection/rules. A site that still
inherits refuses a site-scoped enable (HTTP 500 code 5000010), so the test
turns inheritance off first when it was on. Turning it off gives the scope
its own copy of every rule it inherited; turning it back on returns the scope
to the inherited set. The RESTORE step reads the setting back and also checks
that the scope's count of Active platform rules is the count it had at the
start.

The enable body never carries treatAsThreat or networkQuarantine: the rule
only raises alerts, it cannot mitigate or quarantine. Only the one rule this
run enabled is disabled, matched by its id; no other rule is touched. Every
restore runs in a finally block.

Scope: --site-id wins, then --account-id; with neither flag the token must
reach exactly one account (GET /web/api/v2.1/accounts limit 2, totalItems),
which is used. Otherwise the test exits with a SystemExit message.

Usage
-----
    python tests/test_platform_rule_lifecycle.py --site-id <site id>
    python tests/test_platform_rule_lifecycle.py --account-id <account id>
    python tests/test_platform_rule_lifecycle.py

Needs Custom Rules.view and Custom Rules.manage.

Exit code 0 on full round-trip success, non-zero on any step failure
(2 settings read, 3 inheritance off, 4 no candidate rule, 5 enable,
6 never Active, 7 disable, 8 never Disabled, 9 restore failed).
"""
from __future__ import annotations

import argparse
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

SCRIPTS_DIR = Path(__file__).resolve().parent.parent / "scripts"
sys.path.insert(0, str(SCRIPTS_DIR))

from s1_client import S1Client, S1APIError  # noqa: E402

RUN_TAG = f"smoke-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}-{uuid.uuid4().hex[:8]}"

PLATFORM = "/web/api/v2.1/detection-library/platform-rules"
ACTIVE_TIMEOUT_S = 300
DISABLED_TIMEOUT_S = 180
RESTORE_TIMEOUT_S = 300


def _log(msg: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def resolve_scope(client: S1Client, account_id: Optional[str],
                  site_id: Optional[str]) -> Dict[str, str]:
    """Return {"scopeLevel": "site"|"account", "scopeId": <id>}."""
    if site_id:
        resp = client.get("/web/api/v2.1/sites", params={"siteIds": site_id, "limit": 1})
        if not ((resp.get("data") or {}).get("sites") or []):
            raise SystemExit(f"--site-id {site_id} is not visible to this token")
        return {"scopeLevel": "site", "scopeId": site_id}
    if account_id:
        return {"scopeLevel": "account", "scopeId": account_id}
    resp = client.get("/web/api/v2.1/accounts", params={"limit": 2})
    accts = resp.get("data") or []
    total = (resp.get("pagination") or {}).get("totalItems") or len(accts)
    if total != 1:
        raise SystemExit(f"token reaches {total} accounts: pass --site-id or --account-id")
    return {"scopeLevel": "account", "scopeId": str(accts[0]["id"])}


def read_settings(client: S1Client, scope: Dict[str, str]) -> Dict[str, Any]:
    return client.get(f"{PLATFORM}/settings", params=scope).get("data") or {}


def set_inheritance(client: S1Client, scope: Dict[str, str], disable: bool) -> None:
    # Flat body, scope plus disableInheritance only: adding core/autoDefault returns 400.
    client.put(f"{PLATFORM}/settings", json_body={**scope, "disableInheritance": disable})


def active_count(client: S1Client, scope: Dict[str, str]) -> Optional[int]:
    resp = client.get(PLATFORM, params={**scope, "statuses": "Active", "limit": 1})
    return (resp.get("pagination") or {}).get("totalItems")


def pick_rule(client: S1Client, scope: Dict[str, str]) -> Optional[Dict[str, Any]]:
    resp = client.get(PLATFORM, params={**scope, "severities": "Low",
                                        "statuses": "Disabled", "limit": 50})
    for row in resp.get("data") or []:
        if row.get("severity") == "Low" and row.get("status") == "Disabled" and row.get("id"):
            return row
    return None


def rule_status(client: S1Client, scope: Dict[str, str], rule_id: str) -> Optional[str]:
    resp = client.get(PLATFORM, params={**scope, "platformRuleIds": rule_id, "limit": 5})
    for row in resp.get("data") or []:
        if str(row.get("id")) == rule_id:
            return row.get("status")
    return None


def wait_status(client: S1Client, scope: Dict[str, str], rule_id: str, want: str,
                timeout: int) -> Tuple[bool, List[Optional[str]]]:
    seen: List[Optional[str]] = []
    deadline = time.time() + timeout
    while True:
        s = rule_status(client, scope, rule_id)
        if not seen or seen[-1] != s:
            seen.append(s)
        if s == want:
            return True, seen
        if time.time() >= deadline:
            return False, seen
        time.sleep(5)


def toggle_rule(client: S1Client, scope: Dict[str, str], rule_id: str, action: str) -> Any:
    # Flat body, never treatAsThreat or networkQuarantine.
    body = {"platformRuleIds": [rule_id], **scope}
    resp = client.put(f"{PLATFORM}/{action}", json_body=body)
    return (resp.get("data") or {}).get("affected")


def _lifecycle(client: S1Client, scope: Dict[str, str], orig_disable: bool,
               state: Dict[str, Any]) -> int:
    # --- 2. INHERITANCE off (only if it was on) ---
    if not orig_disable:
        _log("INHERIT: PUT settings disableInheritance=true")
        state["changed_inherit"] = True
        try:
            set_inheritance(client, scope, True)
        except S1APIError as e:
            _log(f"INHERIT FAILED: HTTP {e.status} {e}")
            return 3
        now = read_settings(client, scope).get("disableInheritance")
        if now is not True:
            _log(f"INHERIT FAILED: read back disableInheritance={now}")
            return 3
        _log("INHERIT ok: disableInheritance=true (read back)")
    else:
        _log("INHERIT: already off at this scope, unchanged")

    # --- 3. PICK one Low rule that is Disabled at this scope ---
    rule = pick_rule(client, scope)
    if not rule:
        _log("PICK FAILED: no Low-severity platform rule is Disabled at this scope")
        return 4
    rule_id = str(rule["id"])
    state["rule_id"] = rule_id
    _log(f"PICK ok: rule_id={rule_id}  severity={rule.get('severity')}  "
         f"status={rule.get('status')}  queryType={rule.get('queryType')}")

    # --- 4. ENABLE ---
    _log(f"ENABLE: PUT {PLATFORM}/enable platformRuleIds=[{rule_id}]")
    state["enabled"] = True  # set before the call: a timeout may still have landed
    try:
        affected = toggle_rule(client, scope, rule_id, "enable")
    except S1APIError as e:
        _log(f"ENABLE FAILED: HTTP {e.status} {e}")
        return 5
    if affected != 1:
        _log(f"ENABLE FAILED: affected={affected}, expected 1")
        return 5
    _log("ENABLE ok: affected=1")

    # --- 5. POLL until Active ---
    ok, seen = wait_status(client, scope, rule_id, "Active", ACTIVE_TIMEOUT_S)
    if not ok:
        _log(f"ACTIVE FAILED: status sequence {seen} within {ACTIVE_TIMEOUT_S}s")
        return 6
    _log(f"ACTIVE ok: status sequence {seen}")

    # --- 6. DISABLE ---
    _log(f"DISABLE: PUT {PLATFORM}/disable platformRuleIds=[{rule_id}]")
    try:
        affected = toggle_rule(client, scope, rule_id, "disable")
    except S1APIError as e:
        _log(f"DISABLE FAILED: HTTP {e.status} {e}")
        return 7
    if affected != 1:
        _log(f"DISABLE FAILED: affected={affected}, expected 1")
        return 7
    _log("DISABLE ok: affected=1")

    # --- 7. VERIFY Disabled ---
    ok, seen = wait_status(client, scope, rule_id, "Disabled", DISABLED_TIMEOUT_S)
    if not ok:
        _log(f"VERIFY FAILED: status sequence {seen} within {DISABLED_TIMEOUT_S}s")
        return 8
    state["enabled"] = False
    _log(f"VERIFY ok: status sequence {seen}")
    return 0


def _restore(client: S1Client, scope: Dict[str, str], orig_disable: bool,
             before_active: Optional[int], state: Dict[str, Any]) -> int:
    """Undo everything this run changed; return 0 only when the read-back proves it."""
    rc = 0
    rule_id = state.get("rule_id")
    # Only the rule this run enabled, by id.
    if state.get("enabled") and rule_id:
        _log(f"CLEANUP (finally): disable rule {rule_id}")
        try:
            toggle_rule(client, scope, rule_id, "disable")
            ok, seen = wait_status(client, scope, rule_id, "Disabled", DISABLED_TIMEOUT_S)
            _log(f"CLEANUP disable: status sequence {seen}")
            if not ok:
                rc = 9
        except Exception as e:  # noqa: BLE001 - cleanup must not mask the real error
            _log(f"CLEANUP disable raised {e}. Manual cleanup: disable platform rule {rule_id}")
            rc = 9
    if state.get("changed_inherit"):
        _log(f"RESTORE: PUT settings disableInheritance={orig_disable}")
        try:
            set_inheritance(client, scope, orig_disable)
            now = read_settings(client, scope).get("disableInheritance")
        except Exception as e:  # noqa: BLE001
            now = None
            _log(f"RESTORE raised {e}")
        if now is not orig_disable:
            _log(f"RESTORE FAILED: disableInheritance={now}, expected {orig_disable}. "
                 f"Manual cleanup: set disableInheritance={orig_disable} at this scope")
            rc = 9
        else:
            _log(f"RESTORE ok: disableInheritance={now} (read back)")
    # The scope's Active rule count must be back where it started.
    deadline = time.time() + RESTORE_TIMEOUT_S
    after_active = None
    while True:
        try:
            after_active = active_count(client, scope)
        except Exception as e:  # noqa: BLE001
            _log(f"RESTORE count read raised {e}")
        if after_active == before_active or time.time() >= deadline:
            break
        time.sleep(10)
    if after_active != before_active:
        _log(f"RESTORE FAILED: active_rules={after_active}, was {before_active}")
        rc = 9
    else:
        _log(f"RESTORE ok: active_rules={after_active}, as at start")
    if rule_id:
        final = rule_status(client, scope, rule_id)
        if final != "Disabled":
            _log(f"RESTORE FAILED: rule {rule_id} status={final}, was Disabled")
            rc = 9
        else:
            _log(f"RESTORE ok: rule {rule_id} status=Disabled, as found")
    return rc


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--account-id", default=None, help="run at this account")
    ap.add_argument("--site-id", default=None, help="run at this site")
    args = ap.parse_args()

    client = S1Client(timeout=60)
    scope = resolve_scope(client, args.account_id, args.site_id)
    _log(f"tenant={client.base_url}  run_tag={RUN_TAG}  scopeLevel={scope['scopeLevel']}")

    # --- 1. SETTINGS (save the original inheritance setting) ---
    try:
        st = read_settings(client, scope)
        before_active = active_count(client, scope)
    except S1APIError as e:
        _log(f"SETTINGS FAILED: HTTP {e.status} {e}")
        return 2
    if "disableInheritance" not in st:
        _log(f"SETTINGS FAILED: no disableInheritance in the settings read (keys={sorted(st)})")
        return 2
    orig_disable = bool(st["disableInheritance"])
    _log(f"SETTINGS ok: disableInheritance={orig_disable}  "
         f"inheritanceAvailable={st.get('inheritanceAvailable')}  active_rules={before_active}")

    state: Dict[str, Any] = {"changed_inherit": False, "rule_id": None, "enabled": False}
    rc = 1
    try:
        rc = _lifecycle(client, scope, orig_disable, state)
    finally:
        cleanup_rc = _restore(client, scope, orig_disable, before_active, state)
    rc = rc or cleanup_rc
    if rc == 0:
        _log("Platform rule lifecycle: SETTINGS -> INHERIT -> ENABLE -> ACTIVE -> "
             "DISABLE -> VERIFY -> RESTORE, ALL OK")
    return rc


if __name__ == "__main__":
    sys.exit(main())
