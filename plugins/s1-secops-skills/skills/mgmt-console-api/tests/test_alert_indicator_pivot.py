"""
Alert → Indicator pivot test, REVERSIBLE.

Exercises the SOC workflow "take an indicator observed on an alert and
promote it to a tracked Threat-Intelligence IOC."

    1. Pick the most recent alert at the test scope (or --alert-id).
    2. Choose the hash to pin. By default it is a synthetic SHA256 derived
       from the run tag and the alert id, so the test never blocks a real
       file across the account or site. With --use-alert-hash it reads
       alert.rawIndicators and pins the first MD5/SHA256 found there,
       falling back to the synthetic hash when the alert carries none.
    3. Create a TI IOC for that hash at the test scope, tagged to the alert
         - externalId  = "<run_tag>-<alert_id>"
         - description = "Pinned from alert <alert_id> by API test"
         - source      = run_tag           (unique per run)
         - method      = EQUALS / severity = 1 (low)
       This is the same shape a SOC analyst would use to add a block
       for the hash after confirming the alert is a true positive.
    4. LIST /iocs?uuids=<uuid from the CREATE response> at the same scope
       and check the IOC links back to its alert via externalId or
       description. A missing link fails the test.
    5. DELETE the IOC by uuid (the alert itself is untouched). This runs in
       a `finally` block, so a failed LIST or LINK still cleans up.
    6. VERIFY a re-query by uuid and by name returns zero.

Every IOC call names its account or site. Without it the console treats the
call as global scope, and an account- or site-level token gets HTTP 403
4030010. Any 403 fails the test: it is never a skip.

Usage
-----
    python tests/test_alert_indicator_pivot.py --site-id <site id>
    python tests/test_alert_indicator_pivot.py --account-id <account id>
    python tests/test_alert_indicator_pivot.py --site-id <id> --alert-id <alert id>
    python tests/test_alert_indicator_pivot.py --site-id <id> --use-alert-hash
    python tests/test_alert_indicator_pivot.py --site-id <id> --keep

With neither --site-id nor --account-id, the token must reach exactly one
account, which is used.

Exit code 0 on success, non-zero on any step failure.
"""
from __future__ import annotations

import argparse
import hashlib
import re
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

SCRIPTS_DIR = Path(__file__).resolve().parent.parent / "scripts"
sys.path.insert(0, str(SCRIPTS_DIR))

from s1_client import S1Client, S1APIError  # noqa: E402
import unified_alerts as ua  # noqa: E402


RUN_TAG = f"smoke-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}-{uuid.uuid4().hex[:8]}"
IOC_PATH = "/web/api/v2.1/threat-intelligence/iocs"

_MD5_RE = re.compile(r"^[0-9a-fA-F]{32}$")
_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")


def _log(msg: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def _find_hash_in_raw(raw: Dict[str, Any]) -> Tuple[Optional[str], Optional[str]]:
    """Return (hash_value, indicator_type) found in a rawIndicators dict.

    Scans all string values for something that matches the SHA256/MD5
    regex; falls back to None/None if nothing found.
    """
    if not isinstance(raw, dict):
        return None, None
    for k, v in raw.items():
        if not isinstance(v, str):
            continue
        if _SHA256_RE.match(v):
            return v.lower(), "SHA256"
        if _MD5_RE.match(v):
            return v.lower(), "MD5"
    return None, None


def _synthetic_hash(alert_id: str) -> str:
    return hashlib.sha256(f"alert-pivot-{RUN_TAG}-{alert_id}".encode()).hexdigest()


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


def _uam_scope(scope: Dict[str, list]) -> Dict[str, Any]:
    if "siteIds" in scope:
        return ua.scope(scope["siteIds"], "SITE")
    return ua.scope(scope["accountIds"], "ACCOUNT")


def _pick_alert_and_indicator(
    client: S1Client,
    scope_input: Dict[str, Any],
    alert_id: Optional[str],
    use_alert_hash: bool,
) -> Tuple[str, str, str, str]:
    """Returns (alert_id, hash_value, indicator_type, origin)."""
    if alert_id:
        wri = ua.get_alert_with_raw_indicators(client, alert_id)
        if not wri.get("alert", {}).get("id"):
            raise RuntimeError(f"alert {alert_id} not found")
    else:
        pg = ua.list_alerts(client, scope_input=scope_input, first=5)
        edges = pg.get("edges") or []
        if not edges:
            raise RuntimeError("No alerts visible at the test scope")
        alert_id = edges[0]["node"]["id"]
        wri = ua.get_alert_with_raw_indicators(client, alert_id)

    if use_alert_hash:
        for raw in (wri.get("rawIndicators") or []):
            h, t = _find_hash_in_raw(raw)
            if h:
                return alert_id, h, t, "alert"
        return alert_id, _synthetic_hash(alert_id), "SHA256", "synthetic (alert has no hash)"
    return alert_id, _synthetic_hash(alert_id), "SHA256", "synthetic"


def create_pinned_ioc(
    client: S1Client,
    alert_id: str,
    hash_value: str,
    hash_type: str,
    scope: Dict[str, list],
) -> Dict[str, Any]:
    body = {
        "filter": dict(scope),
        "data": [{
            "type":        hash_type,
            "value":       hash_value,
            "method":      "EQUALS",
            "source":      RUN_TAG,
            "externalId":  f"{RUN_TAG}-{alert_id}",
            "name":        f"{RUN_TAG}-pinned-from-{alert_id[:12]}",
            "description": f"Pinned from alert {alert_id} by API test. "
                           "Safe to delete.",
            "severity":    1,
            "labels":      ["smoke-test", "alert-pivot", RUN_TAG],
        }],
    }
    return client.post(IOC_PATH, json_body=body)


def list_by_uuids(client: S1Client, uuids: List[str],
                  scope: Dict[str, list]) -> List[Dict[str, Any]]:
    params = {"uuids": ",".join(uuids), "limit": 20}
    params.update(_scope_params(scope))
    return [r for r in client.iter_items(IOC_PATH, params=params)
            if r.get("uuid") in set(uuids)]


def cleanup(client: S1Client, uuids: List[str], scope: Dict[str, list]) -> int:
    """Delete the pinned IOC(s) by uuid and prove they are gone. Returns 0 or an exit code."""
    _log(f"DELETE: removing {len(uuids)} pinned IOC(s) by uuid")
    try:
        dresp = client.request("DELETE", IOC_PATH,
                               json_body={"filter": {**scope, "uuids": uuids}})
    except S1APIError as e:
        _log(f"DELETE FAILED: HTTP {e.status} {e}")
        _log(f"Manual cleanup: uuids={uuids}")
        return 5
    affected = (dresp.get("data") or {}).get("affected")
    _log(f"DELETE ok: affected={affected}")

    time.sleep(2)
    remaining = {r.get("uuid") for r in list_by_uuids(client, uuids, scope)}
    params = {"name__contains": RUN_TAG, "limit": 20, **_scope_params(scope)}
    remaining |= {r.get("uuid") for r in client.iter_items(IOC_PATH, params=params)}
    if remaining:
        _log(f"VERIFY FAILED: {len(remaining)} IOC(s) still present")
        return 6
    _log("VERIFY ok: zero remaining")
    if affected != len(uuids):
        _log(f"DELETE FAILED: expected affected={len(uuids)}")
        return 5
    return 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--alert-id", default=None,
                    help="specific alert to pivot off")
    ap.add_argument("--use-alert-hash", action="store_true",
                    help="pin the hash found on the alert instead of a synthetic one")
    ap.add_argument("--keep", action="store_true",
                    help="do not delete the pinned IOC after")
    ap.add_argument("--account-id", help="create the IOC at this account")
    ap.add_argument("--site-id", help="create the IOC at this site")
    args = ap.parse_args()

    client = S1Client(timeout=30)
    scope = resolve_scope(client, args.account_id, args.site_id)
    _log(f"tenant={client.base_url}  run_tag={RUN_TAG}  scope={sorted(scope)[0]}")

    # --- 1/2. pick alert + choose indicator ---
    try:
        alert_id, hash_val, hash_type, origin = _pick_alert_and_indicator(
            client, _uam_scope(scope), args.alert_id, args.use_alert_hash,
        )
    except Exception as e:
        _log(f"alert/indicator discovery failed: {e}")
        return 2
    _log(f"alert_id={alert_id}  indicator {hash_type}={hash_val[:12]}…  ({origin})")

    uuids: List[str] = []
    rc = 0
    try:
        # --- 3. create pinned IOC ---
        _log("CREATE: POST /threat-intelligence/iocs (pinned to alert)")
        try:
            cresp = create_pinned_ioc(client, alert_id, hash_val, hash_type, scope)
        except S1APIError as e:
            _log(f"CREATE FAILED: HTTP {e.status} {e}")
            return 3
        created = cresp.get("data") or []
        uuids = [r["uuid"] for r in created if r.get("uuid")]
        _log(f"CREATE ok: {len(created)} IOC(s), {len(uuids)} uuid(s) returned")
        if len(uuids) != 1:
            _log("CREATE FAILED: expected exactly one uuid in the response")
            rc = 3

        # --- 4. LIST + verify linkage ---
        time.sleep(2)
        _log("LIST: /iocs?uuids=<created> at the test scope")
        hits = [r for r in list_by_uuids(client, uuids, scope)
                if (r.get("source") or "") == RUN_TAG] if uuids else []
        if not hits:
            _log("LIST FAILED: pinned IOC not listed at its scope")
            rc = rc or 4
        else:
            ioc = hits[0]
            linked_ext = ioc.get("externalId") or ""
            linked_desc = ioc.get("description") or ""
            if alert_id not in linked_ext and alert_id not in linked_desc:
                _log(f"LINK FAILED: IOC does not reference alert {alert_id} in "
                     "externalId or description")
                rc = rc or 4
            else:
                _log(f"LIST ok: linked via "
                     f"{'externalId' if alert_id in linked_ext else 'description'}")
    finally:
        # --- 5/6. DELETE + VERIFY ---
        if uuids and args.keep:
            _log(f"KEEP flag set. Leaving {len(uuids)} IOC(s): {uuids}")
        elif uuids:
            rc = cleanup(client, uuids, scope) or rc

    if rc:
        return rc
    _log("Alert→Indicator pivot: READ → CREATE → LIST+LINK → DELETE → VERIFY"
         ", ALL OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
