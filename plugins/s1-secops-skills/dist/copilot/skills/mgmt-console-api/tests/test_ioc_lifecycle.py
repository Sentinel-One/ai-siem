"""
IOC lifecycle round-trip test, REVERSIBLE.

Purpose
-------
Prove the skill can handle the full Threat Intelligence IOC workflow end-to-end
against a live tenant without leaving state behind:

    PRECHECK GET    /web/api/v2.1/threat-intelligence/iocs?accountIds|siteIds=<scope>
    CREATE   POST   /web/api/v2.1/threat-intelligence/iocs  (body: {filter: {accountIds|siteIds}, data: [...]})
    LIST     GET    /web/api/v2.1/threat-intelligence/iocs?uuids=<ids>&accountIds|siteIds=<scope>
    DELETE   DELETE /web/api/v2.1/threat-intelligence/iocs  (body: {filter: {accountIds|siteIds, uuids}})
    VERIFY   GET    by uuids and by name, at the same scope (expect 0)

Every call names its account or site. Without it the console treats the call
as global scope, and an account- or site-level token gets HTTP 403 4030010
("No permissions for requested scope" or "This page doesn't support
multi-scopes users yet"). Any 403 fails the test: it is never a skip.

The CREATE response carries each new IOC's `uuid`. Those uuids drive the LIST
check and the DELETE, and the DELETE runs in a `finally` block, so a failed
LIST or an exception after CREATE still removes what this run created.

Each IOC also carries a per-run `source`, `externalId` and `name` (ISO
timestamp plus random suffix), so the VERIFY name search only matches this run.

All test IOCs use non-malicious indicator values:
    - IPV4   192.0.2.1       (TEST-NET-1, RFC 5737 documentation)
    - IPV4   198.51.100.1    (TEST-NET-2, RFC 5737)
    - DNS    example.com     (RFC 2606 reserved)
    - MD5    deterministic hash of "smoke-test-<run_tag>"
    - SHA256 deterministic hash of "smoke-test-<run_tag>"

SHA256/MD5 values must be non-zero (S1 rejects the empty-file hash as
`hashes_empty_file`). Deterministic run-tag-derived hashes avoid collisions
across parallel runs.

Usage
-----
    python tests/test_ioc_lifecycle.py --site-id <site id>
    python tests/test_ioc_lifecycle.py --account-id <account id>
    python tests/test_ioc_lifecycle.py --site-id <id> --keep      # leave the IOCs
    python tests/test_ioc_lifecycle.py --site-id <id> --count 3   # IOCs to create (default 5)

With neither flag, the token must reach exactly one account, which is used.

Exit code 0 on full round-trip success, non-zero on any step failure.
"""
from __future__ import annotations

import argparse
import hashlib
import json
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
IOC_PATH = "/web/api/v2.1/threat-intelligence/iocs"


def _template_iocs(run_tag: str) -> List[Dict[str, Any]]:
    """Safe-to-submit indicator values. Hashes are derived from run_tag so
    they are unique per run (no collision across parallel runs) and never
    match real malware."""
    seed = f"smoke-test-{run_tag}".encode()
    return [
        {"type": "IPV4",   "value": "192.0.2.1"},
        {"type": "IPV4",   "value": "198.51.100.1"},
        {"type": "DNS",    "value": "example.com"},
        {"type": "MD5",    "value": hashlib.md5(seed).hexdigest()},
        {"type": "SHA256", "value": hashlib.sha256(seed).hexdigest()},
    ]


def _log(msg: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def build_test_iocs(run_tag: str, count: int) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    now_iso = datetime.now(timezone.utc).isoformat(timespec="seconds")
    templates = _template_iocs(run_tag)
    for i, t in enumerate(templates[:count]):
        out.append({
            **t,
            "method":      "EQUALS",
            "source":      run_tag,   # tag for safe later deletion
            "externalId":  f"{run_tag}-{i}",
            "name":        f"{run_tag}-ioc-{i}",
            "description": f"Smoke-test IOC created {now_iso}. Safe to delete.",
            "severity":    1,
            "labels":      ["smoke-test", run_tag],
        })
    return out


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


def create_iocs(client: S1Client, iocs: List[Dict[str, Any]],
                scope: Dict[str, list]) -> Dict[str, Any]:
    body = {"filter": dict(scope), "data": iocs}
    return client.post(IOC_PATH, json_body=body)


def list_by_uuids(client: S1Client, uuids: List[str],
                  scope: Dict[str, list]) -> List[Dict[str, Any]]:
    params = {"uuids": ",".join(uuids), "limit": 100}
    params.update(_scope_params(scope))
    return list(client.iter_items(IOC_PATH, params=params))


def list_by_run_tag(client: S1Client, run_tag: str,
                    scope: Dict[str, list]) -> List[Dict[str, Any]]:
    # GET /iocs filter: `name__contains` works, `source` does NOT. Our test
    # IOCs embed run_tag in both source AND name, so we search by name and
    # post-filter on source.
    params = {"name__contains": run_tag, "limit": 100}
    params.update(_scope_params(scope))
    return [row for row in client.iter_items(IOC_PATH, params=params)
            if (row.get("source") or "") == run_tag]


def delete_by_uuids(client: S1Client, uuids: List[str],
                    scope: Dict[str, list]) -> Dict[str, Any]:
    # DELETE /iocs takes a body with a filter. IOC records use `uuid` as the
    # primary key and the filter field is `uuids`: we only delete what this
    # run created.
    body = {"filter": {**scope, "uuids": uuids}}
    return client.request("DELETE", IOC_PATH, json_body=body)


def cleanup(client: S1Client, uuids: List[str], run_tag: str,
            scope: Dict[str, list]) -> int:
    """Delete this run's IOCs by uuid and prove they are gone. Returns 0 or an exit code."""
    _log(f"DELETE: removing {len(uuids)} test IOC(s) by uuid")
    try:
        del_resp = delete_by_uuids(client, uuids, scope)
    except S1APIError as e:
        _log(f"DELETE FAILED: HTTP {e.status} {e}")
        _log(f"Manual cleanup required: uuids={uuids}")
        return 3
    affected = (del_resp.get("data") or {}).get("affected")
    _log(f"DELETE ok: affected={affected}")
    if affected != len(uuids):
        _log(f"DELETE FAILED: expected affected={len(uuids)}")

    time.sleep(2)
    _log("VERIFY: re-query by uuid and by name should be empty")
    remaining = {r.get("uuid") for r in list_by_uuids(client, uuids, scope)} & set(uuids)
    remaining |= {r.get("uuid") for r in list_by_run_tag(client, run_tag, scope)}
    if remaining:
        _log(f"VERIFY FAILED: {len(remaining)} indicator(s) still present")
        return 4
    _log("VERIFY ok: zero remaining")
    return 0 if affected == len(uuids) else 3


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--count", type=int, default=5,
                    help="number of IOCs to create (max 5)")
    ap.add_argument("--keep", action="store_true",
                    help="do not delete after test (for manual inspection)")
    ap.add_argument("--account-id", help="create the IOCs at this account")
    ap.add_argument("--site-id", help="create the IOCs at this site")
    args = ap.parse_args()

    client = S1Client(timeout=30)
    scope = resolve_scope(client, args.account_id, args.site_id)
    run_tag = RUN_TAG
    iocs = build_test_iocs(run_tag, args.count)
    _log(f"tenant={client.base_url}  run_tag={run_tag}  iocs={len(iocs)}  "
         f"scope={sorted(scope)[0]}")

    # Precheck at the same scope as the writes. A 403 here (4030010 on a token
    # whose user spans several accounts, or on an unreachable scope) is a
    # failure, not a skip: the test proved nothing.
    _log("PRECHECK: GET /iocs at the test scope")
    try:
        client.get(IOC_PATH, params={"limit": 1, **_scope_params(scope)})
    except S1APIError as e:
        _log(f"PRECHECK FAILED: HTTP {e.status} {e}")
        if e.status == 403:
            _log("The token cannot read IOCs at this scope. Pass the --site-id or "
                 "--account-id the token was minted at, or use a keychain profile "
                 "whose token is minted at a single account or site "
                 "(S1_PROFILE=<name>).")
        return 1
    _log("PRECHECK ok")

    uuids: List[str] = []
    rc = 0
    try:
        # --- CREATE ---
        _log("CREATE: posting IOC batch")
        try:
            resp = create_iocs(client, iocs, scope)
        except S1APIError as e:
            _log(f"CREATE FAILED: HTTP {e.status} {e}")
            return 2
        created = resp.get("data") or []
        uuids = [r["uuid"] for r in created if r.get("uuid")]
        _log(f"CREATE ok: {len(created)} indicator(s) created, {len(uuids)} uuid(s) returned")
        if len(uuids) != len(iocs):
            _log(f"CREATE FAILED: expected {len(iocs)} uuids from the response")
            rc = 2

        # --- LIST (uuids, at the same scope) ---
        time.sleep(2)  # small settle window for indexing
        _log("LIST: filter by uuids at the test scope")
        found = [r for r in list_by_uuids(client, uuids, scope)
                 if (r.get("source") or "") == run_tag] if uuids else []
        found_ids = {r.get("uuid") for r in found}
        if found_ids != set(uuids) or not uuids:
            _log(f"LIST FAILED: {len(found_ids & set(uuids))} of {len(iocs)} "
                 "created IOCs listed at their scope")
            rc = rc or 5
        else:
            _log(f"LIST ok: all {len(found)} created IOCs listed")
    finally:
        if uuids and args.keep:
            _log("KEEP flag set, leaving test IOCs in place. Clean up manually with:")
            filt = json.dumps({"filter": {**scope, "uuids": uuids}})
            print(f'  python scripts/call_endpoint.py DELETE {IOC_PATH} --json \'{filt}\'')
        elif uuids:
            rc = cleanup(client, uuids, run_tag, scope) or rc

    if rc:
        return rc
    _log("IOC lifecycle: CREATE → LIST → DELETE → VERIFY, ALL OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
