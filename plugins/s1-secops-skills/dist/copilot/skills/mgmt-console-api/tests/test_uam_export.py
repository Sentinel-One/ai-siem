"""
UAM Export API test, READ-ONLY.

    GET /web/api/v2.1/unifiedalerts/export

Exercises:

    REJECT  no lower bound                      expect 400, code 4001001
    REJECT  window longer than 90 days          expect 400, code 4001005
    REJECT  limit above 100                     expect 400, code 4001002
    EXPORT  one export cycle over the last N hours, drained until
            pagination.nextCursor is null (an unread export holds a slot for 5 minutes)
    CHECK   every page has data[] and pagination.nextCursor; ids de-duplicate

Rejected requests (400) are validated before the rate limiter, so only the one export
cycle counts toward the default of 2 new exports per minute per service user.

A token whose permissions span several accounts must send exactly one accountId__in;
pass --account-id for that case.

Usage
-----
    python tests/test_uam_export.py
    python tests/test_uam_export.py --account-id <id> --hours 6

Exit code 0 on success, non-zero on any step failure. Needs a console at S-26.4.2 or
later; an older console returns 404 for the path, which is reported as a skip (exit 0).
"""
from __future__ import annotations

import argparse
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, Optional

SCRIPTS_DIR = Path(__file__).resolve().parent.parent / "scripts"
sys.path.insert(0, str(SCRIPTS_DIR))

from s1_client import S1Client, S1APIError  # noqa: E402

EXPORT = "/web/api/v2.1/unifiedalerts/export"


def _log(msg: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def _iso(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _error_codes(err: S1APIError) -> list:
    body = err.body if isinstance(err.body, dict) else {}
    return [e.get("code") for e in (body.get("errors") or []) if isinstance(e, dict)]


def expect_400(client: S1Client, label: str, params: Dict[str, Any], code: int) -> bool:
    try:
        client.get(EXPORT, params=params)
    except S1APIError as e:
        if e.status == 404:
            raise  # path absent: the caller reports a skip
        codes = _error_codes(e)
        if e.status == 400 and code in codes:
            _log(f"REJECT ok: {label} -> HTTP 400 codes={codes}")
            return True
        _log(f"REJECT unexpected: {label} -> HTTP {e.status} codes={codes} {e}")
        return False
    _log(f"REJECT FAILED: {label} was accepted")
    return False


def run_export(client: S1Client, base: Dict[str, Any], max_pages: int) -> Optional[int]:
    """Drain one export cycle. Returns the number of unique alerts, or None on failure."""
    seen: Dict[str, str] = {}
    cursor: Optional[str] = None
    pages = 0
    hard_cap = max_pages * 10
    while True:
        params = dict(base)
        if cursor:
            params["cursor"] = cursor
        resp = client.get(EXPORT, params=params)
        pages += 1
        if not isinstance(resp.get("data"), list) or "pagination" not in resp:
            _log(f"EXPORT FAILED: page {pages} has no data[] / pagination: {list(resp)}")
            return None
        for a in resp["data"]:
            aid = a.get("id")
            if not aid:
                _log(f"EXPORT FAILED: page {pages} has an alert with no id")
                return None
            prev = seen.get(aid)
            if prev is None or (a.get("updatedAt") or "") > prev:
                seen[aid] = a.get("updatedAt") or ""
        nxt = (resp.get("pagination") or {}).get("nextCursor")
        if not nxt:
            break
        if nxt == cursor:
            _log(f"EXPORT FAILED: page {pages} returned the same nextCursor again")
            return None
        cursor = nxt
        if pages == max_pages:
            # Keep reading: an abandoned export holds its slot for 5 minutes.
            _log(f"EXPORT note: more than {max_pages} pages, still draining")
        if pages >= hard_cap:
            _log(f"EXPORT FAILED: still paging after {hard_cap} pages; the export slot "
                 "frees itself after 5 minutes")
            return None
    _log(f"EXPORT ok: {pages} page(s), {len(seen)} unique alert(s), last nextCursor=null")
    return len(seen)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--account-id", default=None,
                    help="one account id, required when the token spans several accounts")
    ap.add_argument("--hours", type=float, default=2.0, help="export window (default 2 h)")
    ap.add_argument("--max-pages", type=int, default=50)
    args = ap.parse_args()

    client = S1Client(timeout=60)
    now = datetime.now(timezone.utc)
    scope = {"accountId__in": args.account_id} if args.account_id else {}
    _log(f"tenant={client.base_url}  window={args.hours} h  scope={scope or 'token'}")

    ok = True
    try:
        ok &= expect_400(client, "no lower bound", {"limit": 10, **scope}, 4001001)
    except S1APIError as e:
        if e.status == 404:
            _log("SKIP: export path not found (console older than S-26.4.2)")
            return 0
        raise
    ok &= expect_400(client, "window over 90 days", {
        "updatedAt__gte": _iso(now - timedelta(days=120)),
        "updatedAt__lt": _iso(now), **scope}, 4001005)
    ok &= expect_400(client, "limit above 100", {
        "updatedAt__gte": _iso(now - timedelta(hours=1)), "limit": 101, **scope}, 4001002)

    base = {"updatedAt__gte": _iso(now - timedelta(hours=args.hours)),
            "updatedAt__lt": _iso(now), "limit": 100, **scope}
    try:
        n = run_export(client, base, args.max_pages)
    except S1APIError as e:
        codes = _error_codes(e)
        if e.status == 400 and 4001007 in codes:
            _log("EXPORT FAILED: the token spans several accounts; pass --account-id")
        elif e.status == 429:
            _log(f"EXPORT FAILED: rate limited (codes={codes}); wait a minute and rerun")
        else:
            _log(f"EXPORT FAILED: HTTP {e.status} codes={codes} {e}")
        return 2
    if n is None:
        return 3
    if not ok:
        return 1
    _log("UAM export: REJECT x3 -> EXPORT drained, ALL OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
