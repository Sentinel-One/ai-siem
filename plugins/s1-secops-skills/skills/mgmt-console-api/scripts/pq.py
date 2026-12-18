"""
SentinelOne Long Running Query (LRQ) runner -- the foolproof path for
"query logs via the mgmt console API".

Why this module exists
----------------------
Every time an LRQ is rolled inline with `requests.post(...)`, something
goes wrong: wrong auth prefix, wrong endpoint path, missing
`X-Dataset-Query-Forward-Tag`, a wrong or missing scope, no retry on
transient 5xx, no 0-rows debugging. This module encapsulates the
entire launch-poll-cancel lifecycle so the caller writes one line:

    from s1_client import S1Client
    from pq import run_pq

    c = S1Client()
    res = run_pq(c, "dataSource.name='Example Source' "
                    "| group ct=count() by event.type | sort -ct",
                 hours=24)
    print(res["row_count"], "rows")
    for row in res["rows"]:
        print(row)

The same JWT that S1Client uses for ApiToken REST auth is used here
with the `Bearer` prefix that LRQ requires. The endpoint is
`POST /sdl/v2/api/queries` on the tenant's own console host -- NOT
`/web/api/v2.1/sdl/v2/api/queries`, NOT `xdr.<region>.sentinelone.net`.

Key behaviors
-------------
* Auth:          Authorization: Bearer <jwt>   (flipped from ApiToken)
* Endpoint:      <console>/sdl/v2/api/queries   (launch, poll, cancel)
* Forward tag:   X-Dataset-Query-Forward-Tag captured on POST, echoed
                 on every GET and DELETE (mandatory; LRQ rejects
                 otherwise)
* Poll cadence:  every 1.0s (query expires 30s after last poll)
* Retry:         5xx + connection errors retried with exponential
                 backoff (0.5, 1.0, 2.0, 4.0s; max 5 attempts). 429
                 honors Retry-After if present.
* Relaunch:      a query that still fails with a server error (429, a
                 gateway error, a 5xx on a poll, or a launch 500 whose body
                 names throttling), a network error, or a 404 on a
                 poll (the query expired: "Requested token=... not
                 found") is relaunched with backoff, up to 4 times
                 (LRQ_RELAUNCHES). A 400 is the query itself and is
                 raised at once. The result carries `relaunches`.
* Scope:         scope_guard.resolve_scope() runs before the launch. On a
                 token that reaches more than one account an unscoped
                 query is refused (scope_required / tenant_wide_blocked);
                 pass scope= "<accountId>[:<siteId>]", a list, or "all"
                 when the user asked for every account.
* Cancel:        always called, even on success or error path, to
                 release the per-account concurrent query budget.
* Discovery:     list_data_sources(c, hours=24) is the FIRST call you
                 should make when a user names a data source you've
                 never queried on this tenant. It answers "does this
                 exist?" and "what's the exact string?" before you
                 write a filter.

0-rows debugging ladder
-----------------------
If `run_pq` returns 0 rows, do NOT widen the time window first. In
order:

  1. Call `list_data_sources(c, hours=24)` to confirm the data source
     string you're filtering on actually exists on this tenant and is
     spelled the way you think (case-sensitive, spaces/punctuation
     matter).
  2. Check `matchCount` vs `row_count`. `matchCount=0` means the
     initial filter eliminated everything; `matchCount>0` with
     `row_count=0` means your post-filter pipeline (|group, |filter,
     |filter after group) threw everything out.
  3. Only after both of those come back clean, widen the time range.
"""
from __future__ import annotations

import random
import re
import time
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, Optional, Tuple, TypeVar

import requests

from scope_guard import ScopeError, add_site_filter, resolve_scope, site_token_fallback  # noqa: F401 (re-exported)

# Identifies requests from the s1-secops-skills plugin to the SentinelOne and SDL APIs.
# tools/check_user_agent.py keeps the version equal to the plugin version.
USER_AGENT = "s1-secops-skills/1.4.13"


# ---------------------------------------------------------------------- auth

def _bearer_headers(jwt: str, forward_tag: Optional[str] = None
                    ) -> Dict[str, str]:
    h = {"Authorization": f"Bearer {jwt}",
         "Content-Type": "application/json",
         "User-Agent": USER_AGENT}
    if forward_tag:
        h["X-Dataset-Query-Forward-Tag"] = forward_tag
    return h


# ---------------------------------------------------------------- time range

def _resolve_window(
    *,
    hours: Optional[float],
    days: Optional[float],
    start_time: Optional[str],
    end_time: Optional[str],
) -> tuple[str, str]:
    """Accept any of (hours=, days=, start_time=+end_time=) and return
    ISO-8601 Z-suffixed strings. `hours`/`days` are relative to now
    (UTC). Mixing forms raises ValueError."""
    if start_time and end_time:
        if hours is not None or days is not None:
            raise ValueError(
                "pass either start_time+end_time OR hours/days, not both")
        return start_time, end_time
    if start_time or end_time:
        raise ValueError(
            "start_time and end_time must be passed together")
    now = datetime.now(timezone.utc).replace(microsecond=0)
    hours_total = (hours or 0) + (days or 0) * 24
    if hours_total <= 0:
        hours_total = 24
    start = now - timedelta(hours=hours_total)
    iso = lambda d: d.strftime("%Y-%m-%dT%H:%M:%SZ")
    return iso(start), iso(now)


# ---------------------------------------------------------------- retry core

_RETRY_STATUSES = {429, 500, 502, 503, 504}
_CONNECTION_ERRORS = (requests.ConnectionError, requests.Timeout)
LRQ_RELAUNCHES = 4      # whole-query relaunches after a transient failure


class PQError(RuntimeError):
    """Raised when the LRQ lifecycle fails in a way retries couldn't fix.

    `transient` is True when relaunching the query can fix it: a server
    error (5xx or 429) on launch or poll, a network error, or a 404 on a
    poll (the query expired). A 400 is the query itself: not transient.
    """

    def __init__(self, message: str, *, status: Optional[int] = None,
                 body: Any = None, transient: bool = False):
        super().__init__(message)
        self.status = status
        self.body = body
        self.transient = transient


# A launch 500 whose body says the backend is busy, not that the query is wrong.
_TRANSIENT_500 = re.compile(r"RequestLimitExceeded|ProvisionedThroughput|throttl|rate.?limit|"
                            r"timed? ?out|temporarily|unavailable|try again", re.I)


def lrq_status_transient(status: Optional[int], *, poll: bool, body: str = "") -> bool:
    """True when an LRQ HTTP status is worth a relaunch of the query.

    SDL also answers some invalid queries with a plain 500 on launch, so a
    launch 500 is transient only when its body names throttling or capacity.
    A 429, a gateway error (502 to 504), any 5xx on a poll and a 404 on a
    poll (the query expired) are transient.
    """
    if status is None:
        return False
    if status == 500 and not poll:
        return bool(_TRANSIENT_500.search(body or ""))
    return status >= 500 or status == 429 or (poll and status == 404)


_T = TypeVar("_T")


def run_with_relaunch(attempt: Callable[[], _T], *,
                      relaunches: int = LRQ_RELAUNCHES) -> Tuple[_T, int]:
    """Run one launch-poll-cancel `attempt`, relaunching on a transient PQError.

    Backoff is exponential with jitter (2, 4, 8, 16 s, plus up to 1 s).
    Returns (result, relaunches_used). A permanent PQError, or a
    transient one after `relaunches` relaunches, is raised.
    """
    for n in range(relaunches + 1):
        try:
            return attempt(), n
        except PQError as e:
            if not e.transient or n >= relaunches:
                raise
            time.sleep(min(2.0 * 2 ** n, 16.0) + random.random())
    raise AssertionError("unreachable")


def _request_with_retry(
    method: str,
    url: str,
    *,
    headers: Dict[str, str],
    json_body: Any = None,
    timeout: float = 30.0,
    max_attempts: int = 5,
) -> requests.Response:
    """HTTP call with exponential backoff on 5xx/429/connection errors.

    The DNS-cache-overflow 503s and transient timeouts observed behind
    some egress proxies are the motivating case. Caller still gets the
    final response (success or non-retryable error) -- this function
    never swallows a real 4xx.
    """
    last_exc: Optional[Exception] = None
    last_resp: Optional[requests.Response] = None
    backoff = 0.5
    for attempt in range(1, max_attempts + 1):
        try:
            resp = requests.request(
                method, url, headers=headers, json=json_body, timeout=timeout)
        except _CONNECTION_ERRORS as e:
            if isinstance(e, requests.exceptions.ProxyError):
                raise PQError(
                    f"Sandbox proxy blocked {method} {url}. "
                    f"The Cowork sandbox egress proxy returns 403 on HTTPS CONNECT "
                    f"to sentinelone.net. Use s1-secops-mcp MCP tools instead "
                    f"(powerquery_run, powerquery_schema_discover), which run locally "
                    f"and bypass the sandbox proxy. This is not a credential issue."
                ) from e
            last_exc = e
            if attempt == max_attempts:
                raise PQError(
                    f"{method} {url} failed after {max_attempts} attempts: "
                    f"{type(e).__name__}: {e}", transient=True) from e
            time.sleep(backoff)
            backoff = min(backoff * 2, 8.0)
            continue
        if resp.status_code in _RETRY_STATUSES and attempt < max_attempts:
            last_resp = resp
            # Honor Retry-After on 429 if present; otherwise exp backoff.
            retry_after = resp.headers.get("Retry-After")
            if retry_after:
                try:
                    # Cap honored Retry-After at 30s so a hostile or buggy
                    # header cannot stall the retry loop for minutes.
                    sleep_s = min(float(retry_after), 30.0)
                except ValueError:
                    sleep_s = backoff
            else:
                sleep_s = backoff
            time.sleep(sleep_s)
            backoff = min(backoff * 2, 8.0)
            continue
        return resp
    # Should be unreachable, but be defensive:
    if last_resp is not None:
        return last_resp
    raise PQError(f"{method} {url} exhausted retries without response "
                  f"(last_exc={last_exc!r})")


# ------------------------------------------------------------ core LRQ calls

def _launch(base_url: str, jwt: str, body: Dict[str, Any], timeout: float,
            scope_header: Optional[str] = None) -> tuple[str, str]:
    """POST /sdl/v2/api/queries. Returns (queryId, forward_tag).

    `scope_header` sets S1-Scope: lookup tables are per scope, and | dataset /
    | lookup read the copy at the header's scope."""
    url = f"{base_url.rstrip('/')}/sdl/v2/api/queries"
    headers = _bearer_headers(jwt)
    if scope_header:
        headers["S1-Scope"] = scope_header
    r = _request_with_retry(
        "POST", url, headers=headers, json_body=body,
        timeout=timeout)
    if r.status_code >= 400:
        raise PQError(f"LRQ launch failed: HTTP {r.status_code} "
                      f"{r.text[:400]}", status=r.status_code, body=r.text,
                      transient=lrq_status_transient(r.status_code, poll=False,
                                                     body=r.text))
    try:
        data = r.json()
    except ValueError:
        raise PQError(f"LRQ launch returned non-JSON: {r.text[:400]}")
    qid = data.get("id")
    ftag = r.headers.get("X-Dataset-Query-Forward-Tag")
    if not qid:
        raise PQError(f"LRQ launch missing id: {data}")
    if not ftag:
        raise PQError("LRQ launch response missing "
                      "X-Dataset-Query-Forward-Tag header (required for "
                      "subsequent GET/DELETE routing)")
    return qid, ftag


def _poll_once(base_url: str, jwt: str, qid: str, ftag: str,
               last_seen: int, timeout: float) -> Dict[str, Any]:
    url = (f"{base_url.rstrip('/')}/sdl/v2/api/queries/{qid}"
           f"?lastStepSeen={last_seen}")
    r = _request_with_retry(
        "GET", url, headers=_bearer_headers(jwt, ftag), timeout=timeout)
    if r.status_code >= 400:
        # A 404 on a poll is an expired query (no poll within 30 s), not a
        # bad query: transient, so run_pq relaunches it.
        raise PQError(f"LRQ poll failed: HTTP {r.status_code} "
                      f"{r.text[:400]}", status=r.status_code, body=r.text,
                      transient=lrq_status_transient(r.status_code, poll=True))
    try:
        return r.json()
    except ValueError:
        raise PQError(f"LRQ poll returned non-JSON: {r.text[:400]}")


def _cancel(base_url: str, jwt: str, qid: str, ftag: str, timeout: float
            ) -> None:
    """Best-effort cancel. Never raises -- we don't want cleanup to
    mask a real result."""
    try:
        url = f"{base_url.rstrip('/')}/sdl/v2/api/queries/{qid}"
        _request_with_retry(
            "DELETE", url, headers=_bearer_headers(jwt, ftag),
            timeout=timeout, max_attempts=2)
    except Exception:
        pass


# ------------------------------------------------- ingest-metering exclusion
#
# Every ingest writes receive-time accounting rows under the source's own
# dataSource.name: tag='logVolume', metric logBytes|logEvents, value, path1,
# no event fields. They inflate per-source counts and make a silent source look
# live. run_pq excludes them by default by ANDing METERING_PREDICATE into the
# INITIAL filter (the scan stage, the cheapest place to drop rows). `!=` keeps
# rows that have no `tag`, so the older `(tag != 'logVolume' OR !(tag = *))`
# form is redundant: live-verified 2026-10-03 over a fixed 12h window, both
# returned 375,654 and unfiltered 383,044 minus 7,390 metering reconciles.
# Mirrors s1-secops-mcp/lib/metering.js; keep the two in step.

METERING_PREDICATE = "tag != 'logVolume'"
_PASSTHROUGH_COMMANDS = {"datasource", "dataset", "join", "union",
                         "inputlookup", "lookup", "savelookup"}
# The opening command's name. A join can carry its type first
# (`| [sql] [inner|left|outer] join`), so skip that prefix to reach `join`;
# otherwise `| left join` reads as `left` and gets the predicate prepended,
# which SDL rejects (400 "join can only be used as the first command").
_OPENING_COMMAND = re.compile(
    r"^\|\s*(?:sql\s+)?(?:(?:inner|left|outer)\s+)?([A-Za-z_]+)", re.IGNORECASE)


def _first_top_level_pipe(q: str) -> int:
    """Index of the first `|` outside quotes and at parenthesis depth 0, or -1.

    Depth matters: a subquery in the initial filter
    (`f in (a | group 1 by f) | group n=count()`) has its own `|`, and splitting
    there produced unbalanced parentheses and HTTP 400 `Expected ")"`. A `//`
    comment outside quotes runs to the end of the line; a `|` inside it is not a
    pipe.
    """
    quote = None
    depth = 0
    i = 0
    while i < len(q):
        c = q[i]
        if quote:
            if c == "\\":
                i += 2
                continue
            if c == quote:
                quote = None
        elif c == "/" and q[i + 1:i + 2] == "/":
            nl = q.find("\n", i)
            if nl == -1:
                return -1
            i = nl
        elif c in ("'", '"'):
            quote = c
        elif c == "(":
            depth += 1
        elif c == ")":
            depth = max(0, depth - 1)
        elif c == "|" and depth == 0:
            return i
        i += 1
    return -1


def strip_leading_comments(q: str) -> str:
    """The query without the whitespace and whole-line // comments that open it, or the query
    unchanged when it does not open with a comment. A comment-only first line is not an initial
    filter: wrapping it as one sends (// note\n), which SDL rejects (HTTP 400)."""
    t = q.lstrip()
    if not t.startswith("//"):
        return q
    while t.startswith("//"):
        nl = t.find("\n")
        t = "" if nl == -1 else t[nl + 1:].lstrip()
    return t


def exclude_metering(query: str) -> Tuple[str, bool, str]:
    """Return (query_to_send, applied, reason). Never raises."""
    q = query or ""
    if re.search(r"logVolume", q, re.IGNORECASE):
        return q, False, "query references logVolume explicitly"
    body = strip_leading_comments(q)
    pipe = _first_top_level_pipe(body)
    initial = (body if pipe == -1 else body[:pipe]).strip()
    rest = "" if pipe == -1 else body[pipe:]
    if not initial:
        m = _OPENING_COMMAND.match(rest)
        if not m:
            return q, False, "empty query"
        cmd = m.group(1).lower()
        if cmd in _PASSTHROUGH_COMMANDS:
            return q, False, f"query opens with | {cmd}, which does not scan the event stream directly"
        return f"{METERING_PREDICATE} {rest}", True, "added as the initial filter"
    tail = f" {rest}" if rest else ""
    return f"{METERING_PREDICATE} and ({initial}\n){tail}", True, "ANDed into the initial filter"


# ------------------------------------------------------------ public surface

def run_pq(
    client: Any,
    query: str,
    *,
    hours: Optional[float] = None,
    days: Optional[float] = None,
    start_time: Optional[str] = None,
    end_time: Optional[str] = None,
    tenant: bool = True,
    account_ids: Optional[List[str]] = None,
    scope: Optional[str] = None,
    priority: str = "HIGH",
    result_type: str = "TABLE",
    poll_interval_s: float = 1.0,
    poll_deadline_s: float = 180.0,
    request_timeout_s: float = 30.0,
    include_metering: bool = False,
    edr_strict: bool = False,
) -> Dict[str, Any]:
    """Run one PowerQuery via the LRQ API and return the result.

    SDL ingest-metering rows (tag='logVolume') are excluded by default; see
    exclude_metering(). Pass include_metering=True for ingest-volume or
    data-usage questions. The result carries `meteringExcluded` and, when
    applied, `effectiveQuery` (the text actually sent).

    The ONE call that replaces hand-rolled launch/poll/cancel. Pass
    the same S1Client you use for REST; the JWT is reused with a
    Bearer prefix. The tenant console base_url is reused as-is.

    Parameters
    ----------
    client : S1Client
        Any object exposing `api_token` (the raw JWT) and `base_url`.
    query : str
        The PowerQuery string. Do NOT wrap in an outer object; pass
        the query text as you'd write it in Event Search.
    hours / days : number, optional
        Relative time window anchored at now (UTC). Pass exactly one
        of (hours=, days=, start_time+end_time). If none given,
        defaults to 24 hours.
    start_time / end_time : ISO-8601 string, optional
        Absolute window. Must be passed together. Z-suffixed UTC.
    scope : str, optional
        "<accountId>", "<accountId>:<siteId>", "<a1>,<a2>" or "all".
        Default: the S1_SCOPE setting. The scope guard (scope_guard.py)
        decides before anything is launched: on a token that reaches more
        than one account an unscoped query raises ScopeError
        (scope_required or tenant_wide_blocked). Use "all" only when the
        user asked for every account. A site adds site.id='<siteId>' to
        the initial filter. The result carries `scopeApplied`.
    tenant : bool, default True
        Kept for older callers. False needs `account_ids` or `scope`:
        tenant=false without accountIds returns only global-level rows.
    account_ids : list[str], optional
        Account IDs to scope to, the same as scope "<a1>,<a2>".
    priority : "HIGH" | "LOW", default "HIGH"
    result_type : "TABLE" (default) | other LRQ result types
    poll_interval_s : float, default 1.0
        How often to GET. LRQ expires the query 30s after the last
        poll, so this MUST stay <= ~5s.
    poll_deadline_s : float, default 180.0
        Wall-clock cap on how long to wait for completion.
    request_timeout_s : float, default 30.0
        Per-HTTP-call socket timeout.
    edr_strict : bool, default False
        Send top-level `scheme: "edr"` (platform S-26.2.6). An unknown or
        wrongly cased EDR field then fails with HTTP 400 "Unknown EDR
        field" (raised as PQError) instead of a silent matchCount=0.
        Correct fields return the same rows. Use for SentinelOne EDR
        queries only.

    Returns
    -------
    dict with keys:
        id           : queryId (useful for log correlation)
        elapsed_s    : wall clock, launch to done
        matchCount   : events matched by the initial filter
                       (before | group, | filter, etc.)
        row_count    : rows in the final output
        columns      : list of column names
        values       : list of lists, raw LRQ 2D table
        rows         : list of dicts, zipped {column: value} (convenience)
        data         : the full `data` block from the final poll
                       (for advanced callers who want stats / paging)
        relaunches   : how many times the query was relaunched after a
                       transient failure (0 on a clean run)

    Raises
    ------
    PQError
        On a 400 (the query), a failure still transient after
        LRQ_RELAUNCHES relaunches, or the poll deadline exceeded.
    """
    base_url = client.base_url
    jwt = client.api_token
    if not jwt or not base_url:
        raise PQError("client is missing api_token or base_url")

    start_iso, end_iso = _resolve_window(
        hours=hours, days=days,
        start_time=start_time, end_time=end_time)

    if not tenant and not account_ids and not scope:
        raise ValueError("tenant=False needs account_ids or scope: without accountIds "
                         "LRQ returns only global-level rows")
    scoped = resolve_scope(base_url, jwt, scope, account_ids=account_ids)
    if scoped["siteId"]:
        query = add_site_filter(query, scoped["siteId"])

    if include_metering:
        metering_applied, metering_reason = False, "include_metering=True"
    else:
        query, metering_applied, metering_reason = exclude_metering(query)

    body: Dict[str, Any] = {
        "queryType": "PQ",
        "startTime": start_iso,
        "endTime": end_iso,
        "queryPriority": priority,
        "pq": {"query": query, "resultType": result_type},
    }
    if edr_strict:
        body["scheme"] = "edr"
    body.update(scoped["body"])

    t0 = time.time()

    def _attempt() -> Tuple[str, Dict[str, Any]]:
        try:
            qid, ftag = _launch(base_url, jwt, body, timeout=request_timeout_s,
                                scope_header=scoped["header"])
        except PQError as e:
            fallback = site_token_fallback(scoped, e.status, e.body, base_url, jwt)
            if fallback is None:
                raise
            body.pop("accountIds", None)
            body.update(fallback)
            qid, ftag = _launch(base_url, jwt, body, timeout=request_timeout_s,
                                scope_header=scoped["header"])
        last_seen = 0
        last_data: Dict[str, Any] = {}
        deadline = time.time() + poll_deadline_s
        try:
            while True:
                now = time.time()
                if now > deadline:
                    raise PQError(
                        f"LRQ poll deadline ({poll_deadline_s}s) exceeded "
                        f"for query {qid}. Consider narrowing the initial "
                        f"filter or raising poll_deadline_s.")
                last_data = _poll_once(
                    base_url, jwt, qid, ftag, last_seen,
                    timeout=request_timeout_s)
                steps_done = int(last_data.get("stepsCompleted") or 0)
                steps_total = int(last_data.get("stepsTotal") or 0)
                last_seen = steps_done
                if steps_total > 0 and steps_done >= steps_total:
                    return qid, last_data
                time.sleep(poll_interval_s)
        finally:
            _cancel(base_url, jwt, qid, ftag, timeout=request_timeout_s)

    (qid, last_data), relaunches = run_with_relaunch(_attempt)

    data_block = last_data.get("data") or {}
    raw_columns = data_block.get("columns") or []
    values = data_block.get("values") or []
    # LRQ returns `columns` as a list of dicts like
    # {"name": "dataSource.name", "cellType": "STRING", "decimalPlaces": 0}.
    # Callers want a flat list of names for zipping, so flatten defensively
    # -- tolerate either dict-shaped or already-string column entries in
    # case a future response format change makes them strings.
    column_names: List[str] = []
    for col in raw_columns:
        if isinstance(col, dict):
            column_names.append(str(col.get("name") or ""))
        else:
            column_names.append(str(col))
    rows = [dict(zip(column_names, v)) for v in values]
    # `matchCount` lives inside the `data` block in the LRQ response
    # (count of events matched by the initial filter, BEFORE
    # |group/|filter stages). Tolerate either location in case a
    # future response format promotes it to the top.
    match_count = data_block.get("matchCount")
    if match_count is None:
        match_count = last_data.get("matchCount")
    return {
        "id": qid,
        "elapsed_s": round(time.time() - t0, 2),
        "relaunches": relaunches,
        "matchCount": match_count,
        "row_count": len(values),
        "columns": column_names,
        "column_meta": raw_columns,
        "values": values,
        "rows": rows,
        "data": data_block,
        "meteringExcluded": metering_applied,
        "scopeApplied": scoped["scopeApplied"],
        **({"effectiveQuery": query} if metering_applied or scoped["siteId"] else {}),
        **({} if metering_applied else {"meteringNote": metering_reason}),
    }


def list_data_sources(
    client: Any,
    *,
    hours: float = 24,
    limit: int = 200,
    include_category: bool = True,
    scope: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Enumerate the `dataSource.name` values visible on this tenant.

    Use this BEFORE filtering by a vendor-named data source ("Prompt
    Security", "Zscaler Internet Access", "FortiGate UTM", etc.). The
    enumeration answers two questions at once:

      1. Does this data source actually land on this tenant?
      2. What's the EXACT string -- the filter is case-sensitive and
         punctuation-sensitive, and vendors don't always use the name
         you'd guess.

    Example
    -------
        >>> sources = list_data_sources(c, hours=24)
        >>> [s["dataSource.name"] for s in sources[:5]]
        ['SentinelOne', 'Example Source', 'Azure', 'Okta', ...]

    Returns a list of dicts sorted by descending event count.
    """
    if include_category:
        query = ("dataSource.name = * "
                 "| group ct = count() "
                 "  by dataSource.name, dataSource.category "
                 "| sort -ct "
                 f"| limit {limit}")
    else:
        query = ("dataSource.name = * "
                 "| group ct = count() by dataSource.name "
                 "| sort -ct "
                 f"| limit {limit}")
    res = run_pq(client, query, hours=hours, scope=scope)
    rows = res["rows"]
    # The LRQ engine can return null for count() on some category-bucketed rows.
    # Normalise here so callers never receive ct=None.
    for row in rows:
        if row.get("ct") is None:
            row["ct"] = 0
    return rows
