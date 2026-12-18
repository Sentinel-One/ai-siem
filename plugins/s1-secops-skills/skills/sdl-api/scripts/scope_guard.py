"""Scope guard: no query fans out across every account a token can reach by accident.

A global or multi-account console token reaches many accounts, and a Long Running
Query sent with ``tenant: true`` runs across all of them. This module decides the
scope of every query BEFORE anything is launched:

* Single-account token (it reaches one account): nothing changes. An unscoped
  query runs as before.
* Multi-account token with a scope: the query runs on that scope only.
* Multi-account token with no scope: refused. With up to S1_MAX_TENANT_ACCOUNTS
  accounts (default 100) the error is ``scope_required`` and lists the reachable
  accounts. Above that it is ``tenant_wide_blocked``.
* ``"all"``: every account, only when the user explicitly asked for it, and only
  when the token reaches at most S1_MAX_TENANT_ACCOUNTS accounts. The operator
  can lift that limit with S1_ALLOW_TENANT_WIDE=true in the environment.

A scope is ``"<accountId>"``, ``"<accountId>:<siteId>"``, a list
``"<a1>,<a2>"`` (up to S1_MAX_TENANT_ACCOUNTS ids) or ``"all"``. With no scope
argument the S1_SCOPE setting is used.

The token's reach comes from GET /web/api/v2.1/user (scope, scopeRoles) and
GET /web/api/v2.1/accounts?countOnly=true (pagination.totalItems), cached per
process for each console and token. If the count cannot be read the guard fails
closed: an unscoped or "all" query is refused, a scoped one still runs.

Copies of this file live in mgmt-console-api, sdl-api and sdl-solutions
scripts/. They must stay byte-identical (mgmt-console-api/tests/test_scope_guard.py).
Mirrors s1-secops-mcp/lib/scope-guard.js. Stdlib only.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple

# Identifies requests from the s1-secops-skills plugin to the SentinelOne API.
# tools/check_user_agent.py keeps the version equal to the plugin version.
USER_AGENT = "s1-secops-skills/1.4.13"

ENV_SCOPE = "S1_SCOPE"
ENV_MAX = "S1_MAX_TENANT_ACCOUNTS"
ENV_ALLOW = "S1_ALLOW_TENANT_WIDE"
DEFAULT_MAX_TENANT_ACCOUNTS = 100
ALL = "all"
DOCS = "docs/scope.md"
REACH_TTL_S = 300   # accounts added to the token later are seen within this

# fetch(url, headers) -> (status, parsed JSON or None). Injected by tests.
Fetch = Callable[[str, Dict[str, str]], Tuple[int, Any]]

_CACHE: Dict[Tuple[str, str], Dict[str, Any]] = {}   # value carries "_at" (time.monotonic())
_LOCK = threading.Lock()


class ScopeError(RuntimeError):
    """A query the guard refuses. ``code`` is scope_required, tenant_wide_blocked
    or invalid_scope; ``detail`` is the structured form shown to the user."""

    def __init__(self, code: str, message: str, **detail: Any):
        self.code = code
        self.detail = {"error": code, "message": message, **detail}
        super().__init__(f"{code}: {message}\n{json.dumps(self.detail, indent=2)}")


# ---------------------------------------------------------------- settings

def max_tenant_accounts(env: Optional[Mapping[str, str]] = None) -> int:
    env = os.environ if env is None else env
    raw = str(env.get(ENV_MAX, "") or "").strip()
    if not raw:
        return DEFAULT_MAX_TENANT_ACCOUNTS
    try:
        n = int(raw)
    except ValueError:
        return DEFAULT_MAX_TENANT_ACCOUNTS
    return n if n >= 1 else DEFAULT_MAX_TENANT_ACCOUNTS


def tenant_wide_allowed(env: Optional[Mapping[str, str]] = None) -> bool:
    env = os.environ if env is None else env
    return str(env.get(ENV_ALLOW, "") or "").strip().lower() == "true"


# ------------------------------------------------------------------ parsing

def parse_scope(text: Any, *, max_accounts: int = DEFAULT_MAX_TENANT_ACCOUNTS,
                allow_over_max: bool = False) -> Optional[Dict[str, Any]]:
    """Return {"kind", "accountIds", "siteId"} or None for no scope.

    kind is "all", "account", "site" or "list". Raises ScopeError(invalid_scope)."""
    if text is None:
        return None
    t = str(text).strip()
    if not t:
        return None
    if t.lower() == ALL:
        return {"kind": "all", "accountIds": [], "siteId": None}
    if re.fullmatch(r"\d+", t, re.ASCII):
        return {"kind": "account", "accountIds": [t], "siteId": None}
    m = re.fullmatch(r"(\d+):(\d+)", t, re.ASCII)
    if m:
        return {"kind": "site", "accountIds": [m.group(1)], "siteId": m.group(2)}
    if re.fullmatch(r"\d+(\s*,\s*\d+)*\s*,", t, re.ASCII) or re.fullmatch(r"\d+(\s*,\s*\d+)+", t, re.ASCII):
        ids: List[str] = []
        for part in t.split(","):
            p = part.strip()
            if p and p not in ids:
                ids.append(p)
        if len(ids) > max_accounts and not allow_over_max:
            raise ScopeError(
                "invalid_scope",
                f"The scope lists {len(ids)} accounts; the limit is {max_accounts} "
                f"({ENV_MAX}). Split the work into smaller lists.",
                maxTenantAccounts=max_accounts)
        if len(ids) == 1:
            return {"kind": "account", "accountIds": ids, "siteId": None}
        return {"kind": "list", "accountIds": ids, "siteId": None}
    raise ScopeError(
        "invalid_scope",
        f"Invalid scope {t[:60]!r}. Use \"<accountId>\", \"<accountId>:<siteId>\", "
        "\"<a1>,<a2>\" (numeric ids) or \"all\".")


# -------------------------------------------------------------------- reach

def _default_fetch(url: str, headers: Dict[str, str]) -> Tuple[int, Any]:
    req = urllib.request.Request(url, headers=headers, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            raw = r.read()
            return r.status, (json.loads(raw) if raw else None)
    except urllib.error.HTTPError as e:
        return e.code, None
    except (urllib.error.URLError, OSError, ValueError):
        return 0, None


def _get(base_url: str, token: str, path: str, params: Dict[str, Any],
         fetch: Fetch) -> Tuple[int, Any]:
    url = base_url.rstrip("/") + path
    if params:
        url += "?" + urllib.parse.urlencode(params)
    headers = {"Authorization": f"ApiToken {token}", "Accept": "application/json",
               "User-Agent": USER_AGENT}
    return fetch(url, headers)


def _key(base_url: str, token: str) -> Tuple[str, str]:
    return (str(base_url or "").rstrip("/").lower(),
            hashlib.sha256(str(token or "").encode()).hexdigest()[:24])


def cache_reach(base_url: str, token: str, reach: Dict[str, Any]) -> None:
    """Seed the per-process cache (tests, or a caller that already knows)."""
    with _LOCK:
        _CACHE[_key(base_url, token)] = {**reach, "_at": time.monotonic()}


def clear_cache() -> None:
    with _LOCK:
        _CACHE.clear()


def token_reach(base_url: str, token: str, *, fetch: Optional[Fetch] = None
                ) -> Dict[str, Any]:
    """{"scope": "tenant"|"account"|"site"|None, "accountCount": int|None}."""
    k = _key(base_url, token)
    with _LOCK:
        hit = _CACHE.get(k)
    if hit is not None and time.monotonic() - hit.get("_at", 0) < REACH_TTL_S:
        return {kk: v for kk, v in hit.items() if kk != "_at"}
    fetch = fetch or _default_fetch
    scope = None
    roles: List[Any] = []
    st, body = _get(base_url, token, "/web/api/v2.1/user", {}, fetch)
    if st == 200 and isinstance(body, dict) and isinstance(body.get("data"), dict):
        data = body["data"]
        scope = data.get("scope") if isinstance(data.get("scope"), str) else None
        roles = data.get("scopeRoles") if isinstance(data.get("scopeRoles"), list) else []
    count: Optional[int] = None
    st2, body2 = _get(base_url, token, "/web/api/v2.1/accounts", {"countOnly": "true"}, fetch)
    if st2 == 200 and isinstance(body2, dict):
        total = (body2.get("pagination") or {}).get("totalItems")
        # 0 says nothing about reach, so it is treated as unread, like the MCP server.
        if isinstance(total, int) and not isinstance(total, bool) and total >= 1:
            count = total
    if count is None:
        if scope == "account" and roles:
            count = len(roles)
        elif scope == "site":
            count = 1
    reach = {"scope": scope, "accountCount": count}
    if count is not None:   # a failed lookup is retried on the next call, never cached
        with _LOCK:
            _CACHE[k] = {**reach, "_at": time.monotonic()}
    return dict(reach)


def reachable_accounts(base_url: str, token: str, *, limit: int = 100,
                       fetch: Optional[Fetch] = None) -> List[Dict[str, str]]:
    """Up to `limit` reachable accounts as [{id, name}], for the scope_required error."""
    st, body = _get(base_url, token, "/web/api/v2.1/accounts", {"limit": limit},
                    fetch or _default_fetch)
    if st != 200 or not isinstance(body, dict) or not isinstance(body.get("data"), list):
        return []
    return [{"id": str(a.get("id")), "name": str(a.get("name") or "")}
            for a in body["data"] if isinstance(a, dict) and a.get("id")][:limit]


# ------------------------------------------------------------------ resolve

def _keychain_scope() -> Optional[str]:
    """S1_SCOPE from the OS keychain through the sibling s1_keystore.py, or None. Never raises."""
    import sys
    mod = sys.modules.get("s1_keystore")
    if mod is None:
        here = os.path.dirname(os.path.abspath(__file__))
        for d in (here, os.path.join(here, "..", "..", "mgmt-console-api", "scripts"),
                  os.path.join(here, "..", "..", "sdl-api", "scripts")):
            path = os.path.join(d, "s1_keystore.py")
            if not os.path.isfile(path):
                continue
            try:
                import importlib.util
                spec = importlib.util.spec_from_file_location("s1_keystore", path)
                mod = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(mod)  # type: ignore[union-attr]
                sys.modules["s1_keystore"] = mod
            except Exception:
                return None
            break
    if mod is None:
        return None
    try:
        v = mod.get("S1_SCOPE")
    except Exception:
        return None
    return v.strip() if isinstance(v, str) and v.strip() else None


_ACCESS_REFUSAL = re.compile(r"do not have access to this account", re.I)
_ACCESS_REFUSAL_403 = re.compile(r"do not have access to this account|not allowed to access requested resource", re.I)


def is_account_access_refusal(status: Optional[int], body: Any) -> bool:
    """The LRQ answer a site-level token gets when the launch names its account."""
    text = body if isinstance(body, str) else json.dumps(body) if body is not None else ""
    return ((status == 500 and bool(_ACCESS_REFUSAL.search(text)))
            or (status == 403 and bool(_ACCESS_REFUSAL_403.search(text))))


def site_token_fallback(scoped: Dict[str, Any], status: Optional[int], body: Any,
                        base_url: str, token: str, *, fetch: Optional[Fetch] = None
                        ) -> Optional[Dict[str, Any]]:
    """For a site scope refused with the account-access error on a token that reaches one
    account at most: the body to launch instead ({"tenant": True}; the site.id filter already in
    the query still narrows to the site). None when the fallback does not apply. Updates
    scoped["scopeApplied"] and scoped["body"] when it does."""
    if not scoped.get("siteId") or scoped.get("body", {}).get("tenant") is not False:
        return None
    if not is_account_access_refusal(status, body):
        return None
    count = token_reach(base_url, token, fetch=fetch).get("accountCount")
    if count is None or count > 1:
        return None
    scoped["body"] = {"tenant": True}
    scoped["scopeApplied"] = {**scoped.get("scopeApplied", {}), "mode": "tenant+siteFilter",
                              "note": "Site-level token: tenant:true with the site.id filter."}
    return dict(scoped["body"])


def _scoped(kind: str, ids: List[str], site: Optional[str], source: str) -> Dict[str, Any]:
    applied: Dict[str, Any] = {"mode": kind, "accountIds": ids, "accountCount": len(ids),
                               "source": source}
    if site:
        applied["siteId"] = site
    return {"body": {"tenant": False, "accountIds": list(ids)}, "siteId": site,
            "header": f"{ids[0]}:{site}" if site else (ids[0] if len(ids) == 1 else None),
            "scopeApplied": applied}


def resolve_scope(base_url: str, token: str, scope: Any = None, *,
                  account_ids: Optional[List[Any]] = None,
                  env: Optional[Mapping[str, str]] = None,
                  fetch: Optional[Fetch] = None) -> Dict[str, Any]:
    """Decide the scope of one query. Call before launching anything.

    Returns {"body": {tenant[, accountIds]}, "siteId", "header", "scopeApplied"}.
    `body` merges into the LRQ launch body; when `siteId` is set, AND
    add_site_filter() into the query; `header` is the S1-Scope value, or None.
    Raises ScopeError when the query must not run."""
    env = os.environ if env is None else env
    max_n = max_tenant_accounts(env)
    allow = tenant_wide_allowed(env)
    source = "argument"
    text: Any = scope
    if account_ids:
        if isinstance(account_ids, (str, int)):
            account_ids = [account_ids]
        text = ",".join(str(a).strip() for a in account_ids if str(a).strip())
    if text is None or not str(text).strip():
        text, source = env.get(ENV_SCOPE) or env.get("SDL_S1_SCOPE"), ENV_SCOPE
        if not text and env is os.environ:
            text = _keychain_scope()   # stored by `s1-secops-mcp setup` or s1_keystore.py
        # "all" is a per-call choice the user makes, never a default.
        if text is not None and str(text).strip().lower() == ALL:
            text = None
    parsed = parse_scope(text, max_accounts=max_n, allow_over_max=allow)

    if parsed and parsed["kind"] in ("account", "site", "list"):
        return _scoped(parsed["kind"], parsed["accountIds"], parsed["siteId"], source)

    reach = token_reach(base_url, token, fetch=fetch)
    count = reach.get("accountCount")
    how_scope = ("Ask the user which account or site to use, then pass it as "
                 "\"<accountId>\" or \"<accountId>:<siteId>\" (or set S1_SCOPE).")

    if parsed is None:
        if count is not None and count <= 1:
            return {"body": {"tenant": True}, "siteId": None, "header": None,
                    "scopeApplied": {"mode": "token", "accountCount": count,
                                     "note": "This token reaches one account."}}
        if count is None:
            raise ScopeError(
                "scope_required",
                "Could not read how many accounts this token reaches, so an unscoped "
                f"query is refused. {how_scope}",
                accountCount=None, maxTenantAccounts=max_n, how=how_scope)
        if count > max_n and not allow:
            raise ScopeError(
                "tenant_wide_blocked",
                f"This token reaches {count} accounts, more than {ENV_MAX} ({max_n}). "
                "A query across every account is blocked. Give an account, a site, or a "
                f"list of up to {max_n} accounts. Only the operator can lift this, with "
                f"{ENV_ALLOW}=true in the server environment.",
                accountCount=count, maxTenantAccounts=max_n,
                how=f"Pass an account, a site, or up to {max_n} account ids.")
        how = (f"{how_scope} Pass \"all\" only if the user explicitly asked for every account.")
        raise ScopeError(
            "scope_required",
            f"This token reaches {count} accounts and the query names none. {how}",
            accountCount=count, maxTenantAccounts=max_n,
            accounts=reachable_accounts(base_url, token, limit=max_n, fetch=fetch),
            how=how)

    # "all"
    if allow or (count is not None and count <= max_n):
        return {"body": {"tenant": True}, "siteId": None, "header": None,
                "scopeApplied": {"mode": "all", "accountCount": count, "source": source,
                                 **({"override": ENV_ALLOW} if allow and (count is None or count > max_n) else {})}}
    why = (f"this token reaches {count} accounts, more than {ENV_MAX} ({max_n})"
           if count is not None else "the number of accounts this token reaches could not be read")
    raise ScopeError(
        "tenant_wide_blocked",
        f"\"all\" is blocked: {why}. Give an account, a site, or a list of up to "
        f"{max_n} accounts. Only the operator can lift this, with {ENV_ALLOW}=true "
        "in the server environment.",
        accountCount=count, maxTenantAccounts=max_n,
        how=f"Pass an account, a site, or up to {max_n} account ids.")


# -------------------------------------------------------------- site filter

def _first_top_level_pipe(q: str) -> int:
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


_OPENING = re.compile(r"^\|\s*(?:sql\s+)?(?:(?:inner|left|outer)\s+)?([A-Za-z_]+)", re.I)
_NO_SITE = {"join", "union", "datasource", "dataset", "inputlookup"}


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


def add_site_filter(query: str, site_id: Optional[str]) -> str:
    """AND site.id='<siteId>' into the initial filter (the LRQ API has no site field)."""
    q = str(query or "")
    if not site_id:
        return q
    if not re.fullmatch(r"\d+", str(site_id), re.ASCII):
        raise ScopeError("invalid_scope", f"Site id must be numeric, got {str(site_id)[:30]!r}.")
    term = f"site.id='{site_id}'"
    body = strip_leading_comments(q)
    pipe = _first_top_level_pipe(body)
    initial = (body if pipe == -1 else body[:pipe]).strip()
    rest = "" if pipe == -1 else body[pipe:]
    if not initial:
        m = _OPENING.match(rest.lstrip())
        cmd = m.group(1).lower() if m else ""
        if cmd in _NO_SITE:
            raise ScopeError(
                "invalid_scope",
                f"A site scope cannot narrow a query that opens with | {cmd}. Pass the "
                "account as the scope, or run it with the powerquery_run MCP tool, which "
                "narrows join and union subqueries to the site.")
        return f"{term} {rest}" if rest else term
    return f"{term} and ({initial}\n)" + (f" {rest}" if rest else "")


def add_scope_argument(parser: Any) -> None:
    """Add --scope to an argparse parser."""
    parser.add_argument(
        "--scope", default=None,
        help=('"<accountId>", "<accountId>:<siteId>", "<a1>,<a2>" or "all". Default: S1_SCOPE. '
              "Required on a token that reaches more than one account; use \"all\" only when "
              "the user asked for every account."))
