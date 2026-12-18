"""Offline: the scope guard in scope_guard.py, its wiring into pq.run_pq, and S1Client auth.

No network. The token-reach lookups (GET /user, GET /accounts) go through a scripted fetch, and
pq.run_pq talks to a fake LRQ. Also checks that every vendored copy of scope_guard.py is identical.
"""
import filecmp
import os
import sys
import unittest
from types import SimpleNamespace
from unittest import mock
from urllib.parse import parse_qs, urlparse

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, os.path.join(HERE, "..", "scripts"))
import scope_guard as sg  # noqa: E402
from scope_guard import ScopeError  # noqa: E402

BASE = "https://console.invalid"
TOKEN = "t"
COPIES = [
    "mgmt-console-api/scripts/scope_guard.py",
    "sdl-api/scripts/scope_guard.py",
    "sdl-solutions/scripts/scope_guard.py",
]


class Fetch:
    """Scripted GETs. user/count are (status, body); None means a network failure."""

    def __init__(self, scope="account", roles=1, count=1, user_status=200, count_status=200,
                 accounts=None):
        self.scope, self.roles, self.count = scope, roles, count
        self.user_status, self.count_status = user_status, count_status
        self.accounts = accounts
        self.calls = []

    def __call__(self, url, headers):
        u = urlparse(url)
        q = parse_qs(u.query)
        self.calls.append((u.path, q, headers))
        if u.path == "/web/api/v2.1/user":
            if self.user_status != 200:
                return self.user_status, None
            return 200, {"data": {"scope": self.scope,
                                  "scopeRoles": [{"id": str(i)} for i in range(self.roles)]}}
        if u.path == "/web/api/v2.1/accounts" and q.get("countOnly") == ["true"]:
            if self.count_status != 200:
                return self.count_status, None
            return 200, {"pagination": {"totalItems": self.count}, "data": []}
        if u.path == "/web/api/v2.1/accounts":
            limit = int(q.get("limit", ["100"])[0])
            n = self.accounts if self.accounts is not None else (self.count or 0)
            return 200, {"data": [{"id": str(1000 + i), "name": f"Account {i}"}
                                  for i in range(min(n, limit))]}
        return 404, None


def resolve(scope=None, fetch=None, env=None, **kw):
    return sg.resolve_scope(BASE, TOKEN, scope, env=env or {}, fetch=fetch or Fetch(), **kw)


class Base(unittest.TestCase):
    def setUp(self):
        sg.clear_cache()
        self.addCleanup(sg.clear_cache)


class TokenReach(Base):
    def test_account_token_runs_unscoped_as_tenant_true(self):
        f = Fetch(scope="account", roles=1, count=1)
        r = resolve(fetch=f)
        self.assertEqual(r["body"], {"tenant": True})
        self.assertEqual(r["scopeApplied"]["mode"], "token")
        self.assertIsNone(r["header"])
        self.assertTrue(all(h["Authorization"] == "ApiToken t" for _, _, h in f.calls))
        self.assertTrue(all(h["User-Agent"] == sg.USER_AGENT for _, _, h in f.calls))

    def test_site_token_runs_unscoped(self):
        r = resolve(fetch=Fetch(scope="site", roles=1, count=1))
        self.assertEqual(r["body"], {"tenant": True})

    def test_reach_is_cached_per_console_and_token(self):
        f = Fetch()
        resolve(fetch=f)
        resolve(fetch=f)
        self.assertEqual(len(f.calls), 2, "one /user and one /accounts lookup, then cached")
        sg.resolve_scope(BASE, "other-token", env={}, fetch=f)
        self.assertEqual(len(f.calls), 4)

    def test_count_fallback_to_scope_roles(self):
        reach = sg.token_reach(BASE, TOKEN, fetch=Fetch(scope="account", roles=3,
                                                        count_status=500))
        self.assertEqual(reach, {"scope": "account", "accountCount": 3})

    def test_count_fallback_for_site_scope(self):
        reach = sg.token_reach(BASE, TOKEN, fetch=Fetch(scope="site", count_status=403))
        self.assertEqual(reach["accountCount"], 1)

    def test_tenant_scope_without_count_stays_unknown(self):
        reach = sg.token_reach(BASE, TOKEN, fetch=Fetch(scope="tenant", count_status=500))
        self.assertIsNone(reach["accountCount"])


class MultiAccount(Base):
    def test_unscoped_up_to_max_returns_scope_required_with_accounts(self):
        with self.assertRaises(ScopeError) as cm:
            resolve(fetch=Fetch(scope="tenant", count=5))
        e = cm.exception
        self.assertEqual(e.code, "scope_required")
        d = e.detail
        self.assertEqual(d["error"], "scope_required")
        self.assertEqual(d["accountCount"], 5)
        self.assertEqual(d["maxTenantAccounts"], 100)
        self.assertEqual(len(d["accounts"]), 5)
        self.assertEqual(set(d["accounts"][0]), {"id", "name"})
        self.assertIn("all", d["how"])
        self.assertIn("scope_required", str(e))

    def test_unscoped_over_max_is_tenant_wide_blocked(self):
        with self.assertRaises(ScopeError) as cm:
            resolve(fetch=Fetch(scope="tenant", count=101))
        self.assertEqual(cm.exception.code, "tenant_wide_blocked")
        self.assertEqual(cm.exception.detail["accountCount"], 101)
        self.assertNotIn("accounts", cm.exception.detail)

    def test_all_with_exactly_max_is_allowed(self):
        r = resolve("all", fetch=Fetch(scope="tenant", count=100))
        self.assertEqual(r["body"], {"tenant": True})
        self.assertEqual(r["scopeApplied"]["mode"], "all")
        self.assertNotIn("override", r["scopeApplied"])

    def test_all_with_max_plus_one_is_blocked(self):
        with self.assertRaises(ScopeError) as cm:
            resolve("all", fetch=Fetch(scope="tenant", count=101))
        self.assertEqual(cm.exception.code, "tenant_wide_blocked")

    def test_all_on_single_account_token_is_allowed(self):
        self.assertEqual(resolve("ALL")["body"], {"tenant": True})

    def test_lower_max_from_env(self):
        env = {"S1_MAX_TENANT_ACCOUNTS": "10"}
        with self.assertRaises(ScopeError) as cm:
            resolve("all", fetch=Fetch(scope="tenant", count=11), env=env)
        self.assertEqual(cm.exception.detail["maxTenantAccounts"], 10)
        sg.clear_cache()
        self.assertEqual(resolve("all", fetch=Fetch(scope="tenant", count=10), env=env)
                         ["body"], {"tenant": True})

    def test_invalid_max_falls_back_to_default(self):
        self.assertEqual(sg.max_tenant_accounts({"S1_MAX_TENANT_ACCOUNTS": "x"}), 100)
        self.assertEqual(sg.max_tenant_accounts({"S1_MAX_TENANT_ACCOUNTS": "0"}), 100)


class Override(Base):
    ENV = {"S1_ALLOW_TENANT_WIDE": "true"}

    def test_override_allows_all_over_max(self):
        r = resolve("all", fetch=Fetch(scope="tenant", count=500), env=self.ENV)
        self.assertEqual(r["body"], {"tenant": True})
        self.assertEqual(r["scopeApplied"]["override"], "S1_ALLOW_TENANT_WIDE")

    def test_override_does_not_remove_scope_required_for_unscoped(self):
        with self.assertRaises(ScopeError) as cm:
            resolve(fetch=Fetch(scope="tenant", count=500), env=self.ENV)
        self.assertEqual(cm.exception.code, "scope_required")

    def test_only_exact_true_counts(self):
        for v in ("1", "yes", "TRUE ", ""):
            self.assertEqual(sg.tenant_wide_allowed({"S1_ALLOW_TENANT_WIDE": v}),
                             v.strip().lower() == "true", v)


class FailClosed(Base):
    def test_unknown_count_blocks_unscoped(self):
        f = Fetch(user_status=0, count_status=0)
        with self.assertRaises(ScopeError) as cm:
            resolve(fetch=f)
        self.assertEqual(cm.exception.code, "scope_required")
        self.assertIsNone(cm.exception.detail["accountCount"])

    def test_unknown_count_blocks_all(self):
        with self.assertRaises(ScopeError) as cm:
            resolve("all", fetch=Fetch(user_status=0, count_status=0))
        self.assertEqual(cm.exception.code, "tenant_wide_blocked")

    def test_unknown_count_still_runs_scoped(self):
        f = Fetch(user_status=0, count_status=0)
        r = resolve("1001", fetch=f)
        self.assertEqual(r["body"], {"tenant": False, "accountIds": ["1001"]})
        self.assertEqual(f.calls, [], "a scoped call needs no reach lookup")


class Scoped(Base):
    def test_account(self):
        r = resolve("1001")
        self.assertEqual(r["body"], {"tenant": False, "accountIds": ["1001"]})
        self.assertEqual(r["header"], "1001")
        self.assertIsNone(r["siteId"])
        self.assertEqual(r["scopeApplied"]["mode"], "account")

    def test_site(self):
        r = resolve("1001:2002")
        self.assertEqual(r["body"], {"tenant": False, "accountIds": ["1001"]})
        self.assertEqual(r["siteId"], "2002")
        self.assertEqual(r["header"], "1001:2002")

    def test_list_dedupes(self):
        r = resolve("1001, 1002,1001")
        self.assertEqual(r["body"], {"tenant": False, "accountIds": ["1001", "1002"]})
        self.assertIsNone(r["header"])
        self.assertEqual(r["scopeApplied"]["mode"], "list")

    def test_single_id_with_trailing_comma_is_one_account(self):
        # Matches the MCP's parseAccountList, which reads "1001," as one account.
        for text in ("1001,", "1001, "):
            r = resolve(text)
            self.assertEqual(r["body"], {"tenant": False, "accountIds": ["1001"]})

    def test_list_of_exactly_max_is_allowed(self):
        ids = ",".join(str(1000 + i) for i in range(100))
        self.assertEqual(len(resolve(ids)["body"]["accountIds"]), 100)

    def test_list_over_max_is_refused(self):
        ids = ",".join(str(1000 + i) for i in range(101))
        with self.assertRaises(ScopeError) as cm:
            resolve(ids)
        self.assertEqual(cm.exception.code, "invalid_scope")

    def test_account_ids_argument(self):
        r = resolve(account_ids=["1001", "1002"])
        self.assertEqual(r["body"]["accountIds"], ["1001", "1002"])

    def test_env_default(self):
        r = resolve(env={"S1_SCOPE": "1001:2002"})
        self.assertEqual(r["scopeApplied"]["source"], "S1_SCOPE")
        self.assertEqual(r["siteId"], "2002")

    def test_argument_beats_env(self):
        r = resolve("1003", env={"S1_SCOPE": "1001"})
        self.assertEqual(r["body"]["accountIds"], ["1003"])

    def test_bad_scope(self):
        for bad in ("acme", "1001:x", "1001:2002:3", "a,b"):
            with self.assertRaises(ScopeError, msg=bad) as cm:
                resolve(bad)
            self.assertEqual(cm.exception.code, "invalid_scope")

    def test_never_tenant_false_without_account_ids(self):
        for s in ("1001", "1001:2002", "1001,1002"):
            body = resolve(s)["body"]
            self.assertFalse(body["tenant"])
            self.assertTrue(body["accountIds"])


class SiteFilter(unittest.TestCase):
    def test_plain_initial_filter(self):
        self.assertEqual(sg.add_site_filter("event.type='Login' | limit 5", "22"),
                         "site.id='22' and (event.type='Login'\n) | limit 5")

    def test_no_pipe(self):
        self.assertEqual(sg.add_site_filter("a=1 or b=2", "22"),
                         "site.id='22' and (a=1 or b=2\n)")

    def test_pipe_inside_comment_is_not_a_stage(self):
        self.assertEqual(sg.add_site_filter("a=1 // note | filter false\n| limit 5", "22"),
                         "site.id='22' and (a=1 // note | filter false\n) | limit 5")

    def test_leading_comment_is_not_the_initial_filter(self):
        self.assertEqual(sg.add_site_filter("// hunt\n| group n=count()", "22"),
                         "site.id='22' | group n=count()")
        with self.assertRaises(sg.ScopeError):
            sg.add_site_filter("// note\n| datasource alerts", "22")

    def test_leading_pipe(self):
        self.assertEqual(sg.add_site_filter("| group n=count()", "22"),
                         "site.id='22' | group n=count()")

    def test_pipe_in_quotes_and_parens_is_not_split(self):
        q = "msg contains 'a|b' and (x=1 or y='|') | limit 1"
        out = sg.add_site_filter(q, "22")
        self.assertTrue(out.endswith("\n) | limit 1"), out)
        self.assertIn("'a|b'", out)

    def test_no_site_is_unchanged(self):
        self.assertEqual(sg.add_site_filter("a=1", None), "a=1")

    def test_join_union_refused(self):
        for q in ("| join a=(x=1), b=(y=2) on k", "| sql join a=(x=1), b=(y=2) on k",
                  "| sql inner join a=(x=1), b=(y=2) on k", "| union (a=1), (b=2)"):
            with self.assertRaises(ScopeError):
                sg.add_site_filter(q, "22")

    def test_non_numeric_site_refused(self):
        with self.assertRaises(ScopeError):
            sg.add_site_filter("a=1", "22' or '1'='1")


class Resp:
    def __init__(self, status, body=None, headers=None):
        self.status_code = status
        self._body = body if body is not None else {}
        self.headers = headers or {}
        self.text = str(self._body)
        self.content = b"{}"

    def json(self):
        return self._body


class FakeLRQ:
    def __init__(self):
        self.bodies, self.headers = [], []

    def request(self, method, url, headers=None, json=None, timeout=None, **_):
        if method == "POST":
            self.bodies.append(json)
            self.headers.append(dict(headers or {}))
            return Resp(200, {"id": "q1", "stepsCompleted": 0, "stepsTotal": 1},
                        {"X-Dataset-Query-Forward-Tag": "tag"})
        if method == "GET":
            return Resp(200, {"stepsCompleted": 1, "stepsTotal": 1,
                              "data": {"columns": [{"name": "n"}], "values": [[1]],
                                       "matchCount": 1}})
        return Resp(204)


class RunPqMapping(Base):
    """pq.run_pq sends the scope the guard decided, and launches nothing when it refuses."""

    def setUp(self):
        super().setUp()
        import pq
        self.pq = pq
        self.client = SimpleNamespace(base_url=BASE, api_token=TOKEN)
        p = mock.patch.dict(os.environ, {}, clear=False)
        p.start()
        self.addCleanup(p.stop)
        for k in ("S1_SCOPE", "S1_MAX_TENANT_ACCOUNTS", "S1_ALLOW_TENANT_WIDE"):
            os.environ.pop(k, None)

    def go(self, **kw):
        fake = FakeLRQ()
        with mock.patch.object(self.pq.requests, "request", fake.request), \
                mock.patch.object(self.pq.time, "sleep", lambda s: None):
            res = self.pq.run_pq(self.client, "event.type='Login' | group n=count()", hours=1,
                                 **kw)
        return fake, res

    def test_account_scope_body(self):
        fake, res = self.go(scope="1001")
        body = fake.bodies[0]
        self.assertIs(body["tenant"], False)
        self.assertEqual(body["accountIds"], ["1001"])
        self.assertEqual(fake.headers[0].get("S1-Scope"), "1001")
        self.assertEqual(res["scopeApplied"]["mode"], "account")

    def test_site_scope_adds_site_term(self):
        fake, res = self.go(scope="1001:2002")
        body = fake.bodies[0]
        self.assertEqual(body["accountIds"], ["1001"])
        self.assertIn("site.id='2002' and (event.type='Login'", body["pq"]["query"])
        self.assertIn("effectiveQuery", res)

    def test_multi_account_unscoped_launches_nothing(self):
        sg.cache_reach(BASE, TOKEN, {"scope": "tenant", "accountCount": 3})
        fake = FakeLRQ()
        with mock.patch.object(self.pq.requests, "request", fake.request), \
                mock.patch.object(sg, "reachable_accounts", lambda *a, **k: []):
            with self.assertRaises(ScopeError) as cm:
                self.pq.run_pq(self.client, "a=1", hours=1)
        self.assertEqual(cm.exception.code, "scope_required")
        self.assertEqual(fake.bodies, [])

    def test_single_account_token_unscoped_is_tenant_true(self):
        sg.cache_reach(BASE, TOKEN, {"scope": "account", "accountCount": 1})
        fake, _ = self.go()
        self.assertIs(fake.bodies[0]["tenant"], True)
        self.assertNotIn("accountIds", fake.bodies[0])

    def test_tenant_false_without_scope_is_refused(self):
        with self.assertRaises(ValueError):
            self.go(tenant=False)


class ClientAuthScheme(unittest.TestCase):
    """S1Client sends Bearer on /sdl/v2/api/ paths and ApiToken everywhere else."""

    def setUp(self):
        import s1_client
        self.client = s1_client.S1Client(base_url=BASE, api_token="tok")
        self.sent = []

        def fake_request(method, url, **kw):
            self.sent.append((url, kw.get("headers") or {}))
            return Resp(200, {"data": []})

        self.client.session.request = fake_request

    def header_for(self, path):
        self.client.get(path)
        return self.sent[-1][1]["Authorization"]

    def test_datatables_use_bearer(self):
        self.assertEqual(self.header_for("/sdl/v2/api/datatables"), "Bearer tok")

    def test_saved_searches_use_bearer(self):
        self.assertEqual(self.header_for("/sdl/v2/api/saved-searches"), "Bearer tok")

    def test_mgmt_api_uses_apitoken(self):
        self.assertEqual(self.header_for("/web/api/v2.1/agents"), "ApiToken tok")

    def test_helper(self):
        self.assertEqual(self.client.auth_header_for("/sdl/v2/api/queries"), "Bearer tok")
        self.assertEqual(self.client.auth_header_for("/web/api/v2.1/unifiedalerts/graphql"), "ApiToken tok")


class Copies(unittest.TestCase):
    def test_vendored_copies_are_identical(self):
        first = os.path.join(REPO, COPIES[0])
        for other in COPIES[1:]:
            self.assertTrue(filecmp.cmp(first, os.path.join(REPO, other), shallow=False),
                            f"{other} differs from {COPIES[0]}")



class ReviewHardening(Base):
    def test_failed_reach_is_not_cached(self):
        bad = Fetch(scope="account", roles=0, count_status=503, user_status=503)
        with self.assertRaises(ScopeError):
            resolve(fetch=bad)
        good = Fetch(scope="account", roles=1, count=1)
        self.assertEqual(resolve(fetch=good)["body"], {"tenant": True})


    def test_override_lifts_the_list_cap(self):
        ids = ",".join(str(1000 + i) for i in range(3))
        with self.assertRaises(ScopeError):
            resolve(ids, env={sg.ENV_MAX: "2"})
        r = resolve(ids, env={sg.ENV_MAX: "2", sg.ENV_ALLOW: "true"})
        self.assertEqual(r["body"]["accountIds"], ["1000", "1001", "1002"])

    def test_account_ids_as_a_string_is_one_account(self):
        r = resolve(account_ids="123")
        self.assertEqual(r["body"], {"tenant": False, "accountIds": ["123"]})

    def test_s1_scope_all_is_not_a_default(self):
        with self.assertRaises(ScopeError) as cm:
            resolve(fetch=Fetch(scope="tenant", count=5), env={sg.ENV_SCOPE: "all"})
        self.assertEqual(cm.exception.code, "scope_required")


class ThirdReview(Base):
    def test_count_zero_is_unread(self):
        with self.assertRaises(ScopeError) as cm:
            resolve(fetch=Fetch(scope="tenant", roles=0, count=0))
        self.assertEqual(cm.exception.code, "scope_required")
        self.assertIsNone(cm.exception.detail.get("accountCount") if hasattr(cm.exception, "detail") else None)

    def test_non_ascii_digits_are_not_ids(self):
        with self.assertRaises(Exception):
            resolve("\u0661\u0662\u0663")
        with self.assertRaises(Exception):
            sg.add_site_filter("a=1", "\u0661")

    def test_keychain_s1_scope_is_the_default_when_the_environment_has_none(self):
        fake = SimpleNamespace(get=lambda name: "1001:2002" if name == "S1_SCOPE" else None)
        with mock.patch.dict(sys.modules, {"s1_keystore": fake}), \
                mock.patch.dict(os.environ, {}, clear=False):
            for k in ("S1_SCOPE", "SDL_S1_SCOPE"):
                os.environ.pop(k, None)
            r = sg.resolve_scope(BASE, TOKEN, None, fetch=Fetch(scope="tenant", count=5))
            self.assertEqual(r["body"], {"tenant": False, "accountIds": ["1001"]})
            self.assertEqual(r["siteId"], "2002")
            with self.assertRaises(ScopeError):   # an explicit env mapping never reads the keychain
                sg.resolve_scope(BASE, TOKEN, None, env={}, fetch=Fetch(scope="tenant", count=5))

    def test_site_token_fallback_only_for_a_one_account_token(self):
        refusal = '{"errors": [{"detail": "You do not have access to this account"}]}'
        scoped = resolve("1001:2002")
        self.assertEqual(sg.site_token_fallback(scoped, 500, refusal, BASE, TOKEN, fetch=Fetch(scope="site", count=1)),
                         {"tenant": True})
        self.assertEqual(scoped["scopeApplied"]["mode"], "tenant+siteFilter")
        sg.clear_cache()
        self.assertIsNone(sg.site_token_fallback(resolve("1001:2002"), 500, refusal, BASE, TOKEN,
                                                 fetch=Fetch(scope="tenant", count=3)))
        self.assertIsNone(sg.site_token_fallback(resolve("1001"), 500, refusal, BASE, TOKEN,
                                                 fetch=Fetch(scope="site", count=1)))
        self.assertIsNone(sg.site_token_fallback(resolve("1001:2002"), 500, "other error", BASE, TOKEN,
                                                 fetch=Fetch(scope="site", count=1)))


    def test_reach_cache_expires(self):
        f = Fetch(scope="tenant", count=3)
        sg.token_reach(BASE, TOKEN, fetch=f)
        n = len(f.calls)
        sg.token_reach(BASE, TOKEN, fetch=f)
        self.assertEqual(len(f.calls), n, "cached")
        real = sg.time.monotonic
        with mock.patch.object(sg.time, "monotonic", lambda: real() + sg.REACH_TTL_S + 1):
            r = sg.token_reach(BASE, TOKEN, fetch=f)
        self.assertGreater(len(f.calls), n, "read again after the TTL")
        self.assertNotIn("_at", r)

    def test_docs_path_exists(self):
        # Source repo: <repo>/docs. ai-siem: plugins/s1-secops-skills/docs, one level above the
        # skills folder. The installed plugin carries no docs folder.
        candidates = [os.path.join(REPO, sg.DOCS), os.path.join(REPO, "..", sg.DOCS)]
        if not any(os.path.isdir(os.path.dirname(c)) for c in candidates):
            self.skipTest("no docs folder in this layout")
        self.assertTrue(any(os.path.isfile(c) for c in candidates), sg.DOCS)


class RefusingLRQ(FakeLRQ):
    """Refuses every tenant:false launch with the account-access error a site-level token gets."""

    def request(self, method, url, headers=None, json=None, timeout=None, **kw):
        if method == "POST" and (json or {}).get("tenant") is False:
            import copy
            self.bodies.append(copy.deepcopy(json))   # the caller mutates its body on fallback
            self.headers.append(dict(headers or {}))
            r = Resp(500, {"errors": [{"detail": "You do not have access to this account"}]})
            return r
        return super().request(method, url, headers=headers, json=json, timeout=timeout, **kw)


class RunPqSiteToken(RunPqMapping):
    def test_site_token_falls_back_to_tenant_true_with_the_site_filter(self):
        sg.cache_reach(BASE, TOKEN, {"scope": "site", "accountCount": 1})
        fake = RefusingLRQ()
        with mock.patch.object(self.pq.requests, "request", fake.request), \
                mock.patch.object(self.pq.time, "sleep", lambda s: None):
            res = self.pq.run_pq(self.client, "event.type='Login' | group n=count()", hours=1,
                                 scope="1001:2002")
        self.assertIs(fake.bodies[0]["tenant"], False)
        self.assertIs(fake.bodies[-1]["tenant"], True)
        self.assertNotIn("accountIds", fake.bodies[-1])
        self.assertIn("site.id='2002'", fake.bodies[-1]["pq"]["query"])
        self.assertEqual(res["scopeApplied"]["mode"], "tenant+siteFilter")

    def test_multi_account_token_does_not_fall_back(self):
        sg.cache_reach(BASE, TOKEN, {"scope": "tenant", "accountCount": 3})
        fake = RefusingLRQ()
        with mock.patch.object(self.pq.requests, "request", fake.request), \
                mock.patch.object(self.pq.time, "sleep", lambda s: None):
            with self.assertRaises(Exception):
                self.pq.run_pq(self.client, "a=1", hours=1, scope="1001:2002")
        self.assertTrue(all(b.get("tenant") is False for b in fake.bodies))


if __name__ == "__main__":
    unittest.main()
