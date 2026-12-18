"""Tests for the query slicing runner (scripts/lrq_sliced.py) against a local fake LRQ server.

Zero dependencies: `python3 -m unittest discover -s tests`.
"""
import importlib.util
import json
import sys
import threading
import unittest
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

SKILL_DIR = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("lrq_sliced", SKILL_DIR / "scripts" / "lrq_sliced.py")
L = importlib.util.module_from_spec(spec)
sys.modules["lrq_sliced"] = L          # dataclasses resolve annotations through sys.modules
spec.loader.exec_module(L)
L.POLL_INTERVAL_S = 0.01


class Fake:
    """Each launch returns one row per source with n = window hours; behaviour knobs below."""
    def __init__(self):
        self.lock = threading.Lock()
        self.launches = 0
        self.deletes = 0
        self.gets = 0
        self.throttle_first = 0        # first N launches return 429
        self.complete_on_launch = True
        self.bad_query = False
        self.slow_over_hours = None    # a window longer than this never completes
        self.poll_errors = []          # status codes returned by the next polls, one per poll
        self.fail_over_hours = None    # every poll of a window longer than this returns 500
        self.launch_403_empty = 0      # first N launches return 403 with an empty body
        self.launch_403_body = False   # every launch returns 403 with an error body
        self.launch_500 = 0            # first N launches return 500
        self.launch_500_body = {"message": "Internal error"}
        self.queries = {}
        self.bodies = []


def make_handler(f: Fake):
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _send(self, code, obj, headers=None):
            raw = json.dumps(obj).encode()
            self.send_response(code)
            for k, v in (headers or {}).items():
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _send_empty(self, code):
            self.send_response(code)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def _data(self, body):
            a = datetime.strptime(body["startTime"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
            b = datetime.strptime(body["endTime"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
            hrs = (b - a).total_seconds() / 3600
            return hrs, {"columns": [{"name": "src"}, {"name": "n"}, {"name": "first"}],
                         "values": [["a", hrs, a.timestamp()], ["b", 2 * hrs, a.timestamp()]],
                         "matchCount": 3 * hrs}

        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            with f.lock:
                f.launches += 1
                n = f.launches
                f.bodies.append(body)
            if n <= f.throttle_first:
                return self._send(429, {"message": "too many"})
            if n <= f.launch_500:
                return self._send(500, f.launch_500_body)
            if n <= f.launch_403_empty:
                return self._send_empty(403)
            if f.launch_403_body:
                return self._send(403, {"errors": [{"code": 4030010, "title": "Insufficient permissions"}]})
            if f.bad_query:
                return self._send(400, {"code": "invalid_argument", "message": "Unknown EDR field"})
            hrs, data = self._data(body)
            qid = f"q{n}"
            slow = f.slow_over_hours is not None and hrs > f.slow_over_hours
            f.queries[qid] = (data, slow, hrs)
            done = f.complete_on_launch and not slow
            out = {"id": qid, "stepsCompleted": 2 if done else 0, "stepsTotal": 2, "totalSteps": 2}
            if done:
                out["data"] = data
            self._send(200, out, {"X-Dataset-Query-Forward-Tag": "tag-" + qid})

        def do_GET(self):
            qid = self.path.split("/")[-1].split("?")[0]
            with f.lock:
                f.gets += 1
            if self.headers.get("X-Dataset-Query-Forward-Tag") != "tag-" + qid:
                return self._send(403, {"message": "missing forward tag"})
            data, slow, hrs = f.queries[qid]
            with f.lock:
                err = f.poll_errors.pop(0) if f.poll_errors else None
            if err == 404:
                return self._send(404, {"message": f"Requested token={qid} not found"})
            if err:
                return self._send(err, {"message": "RequestLimitExceededException"})
            if f.fail_over_hours is not None and hrs > f.fail_over_hours:
                return self._send(500, {"message": "RequestLimitExceededException"})
            if slow:
                return self._send(200, {"id": qid, "stepsCompleted": 1, "stepsTotal": 2})
            self._send(200, {"id": qid, "stepsCompleted": 2, "stepsTotal": 2, "data": data})

        def do_DELETE(self):
            with f.lock:
                f.deletes += 1
            self._send(204, {})
    return H


class Server(ThreadingHTTPServer):
    # A deep accept backlog: 15 workers in flight would otherwise
    # overflow the default backlog of 5 and see connection resets the test does not intend.
    request_queue_size = 128


class SlicingRunner(unittest.TestCase):
    def setUp(self):
        self.f = Fake()
        self.srv = Server(("127.0.0.1", 0), make_handler(self.f))
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.srv.server_address[1]}"
        # A single-account token: the scope guard lets unscoped runs through without a lookup.
        sys.modules["scope_guard"].cache_reach(self.url, "tok", {"scope": "account", "accountCount": 1})
        self.end = datetime(2026, 10, 5, tzinfo=timezone.utc)
        self.start = self.end - timedelta(days=30)

    def tearDown(self):
        self.srv.shutdown()

    def client(self, **kw):
        return L.LRQClient(self.url, "tok", rps=1000, **kw)

    def merge(self):
        return L.Merge(keys=["src"], sum=["n"], min=["first"])

    def test_merged_totals_equal_single_window(self):
        r = L.run_sliced(self.client(), "q", self.start, self.end, slices=15, workers=15, merge=self.merge())
        rows = {row[0]: row for row in r["values"]}
        self.assertAlmostEqual(rows["a"][1], 720)          # 30 days in hours, summed over slices
        self.assertAlmostEqual(rows["b"][1], 1440)
        self.assertEqual(rows["a"][2], self.start.timestamp())   # min of mins
        self.assertEqual(r["stats"]["slices"], 15)
        self.assertEqual(r["matchCount"], 2160)

    def test_every_query_is_cancelled(self):
        L.run_sliced(self.client(), "q", self.start, self.end, slices=7, merge=self.merge())
        self.assertEqual(self.f.deletes, 7)

    def test_launch_response_used_when_complete(self):
        L.run_sliced(self.client(), "q", self.start, self.end, slices=5, merge=self.merge())
        self.assertEqual(self.f.gets, 0, "a query complete on launch should not be polled")

    def test_polls_with_forward_tag_when_not_complete(self):
        self.f.complete_on_launch = False
        r = L.run_sliced(self.client(), "q", self.start, self.end, slices=3, merge=self.merge())
        self.assertEqual(r["stats"]["slices"], 3)
        self.assertGreaterEqual(self.f.gets, 3)

    def test_launch_429_is_retried(self):
        self.f.throttle_first = 3
        L.LAUNCH_RETRIES = 8
        orig = L.time.sleep
        L.time.sleep = lambda s: None
        try:
            c = self.client()
            r = L.run_sliced(c, "q", self.start, self.end, slices=2, workers=1, merge=self.merge())
        finally:
            L.time.sleep = orig
        self.assertEqual(r["stats"]["slices"], 2)
        self.assertEqual(c.stats.launch_429, 3)

    def test_400_is_permanent_and_not_retried(self):
        self.f.bad_query = True
        with self.assertRaises(L.LRQError) as cm:
            L.run_sliced(self.client(), "q", self.start, self.end, slices=4, workers=1, merge=self.merge())
        self.assertTrue(cm.exception.permanent)
        # Not retried, and slices not yet started are dropped. One more may already have been
        # handed to the single worker before the failure was seen, never all four.
        self.assertLessEqual(self.f.launches, 2)

    def test_slow_slice_is_split(self):
        self.f.complete_on_launch = False
        self.f.slow_over_hours = 30           # a 2-day slice never finishes; 24 h halves do
        r = L.run_sliced(self.client(), "q", self.start, self.end, slices=15, workers=15,
                         merge=self.merge(), deadline_s=0.2)
        self.assertEqual(r["stats"]["splits"], 15)
        self.assertEqual(r["stats"]["slices"], 30)
        self.assertAlmostEqual({row[0]: row for row in r["values"]}["a"][1], 720)

    def test_edr_scheme_and_account_scope_in_body(self):
        L.run_sliced(self.client(scheme="edr", account_ids=["123"]), "q", self.start, self.end,
                     slices=1, merge=self.merge())
        b = self.f.bodies[0]
        self.assertEqual(b["scheme"], "edr")
        self.assertEqual(b["accountIds"], ["123"])
        self.assertIs(b["tenant"], False)

    def test_unlisted_column_refuses_to_merge(self):
        with self.assertRaises(ValueError):
            L.run_sliced(self.client(), "q", self.start, self.end, slices=2,
                         merge=L.Merge(keys=["src"], sum=["n"]))

    def test_concat_mode(self):
        r = L.run_sliced(self.client(), "q", self.start, self.end, slices=3,
                         merge=L.Merge(mode="concat", limit=4))
        self.assertEqual(len(r["values"]), 4)


class Healing(unittest.TestCase):
    """Transient slice failures heal by retry, then split; a 400 fails the run at once."""

    def setUp(self):
        self.f = Fake()
        self.f.complete_on_launch = False        # force a poll, so poll errors are reachable
        self.srv = Server(("127.0.0.1", 0), make_handler(self.f))
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.srv.server_address[1]}"
        # A single-account token: the scope guard lets unscoped runs through without a lookup.
        sys.modules["scope_guard"].cache_reach(self.url, "tok", {"scope": "account", "accountCount": 1})
        self.end = datetime(2026, 10, 5, tzinfo=timezone.utc)
        self.start = self.end - timedelta(days=30)
        orig = L.time.sleep
        L.time.sleep = lambda s: orig(0) if s else None    # no backoff waits in tests
        self.addCleanup(setattr, L.time, "sleep", orig)

    def tearDown(self):
        self.srv.shutdown()

    def run_(self, client=None, slices=2, workers=1):
        c = client or L.LRQClient(self.url, "tok", rps=1000)
        return L.run_sliced(c, "q", self.start, self.end, slices=slices, workers=workers,
                            merge=L.Merge(keys=["src"], sum=["n"], min=["first"]))

    def test_poll_5xx_heals_by_retry(self):
        self.f.poll_errors = [500]
        r = self.run_()
        self.assertEqual(r["stats"]["retries"], 1)
        self.assertEqual(r["stats"]["splits"], 0)
        self.assertEqual(r["stats"]["slices"], 2)
        self.assertAlmostEqual({row[0]: row for row in r["values"]}["a"][1], 720)

    def test_poll_404_expired_query_is_relaunched(self):
        self.f.poll_errors = [404]
        r = self.run_()
        self.assertEqual(r["stats"]["retries"], 1)
        self.assertEqual(self.f.launches, 3, "the expired slice is launched again")
        self.assertAlmostEqual({row[0]: row for row in r["values"]}["a"][1], 720)

    def test_oserror_heals_by_retry(self):
        class Flaky(L.LRQClient):
            failed = False

            def _call(self, method, url, body=None, ftag=None):
                if method == "POST" and not Flaky.failed:
                    Flaky.failed = True
                    raise OSError("connection reset")
                return super()._call(method, url, body, ftag)

        r = self.run_(Flaky(self.url, "tok", rps=1000))
        self.assertEqual(r["stats"]["retries"], 1)
        self.assertEqual(r["stats"]["slices"], 2)

    def test_persistent_5xx_splits_after_retries(self):
        self.f.fail_over_hours = 30            # a 2-day slice always fails; 24 h halves succeed
        r = self.run_(slices=15, workers=15)
        self.assertEqual(r["stats"]["retries"], 15 * (L.SLICE_RETRIES - 1))
        self.assertEqual(r["stats"]["splits"], 15)
        self.assertEqual(r["stats"]["slices"], 30)
        self.assertAlmostEqual({row[0]: row for row in r["values"]}["a"][1], 720)

    def test_poll_400_fails_at_once(self):
        self.f.poll_errors = [400]
        with self.assertRaises(L.LRQError) as cm:
            self.run_(slices=1)
        self.assertTrue(cm.exception.permanent)
        self.assertEqual(self.f.launches, 1)

    def test_launch_400_fails_at_once(self):
        self.f.bad_query = True
        c = L.LRQClient(self.url, "tok", rps=1000)
        with self.assertRaises(L.LRQError) as cm:
            self.run_(client=c, slices=1)
        self.assertEqual(cm.exception.status, 400)
        self.assertTrue(cm.exception.permanent)
        self.assertEqual(self.f.launches, 1)
        self.assertEqual(c.stats.retries, 0)

    def test_site_token_falls_back_to_tenant_true_for_every_slice(self):
        seen = []

        class SiteToken(L.LRQClient):
            def _call(self, method, url, body=None, ftag=None):
                if method == "POST":
                    seen.append(dict(body))
                    if body.get("tenant") is False:
                        return 500, {"errors": [{"detail": "You do not have access to this account"}]}, {}
                return super()._call(method, url, body, ftag)

        c = SiteToken(self.url, "tok", rps=1000, scope="1001:2002")
        r = self.run_(client=c, slices=3, workers=3)
        self.assertEqual(r["stats"]["slices"], 3)
        ok = [b for b in seen if b.get("tenant") is True]
        self.assertEqual(len(ok), 3)
        self.assertTrue(all("accountIds" not in b and "site.id='2002'" in b["pq"]["query"] for b in ok))

    def test_empty_body_launch_403_retried_once(self):
        self.f.launch_403_empty = 1
        r = self.run_(slices=1)
        self.assertEqual(r["stats"]["slices"], 1)
        self.assertEqual(self.f.launches, 2)

    def test_empty_body_launch_403_twice_fails(self):
        self.f.launch_403_empty = 2
        with self.assertRaises(L.LRQError) as cm:
            self.run_(slices=1)
        self.assertEqual(cm.exception.status, 403)
        self.assertTrue(cm.exception.permanent)
        self.assertEqual(self.f.launches, 2)

    def test_plain_launch_500_retried_once_then_fails(self):
        self.f.launch_500 = 100                # an invalid query SDL answers with a 500
        c = L.LRQClient(self.url, "tok", rps=1000)
        with self.assertRaises(L.LRQError) as cm:
            self.run_(client=c, slices=1)
        self.assertEqual(cm.exception.status, 500)
        self.assertTrue(cm.exception.permanent)
        self.assertEqual(self.f.launches, 2, "no retry storm and no split")
        self.assertEqual(c.stats.splits, 0)

    def test_plain_launch_500_once_heals(self):
        self.f.launch_500 = 1
        r = self.run_(slices=1)
        self.assertEqual(self.f.launches, 2)
        self.assertEqual(r["stats"]["slices"], 1)

    def test_throughput_launch_500_is_transient(self):
        self.f.launch_500 = 3
        self.f.launch_500_body = {"message": "RequestLimitExceededException"}
        r = self.run_(slices=1)
        self.assertEqual(self.f.launches, 4)
        self.assertEqual(r["stats"]["slices"], 1)

    def test_launch_403_with_error_body_fails_at_once(self):
        self.f.launch_403_body = True
        with self.assertRaises(L.LRQError) as cm:
            self.run_(slices=1)
        self.assertTrue(cm.exception.permanent)
        self.assertEqual(self.f.launches, 1)


class Slices(unittest.TestCase):
    def test_slices_cover_window_exactly(self):
        a = datetime(2026, 1, 1, tzinfo=timezone.utc)
        b = a + timedelta(days=30, minutes=7)
        s = L.make_slices(a, b, 15)
        self.assertEqual(s[0][0], a)
        self.assertEqual(s[-1][1], b)
        for (x1, y1), (x2, y2) in zip(s, s[1:]):
            self.assertEqual(y1, x2)


class Credentials(unittest.TestCase):
    """CLI credentials: environment, then the OS keychain; never a file (no --creds)."""

    _VARS = ("S1_CONSOLE_URL", "S1_BASE_URL", "S1_CONSOLE_API_TOKEN", "S1_API_TOKEN",
             "SDL_CONSOLE_API_TOKEN", "S1_PROFILE", "S1_KEYCHAIN")

    def setUp(self):
        import os
        from unittest import mock
        env = {k: v for k, v in os.environ.items() if k not in self._VARS}
        p = mock.patch.dict(os.environ, env, clear=True)
        p.start()
        self.addCleanup(p.stop)
        self.os = os
        self.mock = mock

    def test_env(self):
        self.os.environ.update({"S1_KEYCHAIN": "off", "S1_CONSOLE_URL": "https://t.example",
                                "S1_API_TOKEN": "alias-tok"})
        self.assertEqual(L._creds(), ("https://t.example", "alias-tok"))

    def test_keychain_off_exits_with_clear_message(self):
        self.os.environ["S1_KEYCHAIN"] = "off"
        with self.assertRaises(SystemExit) as cm:
            L._creds()
        msg = str(cm.exception.code)
        self.assertIn("S1_CONSOLE_URL and S1_CONSOLE_API_TOKEN not configured", msg)
        self.assertIn("s1-secops-mcp setup", msg)
        self.assertIn("S1_KEYCHAIN=off", msg)

    def test_keychain_lookup_argv(self):
        import subprocess
        seen = []

        def fake(argv, **kw):
            seen.append(argv)
            return subprocess.CompletedProcess(argv, 0, "v-" + argv[-2 if argv[0].endswith("security") else -1] + "\n", "")

        with self.mock.patch.object(L.sys, "platform", "darwin"), \
                self.mock.patch.object(L.os.path, "exists", return_value=True), \
                self.mock.patch("subprocess.run", side_effect=fake):
            url, tok = L._creds()
        self.assertEqual(seen[0], ["/usr/bin/security", "find-generic-password", "-s", "sentinelone-mcp",
                                   "-a", "default:S1_CONSOLE_URL", "-w"])
        self.assertEqual((url, tok), ("v-default:S1_CONSOLE_URL", "v-default:S1_CONSOLE_API_TOKEN"))

    def test_bad_profile_never_crashes(self):
        self.os.environ["S1_PROFILE"] = "no spaces allowed"
        with self.assertRaises(SystemExit) as cm:
            L._creds()
        self.assertIn("invalid S1_PROFILE", str(cm.exception.code))

    def test_creds_flag_removed(self):
        import contextlib
        import io
        argv = ["lrq_sliced.py", "--query", "| group n=count()", "--creds", "x.json"]
        with self.mock.patch.object(L.sys, "argv", argv), contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as cm:
                L.main()
        self.assertEqual(cm.exception.code, 2)   # argparse: unrecognized arguments


if __name__ == "__main__":
    unittest.main()
