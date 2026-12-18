"""Offline: pq.run_pq and inspect_source relaunch a query after a transient LRQ failure.

A server error on launch or poll (429, a gateway error, a poll 5xx, a launch 500 that names throttling),
or a 404 on a poll (the query expired), relaunches the
query with backoff, up to pq.LRQ_RELAUNCHES times. A 400 is the query itself and is raised at
once. No network: requests is replaced by a scripted fake.
"""
import os
import sys
import unittest
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))
import pq  # noqa: E402
import inspect_source  # noqa: E402


class Resp:
    def __init__(self, status, body=None, headers=None):
        self.status_code = status
        self._body = body if body is not None else {}
        self.headers = headers or {}
        self.text = str(self._body)

    def json(self):
        return self._body


DONE = {"stepsCompleted": 1, "stepsTotal": 1,
        "data": {"columns": [{"name": "n"}], "values": [[7]], "matchCount": 7,
                 "matches": [{"values": {"a": 1}}]}}


class FakeLRQ:
    """Scripted LRQ: `launch` and `poll` are lists of statuses consumed per call (200 when empty)."""

    def __init__(self, launch=(), poll=(), launch_body=None):
        self.launch = list(launch)
        self.launch_body = launch_body or {"message": "launch error"}
        self.poll = list(poll)
        self.launches = 0
        self.polls = 0
        self.deletes = 0

    def request(self, method, url, headers=None, json=None, timeout=None, **_):
        if method == "POST":
            return self.post(url, headers=headers, json=json, timeout=timeout)
        if method == "GET":
            return self.get(url, headers=headers, timeout=timeout)
        return self.delete(url, headers=headers, timeout=timeout)

    def post(self, url, headers=None, json=None, timeout=None, **_):
        self.launches += 1
        code = self.launch.pop(0) if self.launch else 200
        if code != 200:
            return Resp(code, self.launch_body)
        return Resp(200, {"id": f"q{self.launches}", "stepsCompleted": 0, "stepsTotal": 1},
                    {"X-Dataset-Query-Forward-Tag": "tag"})

    def get(self, url, headers=None, timeout=None, **_):
        self.polls += 1
        code = self.poll.pop(0) if self.poll else 200
        if code == 404:
            return Resp(404, {"message": "Requested token=q not found"})
        if code != 200:
            return Resp(code, {"message": "RequestLimitExceededException"})
        return Resp(200, DONE)

    def delete(self, url, headers=None, timeout=None, **_):
        self.deletes += 1
        return Resp(204)


CLIENT = SimpleNamespace(base_url="https://console.invalid", api_token="t")
import scope_guard  # noqa: E402


def single_account_reach():
    """A single-account token, so the scope guard lets these unscoped queries run without a lookup.

    Set per test: other suites clear the reach cache, so a value cached at import time can be gone
    by the time these tests run in the same process.
    """
    scope_guard.cache_reach(CLIENT.base_url, CLIENT.api_token, {"scope": "account", "accountCount": 1})


class RunPqRelaunch(unittest.TestCase):
    def setUp(self):
        single_account_reach()
        p = mock.patch.object(pq.time, "sleep", lambda s: None)
        p.start()
        self.addCleanup(p.stop)

    def run_pq(self, fake):
        with mock.patch.object(pq.requests, "request", fake.request):
            return pq.run_pq(CLIENT, "| group n=count()", hours=1)

    def test_poll_404_expired_query_is_relaunched(self):
        fake = FakeLRQ(poll=[404])
        res = self.run_pq(fake)
        self.assertEqual(res["relaunches"], 1)
        self.assertEqual(fake.launches, 2)
        self.assertEqual(res["values"], [[7]])
        self.assertEqual(fake.deletes, 2, "every launched query is cancelled")

    def test_persistent_poll_5xx_is_relaunched(self):
        # _request_with_retry makes 5 attempts per call; all 5 fail, so the query is relaunched.
        fake = FakeLRQ(poll=[500] * 5)
        res = self.run_pq(fake)
        self.assertEqual(res["relaunches"], 1)
        self.assertEqual(fake.launches, 2)

    def test_launch_5xx_is_relaunched(self):
        fake = FakeLRQ(launch=[503] * 5)
        res = self.run_pq(fake)
        self.assertEqual(res["relaunches"], 1)

    def test_plain_launch_500_is_not_relaunched(self):
        # SDL answers some invalid queries with a plain 500: the HTTP retries run, no relaunch.
        fake = FakeLRQ(launch=[500] * 50)
        with self.assertRaises(pq.PQError) as cm:
            self.run_pq(fake)
        self.assertEqual(cm.exception.status, 500)
        self.assertFalse(cm.exception.transient)
        self.assertEqual(fake.launches, 5, "one launch call, its HTTP retries, no relaunch")

    def test_throughput_launch_500_is_relaunched(self):
        fake = FakeLRQ(launch=[500] * 5, launch_body={"message": "RequestLimitExceededException"})
        res = self.run_pq(fake)
        self.assertEqual(res["relaunches"], 1)

    def test_gives_up_after_relaunches(self):
        fake = FakeLRQ(poll=[404] * (pq.LRQ_RELAUNCHES + 1))
        with self.assertRaises(pq.PQError) as cm:
            self.run_pq(fake)
        self.assertEqual(cm.exception.status, 404)
        self.assertEqual(fake.launches, pq.LRQ_RELAUNCHES + 1)

    def test_launch_400_raised_at_once(self):
        fake = FakeLRQ(launch=[400])
        with self.assertRaises(pq.PQError) as cm:
            self.run_pq(fake)
        self.assertEqual(cm.exception.status, 400)
        self.assertFalse(cm.exception.transient)
        self.assertEqual(fake.launches, 1)

    def test_poll_400_raised_at_once(self):
        fake = FakeLRQ(poll=[400])
        with self.assertRaises(pq.PQError):
            self.run_pq(fake)
        self.assertEqual(fake.launches, 1)

    def test_clean_run_reports_zero_relaunches(self):
        res = self.run_pq(FakeLRQ())
        self.assertEqual(res["relaunches"], 0)


class InspectSourceRelaunch(unittest.TestCase):
    def setUp(self):
        single_account_reach()
        for target in (pq.time, inspect_source.time):
            p = mock.patch.object(target, "sleep", lambda s: None)
            p.start()
            self.addCleanup(p.stop)

    def run_log(self, fake):
        r = inspect_source.requests
        with mock.patch.object(r, "post", fake.post), mock.patch.object(r, "get", fake.get), \
                mock.patch.object(r, "delete", fake.delete):
            return inspect_source._run_lrq_log_query(CLIENT, "dataSource.name='X'", hours=1)

    def test_poll_404_relaunched(self):
        fake = FakeLRQ(poll=[404])
        res = self.run_log(fake)
        self.assertEqual(fake.launches, 2)
        self.assertEqual(res["matches"], [{"values": {"a": 1}}])

    def test_launch_5xx_relaunched(self):
        fake = FakeLRQ(launch=[502])
        self.run_log(fake)
        self.assertEqual(fake.launches, 2)

    def test_plain_launch_500_not_relaunched(self):
        fake = FakeLRQ(launch=[500] * 50)
        with self.assertRaises(pq.PQError) as cm:
            self.run_log(fake)
        self.assertFalse(cm.exception.transient)
        self.assertEqual(fake.launches, 1)

    def test_network_error_relaunched(self):
        fake = FakeLRQ()
        orig = fake.post
        calls = {"n": 0}

        def flaky(*a, **k):
            calls["n"] += 1
            if calls["n"] == 1:
                raise inspect_source.requests.ConnectionError("reset")
            return orig(*a, **k)

        fake.post = flaky
        self.run_log(fake)
        self.assertEqual(calls["n"], 2)

    def test_400_raised_at_once(self):
        fake = FakeLRQ(launch=[400])
        with self.assertRaises(pq.PQError) as cm:
            self.run_log(fake)
        self.assertEqual(cm.exception.status, 400)
        self.assertEqual(fake.launches, 1)


if __name__ == "__main__":
    unittest.main()
