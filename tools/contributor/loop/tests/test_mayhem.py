"""The model client's access rules against a loopback mock server only."""

import calendar
import http.server
import json
import os
import shutil
import sys
import tempfile
import threading
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from contributor_loop import mayhem  # noqa: E402

KEY = "fake-key"


class Server:
    """Replies come from a queue of (status, headers, body) or callables."""

    def __init__(self, test):
        self.replies = []
        self.requests = []
        server = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                body = self.rfile.read(int(self.headers["Content-Length"]))
                server.requests.append({"path": self.path, "headers": dict(self.headers.items()),
                                        "body": json.loads(body)})
                reply = server.replies.pop(0) if server.replies else ok(json.loads(body)["model"])
                if reply == "drop":
                    self.close_connection = True
                    self.connection.shutdown(2)
                    return
                status, headers, payload = reply
                data = json.dumps(payload).encode() if not isinstance(payload, bytes) else payload
                self.send_response(status)
                for name, value in headers.items():
                    self.send_header(name, value)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        test.addCleanup(self.httpd.server_close)
        test.addCleanup(self.httpd.shutdown)
        self.url = "http://127.0.0.1:%d/v1/chat/completions" % self.httpd.server_address[1]


def ok(model, content='{"a": 1}', finish="stop", request_id="req-1", usage=(1000, 200)):
    return (200, {"X-Request-Id": request_id},
            {"id": "chatcmpl-1", "model": model, "choices": [{"index": 0, "finish_reason": finish,
                                                               "message": {"role": "assistant", "content": content}}],
             "usage": {"prompt_tokens": usage[0], "completion_tokens": usage[1]}})


class Clock:
    def __init__(self, hour=12):
        self.now = float(calendar.timegm((2026, 12, 29, hour, 0, 0)))

    def __call__(self):
        return self.now


class ClientTest(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="mayhem-test-")
        self.addCleanup(shutil.rmtree, self.root, True)
        self.keys = {}
        for role in ("contributor", "teacher"):
            path = os.path.join(self.root, "key-%s" % role)
            with open(path, "w") as handle:
                handle.write(KEY + "-" + role + "\n")
            os.chmod(path, 0o600)
            self.keys[role] = path
        self.server = Server(self)
        self.clock = Clock()
        self.sleeps = []

    def sleep(self, seconds):
        self.sleeps.append(seconds)
        self.clock.now += seconds

    def client(self, **kwargs):
        kwargs.setdefault("wait_step", 3600.0)
        return mayhem.Client(os.path.join(self.root, "state"), clock=self.clock, sleep=self.sleep,
                             key_files=self.keys, _endpoint_for_tests=self.server.url,
                             random_source=lambda: 0.5, **kwargs)

    def capacity(self, *models, age=30):
        path = os.path.join(self.root, "capacity.json")
        with open(path, "w") as handle:
            json.dump({m: {"spare": True, "checked_at": self.clock() - age} for m in models}, handle)
        return path

    def call(self, client, model=mayhem.DEEPSEEK, role="contributor", **kwargs):
        return client.complete(role, model, [{"role": "user", "content": "plan"}], **kwargs)

    def assert_no_key_on_disk(self):
        for folder, _, names in os.walk(os.path.join(self.root, "state")):
            for name in names:
                with open(os.path.join(folder, name), "rb") as handle:
                    self.assertNotIn(KEY.encode(), handle.read(), name)

    def test_only_a_loopback_test_endpoint_can_replace_the_fixed_one(self):
        self.assertEqual(mayhem.ENDPOINT, "https://api.openmayhem.ai/v1/chat/completions")
        for url in ("https://relay.example/v1/chat/completions", "http://10.0.0.1:80/v1/chat/completions",
                    "http://127.0.0.1:9/v1/other"):
            with self.assertRaises(mayhem.AccessError):
                mayhem.Client(self.root, _endpoint_for_tests=url)

    def test_request_shape_headers_and_record(self):
        reply = self.call(self.client(), max_tokens=2048)
        sent = self.server.requests[0]
        self.assertEqual(sent["path"], "/v1/chat/completions")
        self.assertEqual(sent["headers"]["Authorization"], "Bearer %s-contributor" % KEY)
        self.assertEqual(sent["headers"]["X-Mayhem-Max-Wait-Ms"], "0")
        self.assertIn("Idempotency-Key", sent["headers"])
        self.assertEqual(set(sent["body"]), {"model", "messages", "max_tokens", "reasoning_effort"})
        self.assertEqual(sent["body"]["reasoning_effort"], "low")
        self.assertNotIn("parallel_tool_calls", sent["body"])
        self.assertEqual(reply["model"], mayhem.DEEPSEEK)
        self.assertEqual(reply["request_ids"], ["req-1", "chatcmpl-1"])
        self.assertAlmostEqual(reply["cost"], (1000 * 0.024 + 200 * 0.030) / 1e6)
        self.assert_no_key_on_disk()

    def test_roles_and_allowlists(self):
        client = self.client()
        with self.assertRaises(mayhem.AccessError):
            self.call(client, model="openai/gpt-5")
        with self.assertRaises(mayhem.AccessError):
            self.call(client, model="anthropic/claude")
        with self.assertRaises(mayhem.AccessError):
            self.call(client, model=mayhem.FLASH, role="teacher")
        with self.assertRaises(mayhem.AccessError):
            self.call(client, model=mayhem.KITANI, role="teacher")
        self.assertEqual(self.server.requests, [])

    def test_deepseek_teacher_window_is_half_open_at_six(self):
        for hour, allowed in ((0, True), (5, True), (6, False), (23, False)):
            self.clock.now = float(calendar.timegm((2026, 12, 29, hour, 0, 0)))
            client = self.client(capacity_file=self.capacity(mayhem.DEEPSEEK))
            if allowed:
                self.call(client, role="teacher")
                self.assertEqual(self.server.requests[-1]["headers"]["Authorization"], "Bearer %s-teacher" % KEY)
            else:
                with self.assertRaises(mayhem.AccessError):
                    self.call(client, role="teacher")

    def test_rororova_teacher_needs_fresh_spare_capacity(self):
        capacity = os.path.join(self.root, "capacity.json")
        client = self.client(capacity_file=capacity)
        with self.assertRaises(mayhem.AccessError):
            self.call(client, model=mayhem.RORO, role="teacher")
        with open(capacity, "w") as handle:
            json.dump({mayhem.RORO: {"spare": True, "checked_at": self.clock() - 3600}}, handle)
        with self.assertRaises(mayhem.AccessError):
            self.call(client, model=mayhem.RORO, role="teacher")
        with open(capacity, "w") as handle:
            json.dump({mayhem.RORO: {"spare": True, "checked_at": self.clock() - 30}}, handle)
        self.call(client, model=mayhem.RORO, role="teacher")

    def test_key_file_must_be_owner_only(self):
        os.chmod(self.keys["contributor"], 0o644)
        with self.assertRaises(mayhem.AccessError):
            self.call(self.client())
        self.assertEqual(self.server.requests, [])

    def test_missing_key_keeps_the_role_disabled(self):
        os.remove(self.keys["teacher"])
        self.clock.now = float(calendar.timegm((2026, 12, 29, 1, 0, 0)))
        with self.assertRaises(mayhem.AccessError):
            self.call(self.client(), role="teacher")

    def test_retry_after_then_success_reuses_key_and_payload(self):
        self.server.replies = [(429, {"Retry-After": "7"}, {"error": "busy"}), ok(mayhem.DEEPSEEK)]
        self.call(self.client())
        first, second = self.server.requests
        self.assertEqual(first["headers"]["Idempotency-Key"], second["headers"]["Idempotency-Key"])
        self.assertEqual(first["body"], second["body"])
        self.assertEqual(self.sleeps, [7.0])

    def test_backoff_and_park_after_three_failures(self):
        self.server.replies = [(503, {}, {}), (503, {}, {}), (503, {}, {})]
        client = self.client()
        with self.assertRaises(mayhem.Busy):
            self.call(client)
        self.assertEqual(len(self.server.requests), 3)
        self.assertEqual(self.sleeps, [5.0, 10.0])
        with self.assertRaises(mayhem.Busy):
            self.call(client)
        self.assertEqual(len(self.server.requests), 3)
        self.clock.now += mayhem.PARK_SECONDS + 1
        self.call(client)
        self.assertEqual(len(self.server.requests), 4)

    def test_flash_next_parks_on_its_first_busy_reply(self):
        self.server.replies = [(429, {}, {})]
        client = self.client()
        with self.assertRaises(mayhem.Busy):
            self.call(client, model=mayhem.FLASH, interactive=True)
        self.assertEqual(len(self.server.requests), 1)
        self.assertEqual(self.sleeps, [])
        self.assertFalse(client.available(mayhem.FLASH))

    def test_model_mismatch_fails_closed_and_suspends(self):
        self.server.replies = [ok("deepseek-ai/deepseek-v4.1-flash-other")]
        client = self.client()
        with self.assertRaises(mayhem.Mismatch):
            self.call(client)
        self.assertFalse(client.available(mayhem.DEEPSEEK))
        self.clock.now += 86400
        with self.assertRaises(mayhem.Busy):
            self.call(client)
        self.assertEqual(len(self.server.requests), 1)

    def test_unknown_billing_outcome_is_not_replayed_and_stays_charged(self):
        self.server.replies = ["drop"]
        client = self.client()
        with self.assertRaises(mayhem.Unresolved):
            self.call(client, max_tokens=4096)
        self.assertEqual(len(self.server.requests), 1)
        spent = client.spend_today()["contributor_usd"]
        self.assertGreaterEqual(spent, 4096 * 0.030 / 1e6)

    def test_length_cut_is_incomplete(self):
        self.server.replies = [ok(mayhem.DEEPSEEK, finish="length")]
        with self.assertRaises(mayhem.Busy):
            self.call(self.client())

    def test_daily_cap_counts_holds_and_spend(self):
        client = self.client(capacity_file=self.capacity(mayhem.KITANI))
        # Each call reserves its worst case (100k output tokens on Kitani, about $0.045) and settles lower.
        for _ in range(3):
            self.call(client, model=mayhem.KITANI, max_tokens=100000)
        ledger = client.ledger()
        day = list(ledger)[0]
        self.assertEqual(ledger[day]["contributor"]["held"], 0.0)
        # Each long reply settles at about $0.13; the cap refuses before $4 is passed.
        self.server.replies = [ok(mayhem.KITANI, usage=(200000, 262144)) for _ in range(40)]
        sent = len(self.server.requests)
        with self.assertRaises(mayhem.AccessError):
            for _ in range(40):
                self.call(client, model=mayhem.KITANI, max_tokens=262144)
        self.assertLess(len(self.server.requests) - sent, 40)
        self.assertLessEqual(client.spend_today()["contributor_usd"], mayhem.DAILY_CAP["contributor"] + 1e-9)
        # The next UTC day starts with the full cap again.
        self.clock.now += 86400
        self.capacity(mayhem.KITANI)
        self.call(client, model=mayhem.KITANI)

    def test_two_requests_in_flight_project_wide_and_one_per_route(self):
        client = self.client(capacity_file=self.capacity(mayhem.KITANI))
        first = client._acquire(mayhem.DEEPSEEK)
        with self.assertRaises(mayhem.Busy):
            client._acquire(mayhem.DEEPSEEK)
        second = client._acquire(mayhem.RORO)
        with self.assertRaises(mayhem.Busy):
            client._acquire(mayhem.KITANI)
        # A held slot refuses a real call too, and releases its hold.
        with self.assertRaises(mayhem.Busy):
            self.call(client, model=mayhem.KITANI)
        self.assertEqual(client.spend_today()["contributor_usd"], 0.0)
        first.close()
        self.call(client, model=mayhem.KITANI)
        second.close()

    def test_redirect_is_refused(self):
        self.server.replies = [(307, {"Location": "http://127.0.0.1:1/elsewhere"}, {})]
        with self.assertRaises((mayhem.AccessError, mayhem.Busy)):
            self.call(self.client())
        self.assertEqual(len(self.server.requests), 1)

    def test_effort_values_follow_the_model(self):
        with self.assertRaises(mayhem.AccessError):
            self.call(self.client(), model=mayhem.FLASH, effort="off", interactive=True)
        self.call(self.client(), model=mayhem.FLASH, interactive=True)
        self.assertEqual(self.server.requests[-1]["body"]["reasoning_effort"], "low")

    def test_flash_next_is_refused_for_unattended_requests(self):
        with self.assertRaises(mayhem.AccessError):
            self.call(self.client(), model=mayhem.FLASH)
        self.assertEqual(self.server.requests, [])

    def test_teacher_batches_and_kitani_need_a_fresh_capacity_report(self):
        self.clock.now = float(calendar.timegm((2026, 12, 29, 1, 0, 0)))
        client = self.client()
        for role, model in (("teacher", mayhem.DEEPSEEK), ("teacher", mayhem.RORO), ("contributor", mayhem.KITANI)):
            with self.assertRaises(mayhem.AccessError):
                self.call(client, model=model, role=role)
        self.assertEqual(self.server.requests, [])
        client = self.client(capacity_file=self.capacity(mayhem.DEEPSEEK, mayhem.KITANI))
        self.call(client, model=mayhem.DEEPSEEK, role="teacher")
        self.call(client, model=mayhem.KITANI)
        self.assertEqual(len(self.server.requests), 2)
        # A contributor call on DeepSeek is not batch work and needs no report.
        self.call(self.client(), model=mayhem.DEEPSEEK)

    def test_deepseek_teacher_retry_is_refused_when_it_cannot_finish_before_six(self):
        self.clock.now = float(calendar.timegm((2026, 12, 29, 5, 49, 50)))
        client = self.client(capacity_file=self.capacity(mayhem.DEEPSEEK))
        self.server.replies = [(429, {"Retry-After": "15"}, {})]
        with self.assertRaises(mayhem.AccessError):
            self.call(client, role="teacher")
        self.assertEqual(len(self.server.requests), 1)
        self.clock.now = float(calendar.timegm((2026, 12, 29, 5, 59, 58)))
        with self.assertRaises(mayhem.AccessError):
            self.call(client, role="teacher")
        self.assertEqual(len(self.server.requests), 1)

    def test_rororova_retry_is_refused_after_its_report_expires(self):
        client = self.client(capacity_file=self.capacity(mayhem.RORO, age=595))
        self.server.replies = [(503, {"Retry-After": "10"}, {})]
        with self.assertRaises(mayhem.AccessError):
            self.call(client, model=mayhem.RORO, role="teacher")
        self.assertEqual(len(self.server.requests), 1)

    def test_long_retry_after_is_honored_and_stored(self):
        self.server.replies = [(429, {"Retry-After": "300"}, {}), ok(mayhem.DEEPSEEK)]
        self.call(self.client())
        self.assertEqual(self.sleeps, [300.0])
        self.assertEqual(len(self.server.requests), 2)

    def test_retry_after_blocks_other_calls_on_the_model(self):
        self.server.replies = [(429, {"Retry-After": "900"}, {})]
        client = self.client()
        with self.assertRaises(mayhem.Busy):
            self.call(client)
        self.assertEqual(self.sleeps, [])
        with self.assertRaises(mayhem.Busy):
            self.call(client)
        self.assertEqual(len(self.server.requests), 1)
        self.clock.now += 901
        self.call(client)

    def test_a_park_from_earlier_failures_ends_the_call(self):
        self.server.replies = [(503, {}, {}), (503, {}, {}), (503, {}, {})]
        client = self.client()
        with self.assertRaises(mayhem.Busy):
            self.call(client, max_tokens=100)
        self.server.replies = [(503, {}, {}), (503, {}, {}), (503, {}, {})]
        self.clock.now += mayhem.PARK_SECONDS + 1
        # Two failures were counted before; the third parks and the call ends without a retry.
        client._update("models.json", lambda v: v[mayhem.DEEPSEEK].__setitem__("failures", 2))
        sent = len(self.server.requests)
        self.sleeps.clear()
        with self.assertRaises(mayhem.Busy):
            self.call(client)
        self.assertEqual(len(self.server.requests) - sent, 1)
        self.assertEqual(self.sleeps, [])

    def test_suspension_during_a_retry_wait_stops_the_retry(self):
        client = self.client()
        self.server.replies = [(503, {"Retry-After": "4"}, {})]

        def sleep(seconds):
            self.sleeps.append(seconds)
            self.clock.now += seconds
            client._suspend(mayhem.DEEPSEEK, "a conflicting reply in another call")
        client.sleep = sleep
        with self.assertRaises(mayhem.Busy):
            self.call(client)
        self.assertEqual(len(self.server.requests), 1)

    def test_route_lock_is_held_through_the_model_check(self):
        client = self.client()
        seen = []
        original = client._accept

        def accept(*args):
            with self.assertRaises(mayhem.Busy):
                client._acquire(mayhem.DEEPSEEK)
            seen.append(True)
            return original(*args)
        client._accept = accept
        self.call(client)
        self.assertEqual(seen, [True])

    def test_a_transport_failure_keeps_its_route_and_slot_reserved(self):
        self.server.replies = ["drop"]
        client = self.client(capacity_file=self.capacity(mayhem.KITANI, mayhem.RORO))
        with self.assertRaises(mayhem.Unresolved):
            self.call(client)
        # The same route stays closed, and only one project slot is left.
        with self.assertRaises(mayhem.Busy):
            self.call(client)
        held = client._acquire(mayhem.RORO)
        with self.assertRaises(mayhem.Busy):
            client._acquire(mayhem.KITANI)
        held.close()
        self.assertEqual(len(self.server.requests), 1)
        self.clock.now += client.timeout + 1
        self.call(client)
        self.assertEqual(len(self.server.requests), 2)

    def test_holds_count_across_midnight_and_charges_land_on_the_settlement_day(self):
        self.clock.now = float(calendar.timegm((2026, 12, 29, 23, 59, 58)))
        client = self.client()
        client._reserve("contributor", 0.10, "late-hold")
        yesterday = mayhem.utc_day(self.clock)
        self.clock.now += 4
        self.assertAlmostEqual(client.spend_today()["contributor_usd"], 0.10)
        with self.assertRaises(mayhem.AccessError):
            client._reserve("contributor", 3.95, "today")
        client._settle("contributor", yesterday, "late-hold", 0.08)
        today = client.ledger()[mayhem.utc_day(self.clock)]["contributor"]
        self.assertAlmostEqual(today["spent"], 0.08)
        self.assertEqual(client.ledger()[yesterday]["contributor"]["spent"], 0.0)
        with self.assertRaises(mayhem.AccessError):
            client._reserve("contributor", 3.95, "today")
        client._reserve("contributor", 3.90, "today")

    def test_stop_file_blocks_every_send_and_interrupts_a_retry_wait(self):
        client = self.client(wait_step=1.0)
        with open(os.path.join(self.root, "state", "STOP"), "w"):
            pass
        with self.assertRaises(mayhem.Stopped):
            self.call(client)
        self.assertEqual(self.server.requests, [])
        os.remove(os.path.join(self.root, "state", "STOP"))
        self.server.replies = [(429, {"Retry-After": "30"}, {})]

        def sleep(seconds):
            self.sleeps.append(seconds)
            self.clock.now += seconds
            if len(self.sleeps) == 3:
                with open(os.path.join(self.root, "state", "STOP"), "w"):
                    pass
        client.sleep = sleep
        with self.assertRaises(mayhem.Stopped):
            self.call(client)
        self.assertEqual(len(self.server.requests), 1)
        self.assertEqual(len(self.sleeps), 3)

    def test_idempotency_key_changes_with_the_payload(self):
        client = self.client(capacity_file=self.capacity(mayhem.RORO))
        self.clock.now = float(calendar.timegm((2026, 12, 29, 1, 0, 0)))
        self.capacity(mayhem.DEEPSEEK, mayhem.RORO)
        client.complete("teacher", mayhem.DEEPSEEK, [{"role": "user", "content": "x"}], logical="src-0")
        client.complete("teacher", mayhem.RORO, [{"role": "user", "content": "x"}], logical="src-0")
        client.complete("teacher", mayhem.RORO, [{"role": "user", "content": "y"}], logical="src-0")
        keys = [r["headers"]["Idempotency-Key"] for r in self.server.requests]
        self.assertEqual(len(set(keys)), 3)
        self.assertTrue(all(k.startswith("src-0-") for k in keys))
        self.server.replies = [(429, {"Retry-After": "1"}, {}), ok(mayhem.RORO)]
        client.complete("teacher", mayhem.RORO, [{"role": "user", "content": "y"}], logical="src-0")
        self.assertEqual(self.server.requests[-1]["headers"]["Idempotency-Key"], keys[2])

    def test_key_text_never_reaches_an_exception(self):
        with open(self.keys["contributor"], "w") as handle:
            handle.write("secret\x01value\n")
        with self.assertRaises(mayhem.AccessError) as caught:
            self.call(self.client())
        self.assertNotIn("secret", str(caught.exception))
        self.assertEqual(self.server.requests, [])

    def test_proxy_environment_and_tls_settings(self):
        client = self.client()
        self.assertEqual(client.tls.verify_mode, mayhem.ssl.CERT_REQUIRED)
        self.assertTrue(client.tls.check_hostname)
        handlers = client.opener.handlers
        # The empty ProxyHandler replaces the environment one and handles nothing.
        self.assertEqual([h for h in handlers if isinstance(h, mayhem.urllib.request.ProxyHandler)], [])
        https = [h for h in handlers if isinstance(h, mayhem.urllib.request.HTTPSHandler)]
        self.assertEqual([h._context for h in https], [client.tls])
        self.assertTrue(any(isinstance(h, mayhem.NoRedirect) for h in handlers))
        saved = {name: os.environ.get(name) for name in ("http_proxy", "HTTP_PROXY", "https_proxy", "HTTPS_PROXY")}
        self.addCleanup(lambda: [os.environ.pop(n, None) if v is None else os.environ.__setitem__(n, v)
                                 for n, v in saved.items()])
        for name in saved:
            os.environ[name] = "http://127.0.0.1:9"
        # The call goes straight to the endpoint; the proxy port would refuse it.
        self.call(self.client())
        self.assertEqual(len(self.server.requests), 1)
        self.assert_no_key_on_disk()


if __name__ == "__main__":
    unittest.main()
