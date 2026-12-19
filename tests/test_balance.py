"""Black-box checks for selection, retries and shared failure state."""

import json
import time
import unittest

from harness import Client, Proxy, free_port, request
from origin import Origin


class DropFirstReply(Origin):
    def _respond(self, conn, method, action, args, data):
        if self.requests == 1:
            return False
        return super()._respond(conn, method, action, args, data)


class Balancing(unittest.TestCase):
    def start(self, backends, *, workers=1, retry=False, least=False, first=Origin):
        directives = []
        self.origins = []
        for index, (name, options) in enumerate(backends):
            origin = (first if index == 0 else Origin)(name)
            self.origins.append(origin)
            self.addCleanup(origin.close)
            directives.append("server 127.0.0.1:%d %s;" % (origin.port, options))
        self.port = free_port()
        config = """
            worker_processes %d;
            worker_shutdown_timeout 1s;
            events { worker_connections 32; }
            http {
                upstream pool { %s %s }
                server {
                    listen 127.0.0.1:%d;
                    location / { proxy_pass http://pool; %s }
                }
            }
        """ % (workers, "least_conn;" if least else "", " ".join(directives), self.port,
               "" if retry else "proxy_next_upstream off;")
        proxy = Proxy(config, self.port)
        self.addCleanup(self.stop, proxy)

    def stop(self, proxy):
        self.assertEqual(proxy.stop(), 0)
        for origin in self.origins:
            self.assertEqual(origin.malformed, [])

    def ask(self, target="/echo"):
        with Client(self.port) as client:
            client.send(request(target=target))
            return client.response()

    def origin(self):
        reply = self.ask()
        self.assertEqual(reply.status, 200)
        return json.loads(reply.body)["origin"]

    def test_retry_cannot_perturb_a_healthy_rotation(self):
        # The retry sees only B and C. Charging it to the ordinary rotation
        # used to change credits to (-2, 0, 2), then send C, B, C.
        self.start([(name, "max_fails=0") for name in "abc"], first=DropFirstReply, retry=True)
        self.assertEqual(self.origin(), "b")
        for _ in range(3):
            self.assertEqual(sorted(self.origin() for _ in range(3)), list("abc"))

    def test_weighted_rotation_matches_an_independent_schedule(self):
        weights = [5, 1, 3, 2]
        self.start([(str(i), "weight=%d" % w) for i, w in enumerate(weights)]
                   + [("disabled", "down"), ("spare", "backup")])
        counts = [0] * len(weights)
        actual = []
        for turn in range(1, 3 * sum(weights) + 1):
            # Largest shortfall from the ideal cumulative share, with
            # ties resolved in configuration order.
            pick = max(range(len(weights)), key=lambda i: turn * weights[i] - counts[i] * sum(weights))
            counts[pick] += 1
            actual.append(int(self.origin()))
            self.assertEqual(actual[-1], pick)
            if len(actual) >= sum(weights):
                cycle = actual[-sum(weights):]
                self.assertEqual([cycle.count(i) for i in range(len(weights))], weights)

    def test_failures_in_one_window_need_not_be_consecutive(self):
        self.start([("a", "max_fails=2 fail_timeout=10s"), ("b", "backup")])
        self.assertEqual(self.ask("/drop").status, 502)
        self.assertEqual(self.origin(), "a")
        self.assertEqual(self.ask("/drop").status, 502)
        self.assertEqual(self.origin(), "b")

    def test_window_moves_with_the_last_failure(self):
        self.start([("a", "max_fails=3 fail_timeout=1s"), ("b", "backup")])
        self.assertEqual(self.ask("/drop").status, 502)
        time.sleep(0.7)
        self.assertEqual(self.ask("/drop").status, 502)
        time.sleep(0.5)
        # The first failure is gone, but the second still counts.
        self.assertEqual(self.ask("/drop").status, 502)
        self.assertEqual(self.ask("/drop").status, 502)
        self.assertEqual(self.origin(), "b")

    def test_single_probe_until_recovery(self):
        self.start([("a", "max_fails=1 fail_timeout=300ms"), ("b", "backup")], workers=2)
        self.assertEqual(self.ask("/drop").status, 502)
        self.assertEqual(self.origin(), "b")
        time.sleep(0.4)
        with Client(self.port) as probe:
            probe.send(request(target="/slow/900"))
            deadline = time.monotonic() + 2
            while self.origins[0].requests < 2 and time.monotonic() < deadline:
                time.sleep(0.005)
            self.assertEqual(self.origins[0].requests, 2, "the probe did not start")
            for _ in range(4):
                self.assertEqual(self.origin(), "b")
            self.assertEqual(probe.response().get("X-Origin"), "a")
        self.assertEqual(self.origin(), "a")

    def test_no_backend_is_eligible(self):
        self.start([("a", "down"), ("b", "backup down")], retry=True)
        self.assertEqual(self.ask().status, 502)
        self.assertEqual(sum(o.requests for o in self.origins), 0)
