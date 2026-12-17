#!/usr/bin/env python3
"""Tests for Lost Phone Crowd Finder. Run from the project root:

    python3 -m unittest discover -s tests -v
"""
import json
import sys
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from finder import (CrowdFinder, FinderError, epoch_at, fuzz_location,
                    rotating_id)


class Clock:
    def __init__(self, t=1_800_000_000.0):
        self.t = t

    def __call__(self):
        return self.t

    def advance(self, seconds):
        self.t += seconds


class FinderTest(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.finder = CrowdFinder(now_fn=self.clock)
        self.reg = self.finder.register_device("Charan's phone")
        self.device_id = self.reg["device_id"]
        self.owner_key = self.reg["owner_key"]
        self.secret = self.reg["device_secret"]

    def current_id(self):
        return rotating_id(self.secret, epoch_at(self.clock()))

    def go_lost(self):
        self.finder.set_lost_mode(self.device_id, self.owner_key, True)

    def sight(self, lat=17.385044, lon=78.486671, helper="helper-token-1"):
        return self.finder.report_sighting(
            self.current_id(), lat, lon, helper)

    # -- registration / rotating IDs ----------------------------------- #
    def test_registration_returns_key_and_secret_once(self):
        self.assertTrue(self.device_id.startswith("dev_"))
        self.assertTrue(self.owner_key)
        self.assertEqual(len(self.secret), 64)

    def test_server_does_not_store_secret_or_owner_key(self):
        stored = repr(self.finder.__dict__)
        self.assertNotIn(self.secret, stored)
        self.assertNotIn(self.owner_key, stored)

    def test_rotating_id_stable_within_epoch_and_rotates(self):
        epoch = epoch_at(self.clock())
        self.assertEqual(rotating_id(self.secret, epoch),
                         rotating_id(self.secret, epoch))
        self.assertNotEqual(rotating_id(self.secret, epoch),
                            rotating_id(self.secret, epoch + 1))
        self.assertEqual(len(rotating_id(self.secret, epoch)), 32)

    def test_empty_name_rejected(self):
        with self.assertRaises(FinderError):
            self.finder.register_device("  ")

    # -- lost mode / anti-stalking -------------------------------------- #
    def test_sighting_rejected_when_not_lost(self):
        with self.assertRaises(FinderError) as ctx:
            self.sight()
        self.assertEqual(ctx.exception.status, 409)
        timeline = self.finder.timeline(self.device_id, self.owner_key)
        self.assertEqual(timeline["sightings"], [])

    def test_lost_toggle_requires_owner_key(self):
        with self.assertRaises(FinderError) as ctx:
            self.finder.set_lost_mode(self.device_id, "wrong-key", True)
        self.assertEqual(ctx.exception.status, 403)

    def test_unknown_rotating_id_rejected(self):
        self.go_lost()
        with self.assertRaises(FinderError) as ctx:
            self.finder.report_sighting("0" * 32, 17.38, 78.48, "h1")
        self.assertEqual(ctx.exception.status, 404)

    def test_previous_epoch_id_still_accepted(self):
        # A helper may report a broadcast heard just before rotation.
        self.go_lost()
        prev = rotating_id(self.secret, epoch_at(self.clock()) - 1)
        result = self.finder.report_sighting(prev, 17.38, 78.48, "h1")
        self.assertTrue(result["accepted"])

    def test_stale_epoch_id_rejected(self):
        self.go_lost()
        stale = rotating_id(self.secret, epoch_at(self.clock()) - 5)
        with self.assertRaises(FinderError):
            self.finder.report_sighting(stale, 17.38, 78.48, "h1")

    # -- sighting privacy ------------------------------------------------ #
    def test_sighting_location_is_fuzzed_to_grid(self):
        self.go_lost()
        result = self.sight(lat=17.385044, lon=78.486671)
        self.assertNotEqual((result["lat"], result["lon"]),
                            (17.385044, 78.486671))
        self.assertEqual((result["lat"], result["lon"]),
                         fuzz_location(17.385044, 78.486671))
        # Grid-cell centre: offset from a whole 0.001 step is 0.0005.
        self.assertAlmostEqual(result["lat"] * 1000 % 1, 0.5, places=6)

    def test_helper_identity_never_stored(self):
        self.go_lost()
        self.sight(helper="my-real-helper-token")
        self.assertNotIn("my-real-helper-token",
                         repr(self.finder.__dict__))
        timeline = self.finder.timeline(self.device_id, self.owner_key)
        self.assertEqual(len(timeline["sightings"][0]["helper_hash"]), 16)

    def test_invalid_coordinates_rejected(self):
        self.go_lost()
        for lat, lon in [(91, 78), (17, 181), ("x", 78), (None, 78)]:
            with self.assertRaises(FinderError):
                self.finder.report_sighting(
                    self.current_id(), lat, lon, "h1")

    # -- timeline / owner-only ------------------------------------------- #
    def test_timeline_requires_owner_key(self):
        self.go_lost()
        self.sight()
        with self.assertRaises(FinderError) as ctx:
            self.finder.timeline(self.device_id, "attacker-guess")
        self.assertEqual(ctx.exception.status, 403)
        timeline = self.finder.timeline(self.device_id, self.owner_key)
        self.assertEqual(len(timeline["sightings"]), 1)
        self.assertTrue(timeline["lost_mode"])

    def test_timeline_unknown_device_404(self):
        with self.assertRaises(FinderError) as ctx:
            self.finder.timeline("dev_nope", self.owner_key)
        self.assertEqual(ctx.exception.status, 404)

    def test_sightings_expire(self):
        finder = CrowdFinder(now_fn=self.clock, ttl_seconds=3600)
        reg = finder.register_device("phone")
        finder.set_lost_mode(reg["device_id"], reg["owner_key"], True)
        rid = rotating_id(reg["device_secret"], epoch_at(self.clock()))
        finder.report_sighting(rid, 17.38, 78.48, "h1")
        self.clock.advance(3601)
        timeline = finder.timeline(reg["device_id"], reg["owner_key"])
        self.assertEqual(timeline["sightings"], [])

    # -- abuse controls --------------------------------------------------- #
    def test_duplicate_sighting_suppressed(self):
        self.go_lost()
        self.sight()
        with self.assertRaises(FinderError) as ctx:
            self.sight()
        self.assertEqual(ctx.exception.status, 409)

    def test_helper_rate_limit(self):
        finder = CrowdFinder(now_fn=self.clock,
                             max_sightings_per_helper_per_hour=2,
                             dedup_seconds=0)
        reg = finder.register_device("phone")
        finder.set_lost_mode(reg["device_id"], reg["owner_key"], True)
        rid = rotating_id(reg["device_secret"], epoch_at(self.clock()))
        finder.report_sighting(rid, 17.38, 78.48, "spammy")
        finder.report_sighting(rid, 17.39, 78.49, "spammy")
        with self.assertRaises(FinderError) as ctx:
            finder.report_sighting(rid, 17.40, 78.50, "spammy")
        self.assertEqual(ctx.exception.status, 429)

    def test_owner_key_brute_force_locked_out(self):
        for _ in range(5):
            with self.assertRaises(FinderError):
                self.finder.timeline(self.device_id, "guess")
        with self.assertRaises(FinderError) as ctx:
            self.finder.timeline(self.device_id, self.owner_key)
        self.assertEqual(ctx.exception.status, 429)


class ApiTest(unittest.TestCase):
    """End-to-end HTTP flow against the real server on an ephemeral port."""

    @classmethod
    def setUpClass(cls):
        import app
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), app.Handler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever,
                                      daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()

    def call(self, method, path, body=None, owner_key=None):
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.port}{path}", method=method,
            data=json.dumps(body).encode() if body is not None else None,
            headers={"Content-Type": "application/json",
                     **({"X-Owner-Key": owner_key} if owner_key else {})})
        try:
            with urllib.request.urlopen(req, timeout=5) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read())

    def test_full_flow(self):
        status, reg = self.call("POST", "/api/devices", {"name": "phone"})
        self.assertEqual(status, 201)
        device_id, key = reg["device_id"], reg["owner_key"]

        # Sighting before Lost Mode -> rejected.
        import time
        rid = rotating_id(reg["device_secret"], epoch_at(time.time()))
        status, _ = self.call("POST", "/api/sightings", {
            "rotating_id": rid, "lat": 17.385, "lon": 78.4867,
            "helper_token": "helper-x"})
        self.assertEqual(status, 409)

        status, _ = self.call("POST", f"/api/devices/{device_id}/lost",
                              {"lost": True}, owner_key=key)
        self.assertEqual(status, 200)

        status, sighting = self.call("POST", "/api/sightings", {
            "rotating_id": rid, "lat": 17.385044, "lon": 78.486671,
            "helper_token": "helper-x"})
        self.assertEqual(status, 201)
        self.assertNotEqual(sighting["lat"], 17.385044)

        status, _ = self.call("GET", f"/api/devices/{device_id}/timeline",
                              owner_key="wrong")
        self.assertEqual(status, 403)

        status, timeline = self.call(
            "GET", f"/api/devices/{device_id}/timeline", owner_key=key)
        self.assertEqual(status, 200)
        self.assertEqual(len(timeline["sightings"]), 1)

    def test_index_and_health(self):
        with urllib.request.urlopen(
                f"http://127.0.0.1:{self.port}/", timeout=5) as r:
            self.assertEqual(r.status, 200)
            self.assertIn(b"Crowd Finder", r.read())
        status, health = self.call("GET", "/api/health")
        self.assertEqual((status, health["status"]), (200, "ok"))


if __name__ == "__main__":
    unittest.main()
