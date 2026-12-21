"""Start a demo Canary service from this repository for SDK tests."""

from __future__ import annotations

import itertools
import json
import os
import random
import subprocess
import time
import unittest
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
_counter = itertools.count(1)


class CanaryServerTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        port = str(45000 + random.randrange(5000))
        env = {**os.environ, "CANARY_DB": ":memory:", "HOST": "127.0.0.1", "PORT": port, "CANARY_DEMO": ""}
        cls.server = subprocess.Popen(["node", str(ROOT / "src" / "server.js"), "--demo"], env=env,
                                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        cls.base_url = "http://127.0.0.1:" + port
        for _ in range(200):
            try:
                with urllib.request.urlopen(cls.base_url + "/healthz", timeout=1) as response:
                    if response.status == 200:
                        return
            except OSError:
                time.sleep(0.05)
        cls.server.kill()
        raise RuntimeError("Canary demo server did not start")

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.terminate()
        cls.server.wait(timeout=10)

    def api(self, path: str, role: str, body: dict | None = None):
        request = urllib.request.Request(self.base_url + "/api/" + path, method="POST" if body else "GET",
                                         data=None if body is None else json.dumps(body).encode(),
                                         headers={"Authorization": "Bearer demo-" + role,
                                                  "Content-Type": "application/json"})
        with urllib.request.urlopen(request, timeout=5) as response:
            return json.loads(response.read())

    def register(self, controls: dict[str, bool]) -> dict[str, str]:
        """Register a sandbox deployment with a passing capability validation and these action controls."""
        scope = {"deployment": f"py-sdk-{next(_counter)}-{random.randrange(10**6)}", "model": "sample-model@1",
                 "infrastructure": "local", "harness": "py-sdk", "workflow": "support", "tier": "sandbox"}
        policy = self.api("policies", "operator", {**scope, "maxAgeMinutes": 60, "paused": False})
        for action, require_approval in controls.items():
            self.api("controls", "operator", {"action": action, "requireApproval": require_approval})
        self.api("validations", "verifier", {"deployment": scope["deployment"], "version": policy["version"],
                                             "check": "capability", "verdict": "pass", "evidence": "SDK test review"})
        return scope

    def recorded_outcomes(self, attempt_id: str) -> list[dict]:
        entries = self.api("evidence", "operator")["entries"]
        payloads = [json.loads(json.loads(entry["data"])["payload"]) for entry in entries if entry["kind"] == "event.assessed"]
        return [payload for payload in payloads if payload.get("id") == attempt_id]
