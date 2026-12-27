"""Start a demo Canary service from this repository for SDK tests."""

from __future__ import annotations

import itertools
import json
import os
import random
import subprocess
import threading
import time
import unittest
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
_counter = itertools.count(1)


class CanaryServerTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        # Port 0 and a reported port, as in the JavaScript harness: a random port can collide with another test
        # class, and a server backed by PostgreSQL can take longer than a few seconds to start.
        env = {**os.environ, "CANARY_DB": ":memory:", "HOST": "127.0.0.1", "PORT": "0", "CANARY_DEMO": "1"}
        entry = (ROOT / "src" / "server.js").as_uri()
        script = (f"const {{ server }} = await import({json.dumps(entry)});"
                  "const { once } = await import('node:events');"
                  "if (!server.listening) await once(server, 'listening');"
                  "process.stdout.write('PORT ' + server.address().port + '\\n');")
        cls.server = subprocess.Popen(["node", "--input-type=module", "-e", script], env=env,
                                      stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        port = None
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline and port is None:
            line = cls.server.stdout.readline()
            if not line:
                if cls.server.poll() is not None:
                    break
                continue
            if line.startswith("PORT "):
                port = line.split()[1]
        if port is None:
            cls.server.kill()
            cls.server.wait(timeout=10)
            raise RuntimeError("Canary demo server did not start")
        cls.base_url = "http://127.0.0.1:" + port
        # Drain later output so a full pipe never blocks the server.
        threading.Thread(target=lambda: [None for _ in cls.server.stdout], daemon=True).start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.terminate()
        cls.server.wait(timeout=10)
        cls.server.stdout.close()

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
