import json
import urllib.request
import unittest

from canary_assurance import (CanaryBlockedError, CanaryClient, GovernedTool, GovernedTools, OutcomeDeliveryError,
                              canonical_json, digest_action)

from canary_server import CanaryServerTest


class GovernedToolsTest(CanaryServerTest):
    def setUp(self):
        self.client = CanaryClient(self.base_url, "demo-ingest")

    def test_runs_only_admitted_calls_with_input_parsed_from_the_admitted_bytes(self):
        scope = self.register({"lookup_order": False, "issue_credit": True})
        calls = []
        governed = GovernedTools(self.client, scope, "py-agent", {
            "lookup_order": GovernedTool(run=lambda data, key: calls.append((data, key)) or {"status": "shipped"},
                                         description="Look up an order"),
            "issue_credit": GovernedTool(run=lambda data, key: self.fail("ran without approval")),
            "unregistered": GovernedTool(run=lambda data, key: self.fail("ran without a control")),
        })
        self.assertEqual([tool["name"] for tool in governed.list()], ["lookup_order", "issue_credit", "unregistered"])
        result = governed.execute("lookup_order", {"order": "A-1", "note": {"b": 2, "a": 1}}, id="py-lookup-1")
        self.assertEqual(result, {"status": "shipped"})
        self.assertEqual(calls, [({"note": {"a": 1, "b": 2}, "order": "A-1"}, "py-lookup-1")])
        gate = self.api("gates/py-lookup-1", "ingest")
        self.assertIn(digest_action(canonical_json({"order": "A-1", "note": {"a": 1, "b": 2}})), json.dumps(gate))
        [outcome] = self.recorded_outcomes("py-lookup-1")
        self.assertEqual((outcome["outcome"], outcome["agent"]), ("succeeded", "py-agent"))

        with self.assertRaises(CanaryBlockedError) as replay:
            governed.execute("lookup_order", {"order": "A-1", "note": {"a": 1, "b": 2}}, id="py-lookup-1")
        self.assertEqual(replay.exception.tool, "lookup_order")
        with self.assertRaisesRegex(CanaryBlockedError, "approval"):
            governed.execute("issue_credit", {"amount": 5})
        for name, data in (("unregistered", {}), ("lookup_order", {"amount": float("inf")}), ("missing", {})):
            with self.assertRaises(CanaryBlockedError):
                governed.execute(name, data)
        self.assertEqual(len(calls), 1)

    def test_a_tool_failure_is_recorded_as_failed_and_reraised(self):
        scope = self.register({"send_note": False})

        def fail(data, key):
            raise RuntimeError("downstream timeout")

        governed = GovernedTools(self.client, scope, "py-agent", {"send_note": GovernedTool(run=fail)})
        with self.assertRaisesRegex(RuntimeError, "downstream timeout"):
            governed.execute("send_note", {"text": "hi"}, id="py-fail-1")
        [outcome] = self.recorded_outcomes("py-fail-1")
        self.assertEqual(outcome["outcome"], "failed")

    def test_an_undelivered_outcome_raises_after_the_tool_ran(self):
        scope = self.register({"send_note": False})
        ran = []

        def offline(event):
            raise ConnectionError("collector offline")

        governed = GovernedTools(self.client, scope, "py-agent", deliver_outcome=offline,
                                 tools={"send_note": GovernedTool(run=lambda data, key: ran.append(key) or "sent")})
        with self.assertRaises(OutcomeDeliveryError) as raised:
            governed.execute("send_note", {"text": "hi"})
        self.assertEqual(len(ran), 1)
        self.assertEqual(raised.exception.outcome["outcome"], "succeeded")


class OfflineTest(unittest.TestCase):
    def test_an_unreachable_canary_blocks_and_nothing_runs(self):
        client = CanaryClient("http://127.0.0.1:9", "demo-ingest", timeout=1)
        scope = {"deployment": "d", "model": "m", "infrastructure": "i", "harness": "h", "workflow": "w", "tier": "sandbox"}
        governed = GovernedTools(client, scope, "a", {"act": GovernedTool(run=lambda data, key: self.fail("ran"))})
        with self.assertRaisesRegex(CanaryBlockedError, "unreachable"):
            governed.execute("act", {})

    def test_configuration_is_validated(self):
        client = CanaryClient("http://127.0.0.1:9", "k")
        scope = {"deployment": "d", "model": "m", "infrastructure": "i", "harness": "h", "workflow": "w", "tier": "sandbox"}
        for tools in ({}, {"bad name": GovernedTool(run=print)}):
            with self.assertRaises(TypeError):
                GovernedTools(client, scope, "a", tools)
        with self.assertRaises(TypeError):
            GovernedTools(client, {**scope, "tier": "prod"}, "a", {"ok": GovernedTool(run=print)})
        for url in ("ftp://x", "http://u:p@host", "http://host/path"):
            with self.assertRaises(ValueError):
                CanaryClient(url, "k")


class ReceiptAndDelegationTest(CanaryServerTest):
    def test_tools_that_ask_for_it_receive_the_signed_receipt(self):
        scope = self.register({"send_note": False})
        seen = []
        governed = GovernedTools(CanaryClient(self.base_url, "demo-ingest"), scope, "py-agent", {
            "send_note": GovernedTool(run=lambda data, key, receipt=None: seen.append(receipt) or "sent")})
        self.assertEqual(governed.execute("send_note", {"text": "hi"}), "sent")
        self.assertTrue(seen[0].startswith("canary-receipt.v1."))
        keys = json.loads(urllib.request.urlopen(self.base_url + "/api/receipts/keys").read())["keys"]
        self.assertEqual(keys[0]["alg"], "Ed25519")

    def test_delegated_runs_narrow_actions(self):
        scope = self.register({"draft": False, "send": False})
        client = CanaryClient(self.base_url, "demo-ingest")
        for agent in ("planner", "worker"):
            self.api("agents", "operator", {"deployment": scope["deployment"], "agent": agent, "owner": "Support",
                                            "releaseRef": agent + "-1", "allowedActions": ["draft", "send"],
                                            "expectedVersion": 0})
        client.open_run({"id": "py-plan", "deployment": scope["deployment"], "agent": "planner", "version": 1})
        child = client.delegate_run("py-work", "py-plan", scope["deployment"], "worker", 1, ["draft"], max_claims=1)
        self.assertEqual((child["parent_id"], child["max_claims"]), ("py-plan", 1))
        governed = GovernedTools(client, scope, "worker", run_id="py-work", tools={
            "draft": GovernedTool(run=lambda data, key: "drafted"), "send": GovernedTool(run=lambda data, key: "sent")})
        with self.assertRaisesRegex(CanaryBlockedError, "delegated authority"):
            governed.execute("send", {})
        self.assertEqual(governed.execute("draft", {}), "drafted")
        with self.assertRaisesRegex(CanaryBlockedError, "budget exhausted"):
            governed.execute("draft", {})


class TraceparentTest(unittest.TestCase):
    def test_a_valid_traceparent_is_forwarded_and_an_invalid_one_dropped(self):
        import http.server
        import threading

        seen = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                seen.append(self.headers.get("traceparent"))
                self.rfile.read(int(self.headers["Content-Length"]))
                self.send_response(201)
                self.end_headers()
                self.wfile.write(b"{}")

            def log_message(self, *args):
                pass

        server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.shutdown)
        origin = f"http://127.0.0.1:{server.server_port}"
        parent = "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01"
        CanaryClient(origin, "k", traceparent=lambda: parent).report({"id": "x"})
        CanaryClient(origin, "k", traceparent="not-a-traceparent").report({"id": "y"})
        self.assertEqual(seen, [parent, None])
