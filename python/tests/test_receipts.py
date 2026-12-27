"""Verify real receipts issued by a running Canary service, from Python, at the tool."""

import importlib.util
import unittest

from canary_assurance import CanaryClient

from canary_server import CanaryServerTest

has_crypto = importlib.util.find_spec("cryptography") is not None


@unittest.skipUnless(has_crypto, "install canary-assurance[receipts] to verify receipts")
class ReceiptTest(CanaryServerTest):
    def test_python_tool_accepts_only_admitted_bytes_once(self):
        from canary_assurance.receipts import (ReceiptError, check_request_receipt, create_receipt_verifier,
                                               fetch_receipt_keys, receipt_key_id)

        scope = self.register({"refund": False})
        keys = fetch_receipt_keys(self.base_url)
        self.assertTrue(keys)
        self.assertEqual(receipt_key_id(keys[0]["publicKey"]), keys[0]["kid"])
        verify = create_receipt_verifier(keys, deployment=scope["deployment"], actions=["refund"])
        client = CanaryClient(self.base_url, "demo-ingest")
        body = b'{"order":"A-1","amount":20}'
        claim = client.admit_atomic({**scope, "id": "py-receipt-1", "action": "refund"}, body)

        # A request with other bytes is refused, and so is a request without a receipt.
        self.assertEqual(check_request_receipt(verify, {"Canary-Receipt": claim["receipt"]}, body + b" ")["status"], 403)
        self.assertEqual(check_request_receipt(verify, {}, body)["status"], 401)
        accepted = check_request_receipt(verify, {"canary-receipt": claim["receipt"]}, body)
        self.assertTrue(accepted["ok"])
        self.assertEqual(accepted["receipt"]["id"], "py-receipt-1")
        # Single use: the same receipt is refused the second time.
        with self.assertRaisesRegex(ReceiptError, "already used"):
            verify(claim["receipt"], body)

        # Scope: another deployment or action is refused.
        other = create_receipt_verifier(keys, deployment="elsewhere")
        claim2 = client.admit_atomic({**scope, "id": "py-receipt-2", "action": "refund"}, body)
        with self.assertRaisesRegex(ReceiptError, "another deployment"):
            other(claim2["receipt"], body)
        with self.assertRaisesRegex(ReceiptError, "another action"):
            create_receipt_verifier(keys, actions="pay")(claim2["receipt"], body)

        # Tampering, expiry and unknown keys.
        head, payload, signature = claim2["receipt"].rsplit(".", 2)
        forged = head + "." + payload + "." + ("A" if signature[0] != "A" else "B") + signature[1:]
        with self.assertRaisesRegex(ReceiptError, "signature"):
            create_receipt_verifier(keys)(forged, body)
        with self.assertRaisesRegex(ReceiptError, "expired"):
            create_receipt_verifier(keys, now=lambda: 4102444800000)(claim2["receipt"], body)
        with self.assertRaisesRegex(ReceiptError, "malformed"):
            verify("canary-receipt.v1.not-a-receipt", body)
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        stranger = Ed25519PrivateKey.generate().public_key()
        with self.assertRaisesRegex(ReceiptError, "unknown key"):
            create_receipt_verifier([{"publicKey": stranger}])(claim2["receipt"], body)
        with self.assertRaises(TypeError):
            create_receipt_verifier([{"kid": "0" * 16, "publicKey": keys[0]["publicKey"]}])


    def test_shared_store_makes_a_receipt_single_use_across_instances(self):
        import os
        import shutil
        import sqlite3
        import tempfile
        import time
        from canary_assurance.receipts import ReceiptError, SharedReplayStore, create_receipt_verifier, fetch_receipt_keys

        scope = self.register({"refund": False})
        keys = fetch_receipt_keys(self.base_url)
        body = b'{"order":"B-2"}'
        claim = CanaryClient(self.base_url, "demo-ingest").admit_atomic({**scope, "id": "py-shared-1", "action": "refund"}, body)
        directory = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, directory, ignore_errors=True)
        path = os.path.join(directory, "replay.db")
        setup = sqlite3.connect(path)
        setup.execute("CREATE TABLE used (key TEXT PRIMARY KEY, expires_at REAL NOT NULL)")
        setup.commit()
        setup.close()

        def instance():
            db = sqlite3.connect(path, isolation_level=None, timeout=2)
            self.addCleanup(db.close)
            def set_if_absent(key, ttl_ms):
                db.execute("DELETE FROM used WHERE expires_at <= ?", (time.time() * 1000,))
                return db.execute("INSERT OR IGNORE INTO used VALUES (?, ?)", (key, time.time() * 1000 + ttl_ms)).rowcount == 1
            return SharedReplayStore(set_if_absent)

        first = create_receipt_verifier(keys, replay_store=instance())
        second = create_receipt_verifier(keys, replay_store=instance())
        self.assertEqual(first(claim["receipt"], body)["id"], "py-shared-1")
        with self.assertRaisesRegex(ReceiptError, "already used"):
            second(claim["receipt"], body)
        with self.assertRaises(TypeError):
            SharedReplayStore(None)


    def test_canary_redeems_each_receipt_once_across_instances(self):
        from canary_assurance.receipts import CanaryReplayStore, ReceiptError, create_receipt_verifier, fetch_receipt_keys

        scope = self.register({"refund": False})
        keys = fetch_receipt_keys(self.base_url)
        body = b'{"order":"C-3"}'
        claim = CanaryClient(self.base_url, "demo-ingest").admit_atomic({**scope, "id": "py-redeem-1", "action": "refund"}, body)
        first = create_receipt_verifier(keys, replay_store=CanaryReplayStore(self.base_url, "demo-ingest"))
        second = create_receipt_verifier(keys, replay_store=CanaryReplayStore(self.base_url, "demo-ingest"))
        self.assertEqual(first(claim["receipt"], body)["id"], "py-redeem-1")
        with self.assertRaisesRegex(ReceiptError, "already used"):
            second(claim["receipt"], body)
        offline = create_receipt_verifier(keys, replay_store=CanaryReplayStore("http://127.0.0.1:9", "k", timeout=0.5))
        fresh = CanaryClient(self.base_url, "demo-ingest").admit_atomic({**scope, "id": "py-redeem-2", "action": "refund"}, body)
        with self.assertRaisesRegex(ReceiptError, "could not be reached"):
            offline(fresh["receipt"], body)
        with self.assertRaises(TypeError):
            CanaryReplayStore("", "k")


if __name__ == "__main__":
    unittest.main()
