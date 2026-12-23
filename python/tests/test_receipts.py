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


if __name__ == "__main__":
    unittest.main()
