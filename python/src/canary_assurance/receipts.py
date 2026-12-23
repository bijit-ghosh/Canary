"""Verify Canary claim receipts at the tool, so the tool itself refuses calls that did not come through Canary.

A receipt is ``canary-receipt.v1.<base64url payload JSON>.<base64url Ed25519 signature>``. The signature covers
the ASCII bytes ``canary-receipt.v1.`` followed by the payload part. The payload names the key (``kid``), the
attempt (``id``), deployment, action, the SHA-256 digest of the exact action bytes (``digest``), and the claim's
issue and expiry times (``iat``, ``exp``).

A tool that checks the signature, the body digest, the expiry and single use accepts only admitted calls,
whatever network path a request took. This module needs the ``cryptography`` package:
``pip install "canary-assurance[receipts]"``.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import OrderedDict
from datetime import datetime
from typing import Any, Callable, Iterable, Mapping

PREFIX = "canary-receipt.v1."
_part = re.compile(r"^[A-Za-z0-9_-]+$")
_digest = re.compile(r"^[a-f0-9]{64}$")
_fields = ("kid", "id", "deployment", "action", "digest", "iat", "exp")


class ReceiptError(Exception):
    """The receipt is missing, malformed, forged, expired, replayed or for other bytes. Answer 403."""


def _crypto():
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError as error:  # pragma: no cover - exercised only without the extra
        raise ImportError('Receipt verification needs cryptography: pip install "canary-assurance[receipts]"') from error
    return InvalidSignature, serialization, Ed25519PublicKey


def _b64url(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _instant(value: str) -> float:
    return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp() * 1000


def _public_key(key: Any):
    _, serialization, Ed25519PublicKey = _crypto()
    if isinstance(key, Ed25519PublicKey):
        return key
    if isinstance(key, Mapping):
        if key.get("kty") != "OKP" or key.get("crv") != "Ed25519" or not isinstance(key.get("x"), str):
            raise TypeError("Canary receipt keys are Ed25519.")
        return Ed25519PublicKey.from_public_bytes(_b64url(key["x"]))
    if isinstance(key, (str, bytes)):
        loaded = serialization.load_pem_public_key(key.encode() if isinstance(key, str) else key)
        if not isinstance(loaded, Ed25519PublicKey):
            raise TypeError("Canary receipt keys are Ed25519.")
        return loaded
    raise TypeError("A receipt public key must be a PEM string, a JWK mapping or an Ed25519PublicKey.")


def receipt_key_id(public_key: Any) -> str:
    """Key ID: the first 16 hex characters of the SHA-256 of the raw 32-byte Ed25519 public key."""
    _, serialization, _ = _crypto()
    raw = _public_key(public_key).public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return hashlib.sha256(raw).hexdigest()[:16]


def decode_receipt(receipt: str) -> tuple[dict, bytes, bytes]:
    """Decode without verifying. Never trust the result without a verifier."""
    malformed = ReceiptError("Missing or malformed Canary receipt.")
    if not isinstance(receipt, str) or len(receipt) > 2048 or not receipt.startswith(PREFIX):
        raise malformed
    parts = receipt[len(PREFIX):].split(".")
    if len(parts) != 2 or not all(_part.match(part) for part in parts):
        raise malformed
    try:
        payload = json.loads(_b64url(parts[0]).decode("utf-8"))
        signature = _b64url(parts[1])
    except (ValueError, binascii.Error, UnicodeDecodeError):
        raise malformed from None
    def text(key: str) -> bool:
        value = payload.get(key) if isinstance(payload, dict) else None
        return isinstance(value, str) and 0 < len(value) <= 200
    if not isinstance(payload, dict) or payload.get("v") != 1 or not all(text(key) for key in _fields) \
            or not _digest.match(payload["digest"]):
        raise malformed
    try:
        _instant(payload["iat"])
        _instant(payload["exp"])
    except ValueError:
        raise malformed from None
    return payload, (PREFIX + parts[0]).encode("ascii"), signature


class MemoryReplayStore:
    """Remembers receipt IDs until they expire, so each receipt is accepted once per verifier. Thread-safe."""

    def __init__(self, max_entries: int = 100_000) -> None:
        self._seen: OrderedDict[str, float] = OrderedDict()
        self._max = max_entries
        self._lock = threading.Lock()

    def use(self, receipt_id: str, expires_at_ms: float, now_ms: float) -> bool:
        """Record an ID; return False when it was already used."""
        with self._lock:
            while self._seen:
                key, expiry = next(iter(self._seen.items()))
                if expiry > now_ms:
                    break
                del self._seen[key]
            if receipt_id in self._seen:
                return False
            # Never forget an unexpired ID to make room: that would let it be replayed.
            if len(self._seen) >= self._max:
                raise ReceiptError("Receipt replay store is full; retry shortly.")
            self._seen[receipt_id] = expires_at_ms
            return True


class SharedReplayStore:
    """A replay store shared by every instance of a tool, so a receipt is accepted once across all of them.

    ``set_if_absent(key, ttl_ms)`` must atomically store the key with that time to live and return True, or
    return False if the key exists. With redis-py: ``lambda key, ttl: bool(r.set(key, "1", nx=True, px=ttl))``.
    """

    def __init__(self, set_if_absent: Callable[[str, int], bool], prefix: str = "canary-receipt:") -> None:
        if not callable(set_if_absent):
            raise TypeError("set_if_absent(key, ttl_ms) is required.")
        self._set = set_if_absent
        self._prefix = prefix

    def use(self, receipt_id: str, expires_at_ms: float, now_ms: float) -> bool:
        stored = self._set(self._prefix + receipt_id, max(1, int(expires_at_ms - now_ms + 0.999)))
        if not isinstance(stored, bool):
            raise TypeError("set_if_absent must return True or False.")
        return stored


class CanaryReplayStore:
    """Redeems each accepted receipt at Canary (``POST /api/receipts/redeem``).

    Canary records the receipt once across every instance of every tool and journals the redemption, so no
    store of your own is needed. If Canary cannot be reached, the receipt is refused.
    """

    wants_receipt = True

    def __init__(self, base_url: str, key: str, timeout: float = 3.0) -> None:
        if not base_url or not key:
            raise TypeError("base_url and an ingest key are required.")
        self._url = base_url.rstrip("/") + "/api/receipts/redeem"
        self._key = key
        self._timeout = timeout

    def use(self, receipt_id: str, expires_at_ms: float, now_ms: float, receipt: str | None = None) -> bool:
        if receipt is None:
            raise TypeError("CanaryReplayStore needs the receipt itself.")
        request = urllib.request.Request(self._url, method="POST", data=json.dumps({"receipt": receipt}).encode(),
                                         headers={"Authorization": "Bearer " + self._key,
                                                  "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(request, timeout=self._timeout) as response:
                return response.status == 200
        except urllib.error.HTTPError as error:
            if error.code == 409:
                return False
            raise ReceiptError("Canary refused to redeem the receipt (%d)." % error.code) from None
        except (urllib.error.URLError, OSError):
            raise ReceiptError("Canary could not be reached to redeem the receipt.") from None


def create_receipt_verifier(keys: Iterable[Mapping[str, Any]], *, deployment: str | None = None,
                            actions: str | Iterable[str] | None = None, replay_store: Any = None,
                            clock_skew_ms: int = 2_000,
                            now: Callable[[], float] = lambda: time.time() * 1000) -> Callable[[str, bytes | str], dict]:
    """Build a verifier for one tool from the published receipt keys (``GET /api/receipts/keys``).

    The returned function takes the receipt and the exact request body bytes, and returns the verified payload
    or raises ReceiptError. The replay store is per process; pass a shared one whose ``use(id, expires_at_ms,
    now_ms)`` records an ID atomically when several tool processes serve one endpoint.
    """
    InvalidSignature, _, _ = _crypto()
    by_id = {}
    for key in keys:
        public_key = _public_key(key["publicKey"])
        kid = receipt_key_id(public_key)
        if key.get("kid") is not None and key["kid"] != kid:
            raise TypeError("A receipt key ID does not match its public key.")
        by_id[kid] = public_key
    if not by_id:
        raise TypeError("Provide at least one Canary receipt key.")
    allowed = None if actions is None else ({actions} if isinstance(actions, str) else set(actions))
    store = replay_store if replay_store is not None else MemoryReplayStore()
    if not callable(getattr(store, "use", None)):
        raise TypeError("replay_store needs a use(id, expires_at_ms, now_ms) method.")

    def verify(receipt: str, body: bytes | str) -> dict:
        payload, signed, signature = decode_receipt(receipt)
        public_key = by_id.get(payload["kid"])
        if public_key is None:
            raise ReceiptError("Receipt was signed by an unknown key.")
        try:
            public_key.verify(signature, signed)
        except InvalidSignature:
            raise ReceiptError("Receipt signature is invalid.") from None
        data = body.encode("utf-8") if isinstance(body, str) else body
        if not isinstance(data, (bytes, bytearray, memoryview)):
            raise TypeError("Pass the exact request body bytes.")
        if hashlib.sha256(bytes(data)).hexdigest() != payload["digest"]:
            raise ReceiptError("Request body does not match the admitted action bytes.")
        if deployment is not None and payload["deployment"] != deployment:
            raise ReceiptError("Receipt is for another deployment.")
        if allowed is not None and payload["action"] not in allowed:
            raise ReceiptError("Receipt is for another action.")
        current = now()
        if _instant(payload["iat"]) > current + clock_skew_ms:
            raise ReceiptError("Receipt is not valid yet.")
        expires = _instant(payload["exp"])
        if expires + clock_skew_ms <= current:
            raise ReceiptError("Receipt has expired.")
        used = (store.use(payload["id"], expires + clock_skew_ms, current, receipt=receipt)
                if getattr(store, "wants_receipt", False) else store.use(payload["id"], expires + clock_skew_ms, current))
        if not used:
            raise ReceiptError("Receipt was already used.")
        return payload

    return verify


def fetch_receipt_keys(base_url: str, *, timeout: float = 5.0) -> list[dict]:
    """Fetch the published receipt keys from a Canary origin."""
    origin = urllib.parse.urlsplit(base_url)
    if origin.scheme not in ("http", "https") or origin.path not in ("", "/") or origin.query or origin.fragment:
        raise ValueError("base_url must be an HTTP or HTTPS origin.")
    with urllib.request.urlopen(origin.scheme + "://" + origin.netloc + "/api/receipts/keys", timeout=timeout) as response:
        keys = json.load(response).get("keys")
    if not isinstance(keys, list):
        raise ValueError("Canary returned no receipt keys.")
    return keys


def check_request_receipt(verify: Callable[[str, bytes | str], dict], headers: Mapping[str, str] | Any,
                          body: bytes | str) -> dict:
    """Check the Canary-Receipt header of an incoming request against its exact body bytes.

    Returns ``{"ok": True, "receipt": payload}`` or ``{"ok": False, "status": 401 or 403, "reason": ...}``.
    """
    header = None
    if hasattr(headers, "get"):
        header = headers.get("canary-receipt") or headers.get("Canary-Receipt")
    if not header:
        return {"ok": False, "status": 401, "reason": "A Canary receipt is required."}
    try:
        return {"ok": True, "receipt": verify(str(header), body)}
    except ReceiptError as error:
        return {"ok": False, "status": 403, "reason": str(error)}
