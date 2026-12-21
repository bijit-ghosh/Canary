"""Canonical JSON for action bytes, byte-for-byte identical to the JavaScript SDK.

Object keys are sorted by Unicode code point, there is no whitespace, and numbers use the
ECMAScript form. Values JSON cannot represent exactly (non-finite or unsafe numbers, lone
surrogates, unsupported types, cycles) raise TypeError instead of being changed.
"""

from __future__ import annotations

import json
import math
from decimal import Decimal
from typing import Any

MAX_SAFE_INTEGER = 2**53 - 1


def _string(value: str) -> str:
    if any(0xD800 <= ord(char) <= 0xDFFF for char in value):
        raise TypeError("Action input contains a lone surrogate, which has no exact UTF-8 form.")
    return json.dumps(value, ensure_ascii=False)


def _number(value: float) -> str:
    if not math.isfinite(value):
        raise TypeError("Action input contains a non-finite number.")
    if value == int(value):
        if abs(value) > MAX_SAFE_INTEGER:
            raise TypeError("Action input contains an integer outside the exactly representable range.")
        return str(int(value))
    # repr gives the shortest round-tripping digits, as ECMAScript does; only the layout differs.
    sign, digits, exponent = Decimal(repr(value)).normalize().as_tuple()
    text = "".join(map(str, digits))
    k = len(text)
    n = exponent + k
    prefix = "-" if sign else ""
    if k <= n <= 21:
        body = text + "0" * (n - k)
    elif 0 < n <= 21:
        body = text[:n] + "." + text[n:]
    elif -6 < n <= 0:
        body = "0." + "0" * (-n) + text
    else:
        e = n - 1
        body = text[0] + ("." + text[1:] if k > 1 else "") + "e" + ("+" if e >= 0 else "-") + str(abs(e))
    return prefix + body


def _encode(value: Any, seen: set[int]) -> str:
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, str):
        return _string(value)
    if isinstance(value, int):
        if abs(value) > MAX_SAFE_INTEGER:
            raise TypeError("Action input contains an integer outside the exactly representable range.")
        return str(value)
    if isinstance(value, float):
        return _number(value)
    if isinstance(value, (list, tuple, dict)):
        if id(value) in seen:
            raise TypeError("Action input contains a cycle.")
        seen.add(id(value))
        try:
            if isinstance(value, dict):
                if not all(isinstance(key, str) for key in value):
                    raise TypeError("Action input object keys must be strings.")
                return "{" + ",".join(_string(key) + ":" + _encode(value[key], seen) for key in sorted(value)) + "}"
            return "[" + ",".join(_encode(item, seen) for item in value) + "]"
        finally:
            seen.discard(id(value))
    raise TypeError(f"Action input contains a {type(value).__name__}, which is not JSON.")


def canonical_json(value: Any) -> str:
    """Serialize a JSON value to its canonical string form."""
    return _encode(value, set())
