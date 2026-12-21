// Deterministic JSON for action bytes. Approval, admission and execution must digest the same
// bytes, so every adapter (and the Python SDK) serializes tool input with these rules:
// object keys sorted by Unicode code point, no whitespace, numbers in ECMAScript form, and
// values that JSON cannot represent exactly (non-finite or unsafe numbers, lone surrogates,
// undefined, functions, bigints, symbols, cycles) rejected instead of silently changed.

// With the u flag a well-formed pair is one code point, so this matches lone surrogates only.
const loneSurrogate = /\p{Surrogate}/u;

function compareCodePoints(a, b) {
  const left = [...a];
  const right = [...b];
  for (let index = 0; index < Math.min(left.length, right.length); index++) {
    const difference = left[index].codePointAt(0) - right[index].codePointAt(0);
    if (difference) return difference;
  }
  return left.length - right.length;
}

function encodeString(value) {
  if (loneSurrogate.test(value)) {
    throw new TypeError('Action input contains a lone surrogate, which has no exact UTF-8 form.');
  }
  return JSON.stringify(value);
}

function encode(value, seen) {
  if (value === null || value === true || value === false) return String(value);
  if (typeof value === 'string') return encodeString(value);
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) throw new TypeError('Action input contains a non-finite number.');
    if (Number.isInteger(value) && !Number.isSafeInteger(value)) {
      throw new TypeError('Action input contains an integer outside the exactly representable range.');
    }
    return JSON.stringify(value);
  }
  if (typeof value !== 'object') throw new TypeError('Action input contains a ' + typeof value + ', which is not JSON.');
  if (seen.has(value)) throw new TypeError('Action input contains a cycle.');
  seen.add(value);
  try {
    if (Array.isArray(value)) return '[' + value.map(item => encode(item, seen)).join(',') + ']';
    const prototype = Object.getPrototypeOf(value);
    if (prototype !== Object.prototype && prototype !== null) {
      throw new TypeError('Action input must contain plain objects and arrays only.');
    }
    const keys = Object.keys(value).sort(compareCodePoints);
    return '{' + keys.map(key => {
      if (value[key] === undefined) throw new TypeError('Action input contains undefined at ' + JSON.stringify(key) + '.');
      return encodeString(key) + ':' + encode(value[key], seen);
    }).join(',') + '}';
  } finally {
    seen.delete(value);
  }
}

/** Serialize a JSON value to its canonical string form. */
export function canonicalJson(value) {
  return encode(value, new Set());
}
