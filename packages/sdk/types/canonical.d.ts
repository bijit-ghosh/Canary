export type JsonValue = null | boolean | number | string | JsonValue[] | { [key: string]: JsonValue };

/**
 * Canonical JSON: keys sorted by code point, no whitespace, ECMAScript number form. Throws for
 * values JSON cannot represent exactly. The Python SDK produces the same bytes.
 */
export declare function canonicalJson(value: unknown): string;
