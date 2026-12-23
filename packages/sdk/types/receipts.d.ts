import type { KeyObject } from 'node:crypto';

export interface ReceiptPayload {
  v: 1;
  kid: string;
  id: string;
  deployment: string;
  action: string;
  /** SHA-256 hex of the exact admitted action bytes. */
  digest: string;
  iat: string;
  exp: string;
}

export interface PublishedReceiptKey {
  kid?: string;
  alg?: 'Ed25519';
  /** SPKI PEM, a JWK object or a KeyObject. */
  publicKey: string | KeyObject | Record<string, unknown>;
}

export declare class ReceiptError extends Error {
  name: 'ReceiptError';
}

export interface ReplayStore {
  /** Atomically record an ID; return false if it was already used. */
  use(id: string, expiresAtMs: number, nowMs: number): boolean;
}

/** A replay store shared by every instance of a tool. Its verifier is async. */
export interface SharedReplayStore {
  async: true;
  use(id: string, expiresAtMs: number, nowMs: number, receipt?: string): Promise<boolean>;
}

export interface ReceiptVerifierOptions {
  keys: PublishedReceiptKey[];
  deployment?: string;
  actions?: string | string[];
  replayStore?: ReplayStore;
  clockSkewMs?: number;
  now?: () => number;
}

/** Verify a receipt against the exact body bytes. Throws ReceiptError when the call must be refused. */
export type ReceiptVerifier = (receipt: string, body: string | Uint8Array) => ReceiptPayload;

/** A verifier backed by a shared replay store: resolves to the payload or rejects with ReceiptError. */
export type AsyncReceiptVerifier = ((receipt: string, body: string | Uint8Array) => Promise<ReceiptPayload>) & { async: true };

export declare function createReceiptVerifier(options: Omit<ReceiptVerifierOptions, 'replayStore'> & { replayStore: SharedReplayStore }): AsyncReceiptVerifier;
export declare function createReceiptVerifier(options: ReceiptVerifierOptions): ReceiptVerifier;
/** Redeem each receipt at Canary (POST /api/receipts/redeem), shared by every tool instance and journaled. */
export declare function createCanaryReplayStore(options: {
  baseUrl: string;
  /** An ingest key, scoped to the tool's deployment where possible. */
  key: string;
  timeoutMs?: number;
  fetchImpl?: typeof fetch;
}): SharedReplayStore;
/** setIfAbsent must atomically store the key with the TTL and resolve true, or resolve false if it exists. */
export declare function createSharedReplayStore(options: {
  setIfAbsent(key: string, ttlMs: number): Promise<boolean>;
  prefix?: string;
}): SharedReplayStore;
export declare function createMemoryReplayStore(options?: { maxEntries?: number }): ReplayStore;
export declare function fetchReceiptKeys(baseUrl: string, options?: { timeoutMs?: number }): Promise<PublishedReceiptKey[]>;
export declare function checkRequestReceipt(verify: AsyncReceiptVerifier,
  headers: Record<string, string | string[] | undefined> | { get(name: string): string | null }, body: string | Uint8Array):
  Promise<{ ok: true; receipt: ReceiptPayload } | { ok: false; status: 401 | 403; reason: string }>;
export declare function checkRequestReceipt(verify: ReceiptVerifier,
  headers: Record<string, string | string[] | undefined> | { get(name: string): string | null }, body: string | Uint8Array):
  { ok: true; receipt: ReceiptPayload } | { ok: false; status: 401 | 403; reason: string };
export declare function decodeReceipt(receipt: string): { payload: ReceiptPayload; signed: string; signature: Uint8Array };
export declare function receiptKeyId(publicKey: string | KeyObject): string;
export declare function signReceipt(payload: ReceiptPayload, privateKey: string | KeyObject): string;
