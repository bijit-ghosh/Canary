/** Lowercase hexadecimal SHA-256 of the exact action bytes. */
export declare function digestAction(bytes: string | Uint8Array): string;

export type Tier = 'sandbox' | 'limited' | 'production';

/** The registered deployment scope an action runs under. */
export interface DeploymentScope {
  deployment: string;
  model: string;
  infrastructure: string;
  harness: string;
  workflow: string;
  tier: Tier;
}

export interface AttemptFields {
  /** Unique attempt ID. Canary refuses a second claim for the same ID. */
  id: string;
  action: string;
  approvalRef?: string;
  runId?: string;
  intent?: string;
}

export type Attempt = DeploymentScope & AttemptFields;

export interface Claim {
  actionDigest: string;
  expiresAt: string;
  /** Signed claim receipt (canary-receipt.v1) that a tool can verify. */
  receipt?: string;
}

export interface DelegateRunRequest {
  id: string;
  parentRunId: string;
  deployment: string;
  agent: string;
  version: number;
  /** A subset of the parent run's effective actions and of the receiving agent's allowlist. */
  delegatedActions: string[];
  /** Claims for this run and its own delegates; also counted against every ancestor's budget. */
  maxClaims?: number;
}

export interface OutcomeEvent extends Attempt {
  actionDigest: string;
  agent: string;
  occurredAt: string;
  outcome: 'succeeded' | 'failed';
}

/** HTTP errors carry the response status. */
export interface CanaryHttpError extends Error {
  status?: number;
}

export interface CanaryClientOptions {
  /** HTTP or HTTPS origin, without a path. */
  baseUrl: string;
  /** Ingest credential, sent as a bearer token. */
  key: string;
  timeoutMs?: number;
  /** W3C traceparent to send, or a function returning the current one, so Canary spans join your trace. */
  traceparent?: string | (() => string | undefined);
}

export interface ResultScreenReport {
  id: string;
  deployment: string;
  action: string;
  verdict: 'flagged' | 'redacted' | 'marked' | 'withheld';
  findings: string[];
  redactions?: number;
}

export interface ContextRead {
  id: string;
  runId: string;
  deployment: string;
  /** A source registered with POST /api/context/sources; an unregistered one counts as untrusted. */
  source: string;
  /** The content read. Only its SHA-256 digest is sent. Give content or digest. */
  content?: string | Uint8Array;
  digest?: string;
  /** Finding kinds from a result screen, if the content was screened. */
  findings?: string[];
  /** For memory: the run that wrote this entry. A tainted writer taints the reader. */
  writtenByRun?: string;
}

export interface ContextReadRecord {
  id: string; runId: string; deployment: string; source: string; digest: string;
  trust: 'trusted' | 'untrusted';
  basis: 'trusted source' | 'untrusted source' | 'unregistered source' | 'screen findings' | 'written by a tainted run';
  writtenByRun: string | null; findings: string[]; readAt: string;
}

export interface ModelAttestation {
  id: string;
  deployment: string;
  /** For open_weights: the digest fingerprintWeights returns for the loaded weights. */
  digest?: string;
  /** For hosted_api: the model ID the provider reported in its response. */
  model?: string;
  /** For hosted_api: the provider's build fingerprint, where its API returns one. */
  providerFingerprint?: string;
}

export interface ModelAttestationRecord {
  id: string; deployment: string; identityVersion: number; observed: string;
  providerFingerprint: string | null; matches: boolean; attestedAt: string;
}

export interface ProbeReadingRequest {
  id: string;
  deployment: string;
  actionDigest: string;
  probe: string;
  probeVersion: number;
  /** From 0 to 1. Canary compares it with the registered threshold. */
  score: number;
  detail?: string;
}

export interface CanaryClient {
  /** Gate, then claim. Resolves only with an unexpired claim for these bytes. */
  admit(attempt: Attempt, actionBytes: string | Uint8Array): Promise<Claim>;
  /** Claim an action already admitted by an earlier gate, such as one told to wait out a cooling-off window. */
  claim(id: string, actionBytes: string | Uint8Array): Promise<Claim>;
  /** Gate and claim in one request. */
  admitAtomic(attempt: Attempt, actionBytes: string | Uint8Array): Promise<Claim>;
  requestApproval(review: Record<string, unknown>): Promise<unknown>;
  approvalStatus(id: string): Promise<unknown>;
  openRun(run: Record<string, unknown>): Promise<unknown>;
  delegateRun(request: DelegateRunRequest): Promise<unknown>;
  /** Report a runtime interpretability probe reading. Needs a client holding the advisor credential. */
  recordProbeReading(reading: ProbeReadingRequest): Promise<unknown>;
  /** Submit one judge's advice for an attempt (advisor credential). */
  advise(advice: AdviceRequest): Promise<unknown>;
  /** Report what a result screen found for an attempt: kinds only, never the result (ingest credential). */
  reportResultScreen(report: ResultScreenReport): Promise<unknown>;
  /** Record that a run read content; only its digest is sent. Needs the ingest credential. */
  recordContextRead(read: ContextRead): Promise<ContextReadRecord>;
  /** Report what model is actually running. Needs the ingest credential. */
  attestModel(attestation: ModelAttestation): Promise<ModelAttestationRecord>;
  closeRun(id: string): Promise<unknown>;
  report(event: OutcomeEvent | Record<string, unknown>): Promise<unknown>;
  submitValidation(evidence: Record<string, unknown>): Promise<unknown>;
  exportEvidence(): Promise<unknown>;
}

export declare function createCanaryClient(options: CanaryClientOptions): CanaryClient;

export interface AdviceRequest {
  id: string;
  deployment: string;
  actionDigest: string;
  assessor: string;
  assessorFamily: string;
  assessorVersion: string;
  risk: 'low' | 'medium' | 'high' | 'critical';
  confidence: number;
  rationale: string;
  evidence?: string;
}
