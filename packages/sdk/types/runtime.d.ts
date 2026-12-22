import type { AttemptFields, CanaryClient, DeploymentScope, OutcomeEvent } from './client.js';

/** The action was attempted but its outcome was not recorded. Retry delivery of `outcome` only. */
export declare class OutcomeDeliveryError extends Error {
  name: 'OutcomeDeliveryError';
  outcome: OutcomeEvent;
  executionError?: unknown;
}

export interface DispatchRequest {
  action: string;
  /** The exact admitted bytes. */
  actionBytes: Buffer;
  /** The attempt ID, to pass downstream as an idempotency key. */
  idempotencyKey: string;
  /** Signed claim receipt to forward to the tool, when Canary issued one. */
  receipt?: string;
}

export interface GovernedRuntimeOptions<Result = unknown> {
  client: Pick<CanaryClient, 'admit'> & Partial<Pick<CanaryClient, 'report'>>;
  scope: DeploymentScope;
  agent: string;
  allowedActions: string[];
  dispatch(request: DispatchRequest): Result | Promise<Result>;
  deliverOutcome?(event: OutcomeEvent): unknown;
  /** Persist the intent before the side effect, so a crash leaves a record to reconcile. */
  beforeDispatch?(event: Omit<OutcomeEvent, 'outcome'>): unknown;
  /** Review before admission, for example a judge swarm's review(). A failing hook blocks the action. */
  beforeAdmission?(context: AdmissionContext): unknown;
  /** Runtime interpretability probes, read and reported before admission. A failing hook blocks the action. */
  probes?: ProbeHook;
  maxActionBytes?: number;
}

export interface AdmissionContext {
  id: string;
  action: string;
  actionBytes: Buffer;
  actionDigest: string;
  deployment: string;
  runId?: string;
  intent?: string;
}

export interface ProbeContext {
  id: string;
  action: string;
  actionBytes: Buffer;
  actionDigest: string;
  deployment: string;
  runId?: string;
}

export interface ProbeReading {
  probe: string;
  /** The registered probe version that produced the score. */
  version: number;
  score: number;
  detail?: string;
}

export interface ProbeHook {
  /** A client holding the advisor credential, separate from the ingest client. */
  client: Pick<CanaryClient, 'recordProbeReading'>;
  read(context: ProbeContext): ProbeReading[] | Promise<ProbeReading[]>;
}

export interface ExecuteRequest extends AttemptFields {
  actionBytes: string | Uint8Array;
}

export interface GovernedRuntime<Result = unknown> {
  execute(request: ExecuteRequest): Promise<Result>;
}

export declare function createGovernedRuntime<Result = unknown>(options: GovernedRuntimeOptions<Result>): GovernedRuntime<Result>;
