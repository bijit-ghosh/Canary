import type { AdmissionContext } from './runtime.js';
import type { CanaryClient } from './client.js';

export type RiskLevel = 'low' | 'medium' | 'high' | 'critical';
export declare const riskLevels: readonly RiskLevel[];

export interface Assessment {
  risk: RiskLevel;
  confidence: number;
  rationale: string;
  evidence?: string;
}

export interface JudgeRequest {
  id: string;
  action: string;
  /** The action input parsed from its canonical bytes. */
  input: unknown;
  context: { task?: string; session?: string; [key: string]: unknown };
  /** Earlier actions of the same session, oldest first, without resubmissions of these bytes. */
  history: readonly HistoryEntry[];
}

export interface HistoryEntry {
  id: string;
  action: string;
  input: unknown;
  actionDigest: string;
  at: number;
  /** The highest risk any judge gave it, or null if no judge answered. */
  risk: RiskLevel | null;
}

export interface SessionHistory {
  get(session: string): readonly HistoryEntry[];
  add(session: string, entry: HistoryEntry): void;
}
export declare function createSessionHistory(options?: { maxEntries?: number; maxSessions?: number }): SessionHistory;

export interface Judge {
  name: string;
  family: string;
  version: string;
  assess(request: JudgeRequest): Assessment | Promise<Assessment>;
}

export interface JudgeResult extends Partial<Assessment> {
  judge: string;
  family: string;
  ok: boolean;
  ms: number;
  error?: string;
}

export interface JudgeSwarmOptions {
  /** A Canary client with the advisor credential. */
  client: Pick<CanaryClient, 'advise'>;
  deployment: string;
  judges: Judge[];
  timeoutMs?: number;
  onResult?(result: { id: string; action: string; results: JudgeResult[] }): void;
  /** Where earlier actions of each session are kept. Default: an in-memory store for this swarm. */
  history?: SessionHistory;
}

export interface JudgeSwarm {
  review(context: AdmissionContext & { context?: JudgeRequest['context'] }): Promise<JudgeResult[]>;
  judges: { name: string; family: string; version: string }[];
}

export declare function createJudgeSwarm(options: JudgeSwarmOptions): JudgeSwarm;
export declare function staticRulesJudge(options?: { name?: string; version?: string }): Judge;

export interface CapabilityLimits {
  allowedHosts?: string[];
  allowedPaths?: string[];
  allowedRecipientDomains?: string[];
  maxRecipients?: number;
  maxAmount?: number;
  reviewAmount?: number;
  allowedPayees?: string[];
  allowedCommands?: string[];
  readOnly?: boolean;
  /** Tables holding personal data: a read with no WHERE, no small LIMIT and no count is a bulk export. */
  bulkReadTables?: string[];
}
export declare function taskJudge(options?: { name?: string; version?: string }): Judge;
export declare function historyJudge(options?: { manifest?: Record<string, CapabilityLimits>; name?: string; version?: string; maxSends?: number }): Judge;
export declare function capabilityJudge(options: { manifest: Record<string, CapabilityLimits>; name?: string; version?: string }): Judge;

export interface ClaudeJudgeOptions {
  /** An Anthropic client: new Anthropic() from @anthropic-ai/sdk. */
  anthropic: { messages: { create(body: unknown): Promise<any> }; beta?: { messages?: { create(body: unknown): Promise<any> } } };
  model?: string;
  focus?: string;
  effort?: 'low' | 'medium' | 'high' | 'xhigh' | 'max';
  name?: string;
  /** Use server-side refusal fallbacks. Default true. */
  fallbacks?: boolean;
}
export declare function claudeJudge(options: ClaudeJudgeOptions): Judge;
