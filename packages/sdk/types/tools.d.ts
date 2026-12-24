import type { CanaryClient, DeploymentScope, OutcomeEvent } from './client.js';
import type { ProbeHook } from './runtime.js';

/** Canary refused the action, or could not be reached, before anything ran. */
export declare class CanaryBlockedError extends Error {
  name: 'CanaryBlockedError';
  tool: string;
  status?: number;
}

export interface ToolContext {
  /** The Canary attempt ID. Pass it downstream as the idempotency key. */
  idempotencyKey: string;
  action: string;
  /** Signed claim receipt to forward to a receipt-verifying tool. */
  receipt?: string;
}

export interface GovernedToolDefinition<Input = any, Result = unknown> {
  description?: string;
  /**
   * Passed to the framework unchanged: a JSON schema or Zod object for OpenAI Agents and
   * LangChain, a Zod raw shape for the Claude Agent SDK.
   */
  inputSchema?: unknown;
  /** OpenAI Agents strict mode. Defaults to false. */
  strict?: boolean;
  /** The trusted implementation. It receives input parsed from the admitted bytes. */
  run(input: Input, context: ToolContext): Result | Promise<Result>;
}

type PerCall = string | undefined | ((tool: string, input: unknown) => string | undefined);

export interface GovernedToolsOptions<Tools extends Record<string, GovernedToolDefinition>> {
  client: Pick<CanaryClient, 'admit'> & Partial<Pick<CanaryClient, 'report'>>;
  scope: DeploymentScope;
  agent: string;
  tools: Tools;
  approvalRef?: PerCall;
  runId?: PerCall;
  intent?: PerCall;
  /** Defaults to a random UUID per call. */
  attemptId?(tool: string, input: unknown): string;
  deliverOutcome?(event: OutcomeEvent): unknown;
  beforeDispatch?(event: Omit<OutcomeEvent, 'outcome'>): unknown;
  /** Review before admission, for example a judge swarm's review(). A failing hook blocks the action. */
  beforeAdmission?(context: import('./runtime.js').AdmissionContext): unknown;
  /** Runtime interpretability probes, read and reported before admission. */
  probes?: ProbeHook;
  maxActionBytes?: number;
  /** Screen each result before it is returned: true for the defaults, options, or a screen. */
  screen?: boolean | import('./result-screen.js').ResultScreenOptions | import('./result-screen.js').ResultScreen;
  /** Where findings go. Defaults to the client's reportResultScreen when it has one. */
  reportScreen?(finding: import('./client.js').ResultScreenReport): unknown;
  /** Called when a finding cannot be reported. The agent still gets only the screened value. */
  onScreenReportError?(error: unknown, context: { id: string; action: string; verdict: string }): unknown;
}

export interface ExecuteOptions {
  id?: string;
  approvalRef?: string;
  runId?: string;
  intent?: string;
}

export interface ListedTool {
  name: string;
  description: string;
  inputSchema: unknown;
  strict?: boolean;
}

export interface GovernedTools<Tools extends Record<string, GovernedToolDefinition>> {
  /**
   * Admit and run one tool call. Throws CanaryBlockedError when nothing ran, the tool's own
   * error when it failed, and OutcomeDeliveryError when it ran but its outcome was not recorded.
   */
  execute<Name extends keyof Tools & string>(name: Name, input: Parameters<Tools[Name]['run']>[0],
    options?: ExecuteOptions): Promise<Awaited<ReturnType<Tools[Name]['run']>>>;
  list(): ListedTool[];
}

export declare function createGovernedTools<Tools extends Record<string, GovernedToolDefinition>>(
  options: GovernedToolsOptions<Tools>): GovernedTools<Tools>;

export declare function blockedMessage(error: CanaryBlockedError): string;
