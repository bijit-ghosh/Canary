import type { CanaryClient, DeploymentScope, OutcomeEvent } from '../client.js';
import type { GovernedToolList, OnBlocked } from './shared.js';
export type { OnBlocked } from './shared.js';

/** Pass `tool` from '@anthropic-ai/claude-agent-sdk'; serve the result with createSdkMcpServer. */
export declare function claudeAgentTools<T>(governed: GovernedToolList,
  options: { tool: (name: string, description: string, inputSchema: any, handler: (args: any, extra: unknown) => Promise<any>) => T;
    onBlocked?: OnBlocked }): T[];

type HookCallback = (input: any, toolUseID: string | undefined, options: { signal: AbortSignal }) => Promise<Record<string, unknown>>;

export interface ClaudeAgentHooks {
  PreToolUse: Array<{ hooks: HookCallback[] }>;
  PostToolUse: Array<{ hooks: HookCallback[] }>;
  PostToolUseFailure: Array<{ hooks: HookCallback[] }>;
}

export interface ClaudeAgentHooksOptions {
  client: Pick<CanaryClient, 'admit' | 'report'>;
  scope: DeploymentScope;
  agent: string;
  /** Canary action name for each SDK tool, such as { Bash: 'run-shell' }. */
  actions: Record<string, string> | ((toolName: string, toolInput: unknown) => string | undefined);
  /** What to do with a tool that has no mapped action. Defaults to 'deny'. */
  unmapped?: 'deny' | 'allow';
  /** Return an explicit allow on admission, so no permission prompt delays the claimed call. */
  allowOnAdmit?: boolean;
  approvalRef?: string | ((toolName: string, toolInput: unknown) => string | undefined);
  runId?: string | ((toolName: string, toolInput: unknown) => string | undefined);
  onOutcomeError?(error: unknown, event: OutcomeEvent): void;
}

/**
 * Admission hooks for the SDK's own tools. The SDK process still holds the capability, so this is
 * an admission check, not an exclusive execution boundary.
 */
export declare function claudeAgentHooks(options: ClaudeAgentHooksOptions): ClaudeAgentHooks;
