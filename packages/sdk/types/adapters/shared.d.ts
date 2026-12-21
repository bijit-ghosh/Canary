import type { CanaryBlockedError } from '../tools.js';

/** 'message' (default) returns a text result to the model; 'throw' rethrows; a function maps the error. */
export type OnBlocked = 'message' | 'throw' | ((error: CanaryBlockedError) => unknown);

export interface GovernedToolList {
  execute(name: string, input: any, options?: object): Promise<unknown>;
  list(): Array<{ name: string; description: string; inputSchema: unknown; strict?: boolean }>;
}
