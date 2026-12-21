import type { GovernedToolList, OnBlocked } from './shared.js';
export type { OnBlocked } from './shared.js';

/** Pass `tool` from '@openai/agents'. Returns one function tool per governed tool. */
export declare function openaiAgentsTools<T>(governed: GovernedToolList,
  options: { tool: (options: any) => T; onBlocked?: OnBlocked }): T[];
