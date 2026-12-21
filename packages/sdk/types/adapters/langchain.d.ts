import type { GovernedToolList, OnBlocked } from './shared.js';
export type { OnBlocked } from './shared.js';

/** Pass `tool` from '@langchain/core/tools'. The tools work in LangGraph agents and ToolNode. */
export declare function langchainTools<T>(governed: GovernedToolList,
  options: { tool: (func: (input: any) => unknown, fields: any) => T; onBlocked?: OnBlocked }): T[];
