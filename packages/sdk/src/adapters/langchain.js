import { checkFactory, runGoverned } from './shared.js';

/**
 * Build LangChain tools (usable in LangGraph's ToolNode and createReactAgent) from a governed toolset.
 *
 *   import { tool } from '@langchain/core/tools';
 *   const tools = langchainTools(governed, { tool });
 */
export function langchainTools(governed, { tool, onBlocked } = {}) {
  checkFactory(tool, 'tool');
  return governed.list().map(({ name, description, inputSchema }) => tool(
    input => runGoverned(governed, name, input, {}, onBlocked),
    { name, description, schema: inputSchema ?? { type: 'object', properties: {} } }));
}
