import { checkFactory, runGoverned } from './shared.js';

/**
 * Build OpenAI Agents SDK function tools from a governed toolset.
 *
 *   import { tool } from '@openai/agents';
 *   const tools = openaiAgentsTools(governed, { tool });
 *
 * Plain JSON schemas are passed with strict mode off unless the tool sets `strict`. Zod and other
 * Standard Schema objects need strict mode in the OpenAI Agents SDK, so they default to it.
 */
const isSchemaObject = schema => Boolean(schema) && typeof schema === 'object' &&
  ('~standard' in schema || '_def' in schema || '_zod' in schema);

export function openaiAgentsTools(governed, { tool, onBlocked } = {}) {
  checkFactory(tool, 'tool');
  return governed.list().map(({ name, description, inputSchema, strict }) => tool({
    name, description,
    parameters: inputSchema ?? { type: 'object', properties: {}, additionalProperties: false },
    strict: strict ?? isSchemaObject(inputSchema),
    execute: input => runGoverned(governed, name, input, {}, onBlocked),
  }));
}
