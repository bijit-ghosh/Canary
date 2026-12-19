const protocol = '2025-03-26';
const idIsValid = id => typeof id === 'string' || Number.isSafeInteger(id);
const toolArguments = {
  id: { type: 'string', description: 'Stable attempt ID' },
  actionJson: { type: 'string', description: 'Exact UTF-8 JSON action arguments' },
};

export function createMcpAdapter({ execute, requestApproval, approvalStatus }) {
  const tools = [
    { name: 'canary_execute', description: 'Request admission and forward the exact reviewed arguments.',
      inputSchema: { type: 'object', properties: { ...toolArguments, approvalRef: { type: 'string' },
        runId: { type: 'string' }, intent: { type: 'string' } }, required: ['id', 'actionJson'], additionalProperties: false } },
    { name: 'canary_request_approval', description: 'Queue an action for human review without executing it.',
      inputSchema: { type: 'object', properties: { ...toolArguments, blastRadius: { type: 'string' },
        rollbackPlan: { type: 'string' } }, required: ['id', 'actionJson', 'blastRadius', 'rollbackPlan'], additionalProperties: false } },
    { name: 'canary_approval_status', description: 'Poll the decision for an approval request.',
      inputSchema: { type: 'object', properties: { id: toolArguments.id }, required: ['id'], additionalProperties: false } },
  ];
  const operations = new Map([
    ['canary_execute', execute],
    ['canary_request_approval', requestApproval],
    ['canary_approval_status', approvalStatus],
  ]);

  return async function dispatchMcp(message) {
    const id = idIsValid(message?.id) ? message.id : null;
    const error = (code, text) => ({ status: 200, body: { jsonrpc: '2.0', id, error: { code, message: text } } });
    const result = payload => ({ status: 200, body: { jsonrpc: '2.0', id, result: payload } });
    if (!message || typeof message !== 'object' || message.jsonrpc !== '2.0' || typeof message.method !== 'string' ||
        (Object.hasOwn(message, 'id') && id === null)) return error(-32600, 'Invalid request');
    if (id === null) return { status: 202 };
    if (message.method === 'initialize') {
      if (typeof message.params?.protocolVersion !== 'string') return error(-32602, 'Invalid initialization');
      return result({ protocolVersion: protocol, capabilities: { tools: {} }, serverInfo: { name: 'canary-tool-gateway', version: '1' } });
    }
    if (message.method === 'ping') return result({});
    if (message.method === 'tools/list') return result({ tools });
    if (message.method !== 'tools/call') return error(-32601, 'Method not found');
    const operation = operations.get(message.params?.name);
    const tool = tools.find(item => item.name === message.params?.name);
    const args = message.params?.arguments;
    if (!operation || !args || Array.isArray(args) || typeof args !== 'object' ||
        tool.inputSchema.required.some(key => !Object.hasOwn(args, key)) ||
        Object.entries(args).some(([key, value]) => !Object.hasOwn(tool.inputSchema.properties, key) || typeof value !== 'string')) {
      return error(-32602, 'Invalid tool arguments');
    }
    try {
      return result({ content: [{ type: 'text', text: JSON.stringify(await operation(args)) }] });
    } catch (failure) {
      const text = failure.status === 409 ? 'Canary did not authorize a new execution.'
        : failure.status === 400 || failure.status === 404 ? 'Tool request or review reference is invalid.'
        : failure.status === 422 ? 'Tool arguments violate the gateway payload rules.'
        : 'Result could not be confirmed. Reconcile using the existing attempt ID.';
      return result({ isError: true, content: [{ type: 'text', text }] });
    }
  };
}
