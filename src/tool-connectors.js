export function createToolConnector({ gatewayUrl, key, timeoutMs = 20_000 }) {
  const origin = new URL(gatewayUrl);
  if (!['http:', 'https:'].includes(origin.protocol) || origin.username || origin.password ||
      origin.pathname !== '/' || origin.search || origin.hash || typeof key !== 'string' || !key) {
    throw new TypeError('Provide a gateway origin and bearer credential.');
  }
  let id = 0;
  function send(message) {
    return fetch(new URL('/mcp', origin), {
      method: 'POST', redirect: 'error', signal: AbortSignal.timeout(timeoutMs),
      headers: { Authorization: 'Bearer ' + key, 'Content-Type': 'application/json',
        Accept: 'application/json, text/event-stream', 'MCP-Protocol-Version': '2025-03-26' },
      body: JSON.stringify(message),
    });
  }
  async function rpc(method, params) {
    const requestId = ++id;
    const response = await send({ jsonrpc: '2.0', id: requestId, method, params });
    if (!response.ok) throw new Error('Tool gateway returned HTTP ' + response.status + '.');
    const message = await response.json();
    if (message.jsonrpc !== '2.0' || message.id !== requestId || message.error || !message.result) {
      throw new Error(message.error?.message ?? 'Tool gateway returned an invalid response.');
    }
    return message.result;
  }

  let initialization;
  function initialize() {
    initialization ??= (async () => {
      const result = await rpc('initialize', { protocolVersion: '2025-03-26', capabilities: {},
        clientInfo: { name: 'canary-tool-connector', version: '1' } });
      if (result.protocolVersion !== '2025-03-26') throw new Error('Gateway negotiated an unsupported protocol version.');
      const response = await send({ jsonrpc: '2.0', method: 'notifications/initialized' });
      if (response.status !== 202) throw new Error('Gateway did not acknowledge initialization.');
    })().catch(error => { initialization = undefined; throw error; });
    return initialization;
  }

  async function listTools() {
    await initialize();
    return (await rpc('tools/list')).tools;
  }

  async function call(name, args) {
    await initialize();
    const result = await rpc('tools/call', { name, arguments: args });
    const text = result.content?.[0]?.text;
    if (typeof text !== 'string') throw new Error('Tool gateway did not return a tool result.');
    if (result.isError) throw new Error(text);
    return JSON.parse(text);
  }

  return {
    async openAITools() {
      return (await listTools()).map(tool => ({ type: 'function', function: {
        name: tool.name, description: tool.description, parameters: tool.inputSchema,
      } }));
    },
    async anthropicTools() {
      return (await listTools()).map(tool => ({ name: tool.name, description: tool.description, input_schema: tool.inputSchema }));
    },
    call,
  };
}
