import { createToolGateway } from '../src/gateway.js';

const { server } = createToolGateway({
  canaryUrl: process.env.CANARY_URL,
  canaryKey: process.env.CANARY_INGEST_KEY,
  callerKey: process.env.CANARY_GATEWAY_CALLER_KEY,
  targetKey: process.env.CANARY_GATEWAY_TOOL_KEY,
  targetUrl: process.env.CANARY_GATEWAY_TOOL_URL,
  scope: JSON.parse(process.env.CANARY_GATEWAY_SCOPE ?? '{}'),
  agent: process.env.CANARY_GATEWAY_AGENT,
  action: process.env.CANARY_GATEWAY_ACTION,
  outboxPath: process.env.CANARY_GATEWAY_OUTBOX,
  adminKey: process.env.CANARY_GATEWAY_ADMIN_KEY || undefined,
  payloadRules: process.env.CANARY_GATEWAY_PAYLOAD_RULES ? JSON.parse(process.env.CANARY_GATEWAY_PAYLOAD_RULES) : undefined,
});
server.listen(Number(process.env.CANARY_GATEWAY_PORT ?? 3010), process.env.CANARY_GATEWAY_HOST ?? '127.0.0.1');
