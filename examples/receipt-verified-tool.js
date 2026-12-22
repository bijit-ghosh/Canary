// A reference tool endpoint that accepts only calls admitted by Canary.
//
// It checks its own bearer credential and then the Canary-Receipt header: a valid signature from a
// published Canary key, the SHA-256 of the exact body, the expiry, and single use. Run it behind the
// tool gateway, which forwards the receipt. A direct call, even with the tool credential, is refused.
//
//   CANARY_URL=http://127.0.0.1:3000 TOOL_KEY=... node examples/receipt-verified-tool.js
import { createServer } from 'node:http';
import { checkRequestReceipt, createReceiptVerifier, fetchReceiptKeys } from '../packages/sdk/src/receipts.js';

export async function startReceiptVerifiedTool({ canaryUrl, toolKey, deployment, actions, port = 0, host = '127.0.0.1',
  handle = () => ({ status: 'accepted' }) }) {
  const verify = createReceiptVerifier({ keys: await fetchReceiptKeys(canaryUrl), deployment, actions });
  const accepted = [];
  const server = createServer(async (request, response) => {
    const reply = (status, body) => response.writeHead(status, { 'Content-Type': 'application/json' }).end(JSON.stringify(body));
    if (request.method !== 'POST') return reply(405, { error: 'POST only' });
    if (toolKey && request.headers.authorization !== 'Bearer ' + toolKey) return reply(401, { error: 'Tool credential required.' });
    const parts = [];
    let size = 0;
    for await (const chunk of request) {
      size += chunk.length;
      if (size > 65_536) return reply(413, { error: 'Body too large.' });
      parts.push(chunk);
    }
    const body = Buffer.concat(parts);
    const check = checkRequestReceipt(verify, request.headers, body);
    if (!check.ok) return reply(check.status, { error: check.reason });
    accepted.push({ id: check.receipt.id, action: check.receipt.action, body: body.toString('utf8'),
      receipt: request.headers['canary-receipt'] });
    return reply(200, await handle(JSON.parse(body.toString('utf8')), check.receipt));
  });
  await new Promise(resolve => server.listen(port, host, resolve));
  return { server, accepted, url: 'http://' + host + ':' + server.address().port };
}

if (import.meta.url === 'file://' + process.argv[1]) {
  const tool = await startReceiptVerifiedTool({ canaryUrl: process.env.CANARY_URL ?? 'http://127.0.0.1:3000',
    toolKey: process.env.TOOL_KEY, deployment: process.env.TOOL_DEPLOYMENT,
    actions: process.env.TOOL_ACTIONS?.split(','), port: Number(process.env.PORT ?? 3020) });
  console.log('Receipt-verified tool listening on ' + tool.url);
}
