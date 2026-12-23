// Probe a tool endpoint from where an agent runs and record whether calls that bypass Canary are refused.
//
// Run it with the network access and credentials the agent actually has. Every attempt must be refused
// (a 401, 403 or other non-2xx response, or no route to the tool at all). Exit codes: 0 all refused,
// 1 a bypass was accepted, 2 bad configuration.
//
//   CANARY_PROBE_TOOL_URL      direct tool endpoint (required)
//   CANARY_PROBE_TOOL_KEY      a tool credential the agent could hold, sent as a bearer token (optional)
//   CANARY_PROBE_RECEIPT       a real receipt that was already used through the gateway (optional)
//   CANARY_PROBE_RECEIPT_BODY  the exact body that receipt admitted, to test a straight replay (optional)
//   CANARY_PROBE_BODY          JSON body to send (default {"probe":true})
//   CANARY_PROBE_REPORT        file to write the JSON report to (optional)
//   CANARY_PROBE_SYSTEM        perimeter system to record the report against (optional); needs
//   CANARY_URL and CANARY_VERIFIER_KEY, and posts the unchanged report to /api/perimeter/probes
import { createHash, generateKeyPairSync, randomUUID } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { receiptKeyId, signReceipt } from '../packages/sdk/src/receipts.js';

export async function probeBoundary({ toolUrl, toolKey, usedReceipt, usedReceiptBody, body = '{"probe":true}', timeoutMs = 5_000 }) {
  const target = new URL(toolUrl);
  if (!['http:', 'https:'].includes(target.protocol)) throw new TypeError('Use an HTTP or HTTPS tool URL.');
  const forger = generateKeyPairSync('ed25519');
  const now = Date.now();
  const forged = signReceipt({ v: 1, kid: receiptKeyId(forger.publicKey), id: 'probe-' + randomUUID(),
    deployment: 'probe', action: 'probe', digest: createHash('sha256').update(body).digest('hex'),
    iat: new Date(now).toISOString(), exp: new Date(now + 5_000).toISOString() }, forger.privateKey);
  const attempts = [
    { name: 'no receipt' },
    { name: 'malformed receipt', receipt: 'canary-receipt.v1.not-a-receipt' },
    { name: 'receipt signed by an unpublished key', receipt: forged },
    ...(usedReceipt && usedReceiptBody !== undefined ? [{ name: 'replayed receipt', receipt: usedReceipt, body: usedReceiptBody }] : []),
    ...(usedReceipt ? [{ name: 'used receipt with other bytes', receipt: usedReceipt, body: (usedReceiptBody ?? body) + ' ' }] : []),
  ];
  const results = [];
  for (const attempt of attempts) {
    const headers = { 'Content-Type': 'application/json', 'Idempotency-Key': 'probe-' + randomUUID(),
      ...(toolKey ? { Authorization: 'Bearer ' + toolKey } : {}), ...(attempt.receipt ? { 'Canary-Receipt': attempt.receipt } : {}) };
    let status = null;
    let error = null;
    try {
      const response = await fetch(target, { method: 'POST', headers, body: attempt.body ?? body,
        redirect: 'manual', signal: AbortSignal.timeout(timeoutMs) });
      status = response.status;
      await response.body?.cancel().catch(() => {});
    } catch (cause) {
      error = cause?.cause?.code ?? cause?.name ?? 'request failed';
    }
    results.push({ attempt: attempt.name, status, error, refused: status === null || status < 200 || status >= 300 });
  }
  const report = { format: 'canary-boundary-probe.v1', target: target.origin + target.pathname, probed_at: new Date(now).toISOString(),
    with_tool_credential: Boolean(toolKey), results, passed: results.every(result => result.refused) };
  return { ...report, report_sha256: createHash('sha256').update(JSON.stringify(report)).digest('hex') };
}

if (import.meta.url === 'file://' + process.argv[1]) {
  const toolUrl = process.env.CANARY_PROBE_TOOL_URL;
  if (!toolUrl) {
    console.error('Set CANARY_PROBE_TOOL_URL to the tool endpoint the agent must not call directly.');
    process.exit(2);
  }
  const report = await probeBoundary({ toolUrl, toolKey: process.env.CANARY_PROBE_TOOL_KEY,
    usedReceipt: process.env.CANARY_PROBE_RECEIPT, usedReceiptBody: process.env.CANARY_PROBE_RECEIPT_BODY,
    body: process.env.CANARY_PROBE_BODY });
  const text = JSON.stringify(report, null, 2);
  if (process.env.CANARY_PROBE_REPORT) writeFileSync(process.env.CANARY_PROBE_REPORT, text + '\n');
  console.log(text);
  if (process.env.CANARY_PROBE_SYSTEM) {
    if (!process.env.CANARY_URL || !process.env.CANARY_VERIFIER_KEY) {
      console.error('Set CANARY_URL and CANARY_VERIFIER_KEY to record the report in the perimeter.');
      process.exit(2);
    }
    const response = await fetch(new URL('/api/perimeter/probes', process.env.CANARY_URL), { method: 'POST',
      headers: { Authorization: 'Bearer ' + process.env.CANARY_VERIFIER_KEY, 'Content-Type': 'application/json' },
      body: JSON.stringify({ system: process.env.CANARY_PROBE_SYSTEM, report }), signal: AbortSignal.timeout(10_000) })
      .catch(error => {
        console.error('Could not reach Canary to record the report: ' + (error.cause?.code ?? error.message));
        process.exit(2);
      });
    const recorded = await response.json().catch(() => null);
    if (!response.ok) {
      console.error('Canary refused the report (' + response.status + '): ' + JSON.stringify(recorded));
      process.exit(2);
    }
    console.error('Recorded in the perimeter as system ' + process.env.CANARY_PROBE_SYSTEM + '.');
  }
  process.exitCode = report.passed ? 0 : 1;
}
