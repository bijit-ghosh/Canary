import { forwardAlerts } from '../src/alert-webhook.js';

try {
  const args = process.argv.slice(2);
  if (args.length !== 1) throw new Error('Provide one state file path. Use --help for usage.');
  if (args[0] === '--help') {
    console.log('Usage: node scripts/forward-alerts.js STATE.json');
  } else {
    const result = await forwardAlerts({
      source: process.env.CANARY_URL, key: process.env.CANARY_MONITORING_KEY,
      webhook: process.env.CANARY_ALERT_WEBHOOK_URL, webhookKey: process.env.CANARY_ALERT_WEBHOOK_KEY,
      minimum: process.env.CANARY_ALERT_MIN_SEVERITY, includeDeployment: process.env.CANARY_ALERT_INCLUDE_DEPLOYMENT === '1',
      stateFile: args[0],
    });
    console.log(JSON.stringify(result));
  }
} catch (error) {
  console.error('Alert forwarding failed. ' + error.message);
  process.exitCode = 1;
}
