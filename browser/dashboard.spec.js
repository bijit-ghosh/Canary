// Drives the real dashboard in Chromium against a demo Canary. Run it with `npm run test:browser`.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, test } from 'node:test';
import { chromium } from 'playwright';
import { startCanary } from '../packages/sdk/test/canary-server.js';
import { seedWorkspace } from './seed.js';

const axe = readFileSync(createRequire(import.meta.url).resolve('axe-core/axe.min.js'), 'utf8');
const phone = { width: 390, height: 844 };
const desktop = { width: 1280, height: 800 };
const views = ['urgent', 'incidents', 'approvals', 'actions', 'risk', 'deployments'];
// The service drains open connections before it exits, and an idle browser holds one.
const quickStop = { CANARY_SHUTDOWN_GRACE_MS: '200' };
let browser;
before(async () => { browser = await chromium.launch(); });
after(() => browser?.close());

/** A seeded Canary of its own for each test, so tests cannot see each other's changes. */
async function workspace(t) {
  const canary = await startCanary(t, quickStop);
  return { canary, seeded: await seedWorkspace(canary.api) };
}

async function open(t, canary, role, { viewport = desktop, hash = '', key = 'demo-' + role } = {}) {
  const context = await browser.newContext({ viewport });
  t.after(() => context.close());
  const page = await context.newPage();
  page.setDefaultTimeout(10_000);
  const problems = [];
  page.on('pageerror', error => problems.push(error.message));
  page.on('console', message => { if (message.text().includes('Content Security Policy')) problems.push(message.text()); });
  await page.goto(canary.baseUrl + '/' + hash);
  await page.getByLabel('Canary access key').fill(key);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await page.locator('#dashboard').waitFor();
  t.after(() => assert.deepEqual(problems, [], 'the page raised no script or policy errors'));
  return page;
}

const nav = (page, name) => page.getByRole('navigation', { name: 'Dashboard' }).getByRole('link', { name });
const focusedId = page => page.evaluate(() => document.activeElement.id);
const workTitles = page => page.locator('#worklist .work-item:visible a').allTextContents();

async function assertAccessible(page, where) {
  // Evaluated through the debugger, which the page's content security policy does not restrict.
  await page.evaluate(axe);
  const { violations } = await page.evaluate(() => window.axe.run(document, {
    runOnly: ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa', 'best-practice'] }));
  assert.deepEqual(violations.map(item => `${item.id}: ${item.nodes.map(node => node.target).join(', ')}`), [], where);
}

test('an operator lands on the work waiting for them, most urgent first', async t => {
  const { canary, seeded } = await workspace(t);
  const page = await open(t, canary, 'operator');
  assert.equal(await page.getByRole('heading', { level: 1 }).textContent(), 'Needs attention');
  const titles = await workTitles(page);
  assert.equal(titles[0], 'Approve or deny pay_claim', 'an expiring review comes first');
  assert.equal(titles[1], 'Contain incident #' + seeded.openIncident);
  assert.ok(titles.includes('Remediate issue_refund (12 findings)'), 'findings with one cause are one entry');
  assert.ok(!titles.some(title => title.includes('#' + seeded.containedIncident)), 'a contained incident waits for the verifier');
  assert.match(await nav(page, 'Incidents').textContent(), /1 waiting for you/);
  assert.match(await nav(page, 'Actions').textContent(), /12 waiting for you/);
  assert.equal(titles.at(-1), 'Treat risk: Payout retries lack an idempotency key');
});

test('a verifier sees independent work and none of the operator tools', async t => {
  const { canary, seeded } = await workspace(t);
  const page = await open(t, canary, 'verifier');
  const titles = await workTitles(page);
  assert.equal(titles[0], 'Verify and resolve incident #' + seeded.containedIncident);
  for (const expected of ['Verify the remediation of issue_refund', 'Review risk: Reviewer coverage gap at weekends',
    'Validate support-demo-canary: capability', 'Assess Refunds require independently verified authorization']) {
    assert.ok(titles.includes(expected), expected);
  }
  for (const id of ['emergency-hold', 'human-review', 'manual-approvals', 'control-editor', 'policy-editor', 'risk-editor', 'compliance-editor']) {
    assert.equal(await page.locator('#' + id).evaluate(node => node.hidden), true, id + ' is for operators');
  }
  await page.getByRole('link', { name: 'Validate support-demo-canary: capability' }).click();
  await page.getByRole('button', { name: 'Record validation' }).waitFor();
});

test('navigation shows one view, works with Back, and opens links to a single record', async t => {
  const { canary, seeded } = await workspace(t);
  const page = await open(t, canary, 'operator', { hash: '#incident-' + seeded.openIncident });
  assert.equal(await focusedId(page), 'incident-' + seeded.openIncident, 'a link survives signing in');
  assert.equal(await nav(page, 'Incidents').getAttribute('aria-current'), 'page');
  for (const view of views) {
    await page.locator(`#views a[href="#view-${view}"]`).click();
    await page.locator('#view-' + view).waitFor();
    assert.equal(await page.locator('.view:visible').count(), 1);
    assert.equal(await page.locator('#views [aria-current]').count(), 1);
    assert.equal(await focusedId(page), 'title', 'focus moves to the new view');
    assert.match(await page.title(), / · Canary$/);
  }
  await page.goBack();
  await page.locator('#view-risk').waitFor();
  await page.getByRole('link', { name: 'Canary', exact: true }).click();
  await page.locator('#view-urgent').waitFor();
  assert.ok(await page.locator('#dashboard').isVisible(), 'the brand link keeps the person signed in');
  await page.evaluate(() => { location.hash = '#incident-999'; });
  await page.locator('#view-urgent').waitFor();
  await page.evaluate(() => { location.hash = '#%E0%A4%A'; });
  await page.locator('#view-urgent').waitFor();
});

test('long lists are shortened, and a link reaches a record past the cut', async t => {
  const { canary } = await workspace(t);
  const page = await open(t, canary, 'operator');
  await nav(page, 'Actions').click();
  await page.locator('#view-actions').waitFor();
  assert.equal(await page.locator('#findings .finding:visible').count(), 10);
  assert.equal(await page.locator('#events tbody tr:visible').count(), 5);
  const toggle = page.locator('#events .show-all');
  await toggle.click();
  assert.equal(await page.locator('#events tbody tr:visible').count(), 14);
  assert.equal(await toggle.getAttribute('aria-expanded'), 'true');
  await page.getByRole('button', { name: 'Refresh', exact: true }).click();
  await page.waitForFunction(() => !document.querySelector('#refresh').disabled);
  assert.equal(await page.locator('#events tbody tr:visible').count(), 14, 'a refresh keeps the list open');
  // sample-refund is the oldest open finding, so it is last.
  await page.evaluate(() => { location.hash = '#finding-sample-refund'; });
  await page.waitForFunction(() => document.activeElement.id === 'finding-sample-refund');
  assert.ok(await page.locator('#finding-sample-refund').isVisible());
});

test('an incident passes from operator to verifier and leaves both work lists', async t => {
  const { canary, seeded } = await workspace(t);
  const card = '#incident-' + seeded.openIncident;
  const operator = await open(t, canary, 'operator', { viewport: phone });
  await operator.getByRole('link', { name: 'Contain incident #' + seeded.openIncident }).click();
  await operator.locator(card).getByLabel('Containment and remediation performed').fill('Refund tool disabled');
  await operator.locator(card).getByRole('button', { name: 'Record containment' }).click();
  await operator.getByText('Incident updated.').waitFor();
  assert.ok(await operator.locator('#message').evaluate(node => {
    const box = node.getBoundingClientRect();
    return box.top >= 0 && box.bottom <= innerHeight;
  }), 'the result is on screen');
  await operator.waitForFunction(id => document.activeElement.id === id, card.slice(1));
  assert.equal(await nav(operator, 'Incidents').locator('.count').isVisible(), false);

  const verifier = await open(t, canary, 'verifier');
  await verifier.getByRole('link', { name: 'Verify and resolve incident #' + seeded.openIncident }).waitFor();
});

test('an operator approves the exact action from the queue', async t => {
  const { canary } = await workspace(t);
  const page = await open(t, canary, 'operator');
  await page.getByRole('link', { name: 'Approve or deny pay_claim' }).click();
  const review = page.locator('#review-claim-7781');
  assert.equal(await review.locator('pre').textContent(), '{"claim":7781,"amount":1200}');
  await review.getByLabel('Decision rationale').fill('Checked against the claim file');
  await review.getByRole('button', { name: 'Approve' }).click();
  await page.getByText('Request approved.').waitFor();
  assert.equal((await canary.api('approval-requests/claim-7781', 'ingest')).state, 'approved');
  await page.getByText('No pending reviews.').waitFor();
});

test('a credential that cannot read reviews says so and is refused only once', async t => {
  const key = 'dashboard-only-operator-key';
  const directory = mkdtempSync(join(tmpdir(), 'canary-dashboard-'));
  t.after(() => rmSync(directory, { recursive: true }));
  const file = join(directory, 'credentials.json');
  writeFileSync(file, JSON.stringify({ version: 1, principals: [{ id: 'viewer', role: 'operator', allow: ['GET /api/dashboard'],
    keySha256: createHash('sha256').update(key).digest('hex') }] }));
  const canary = await startCanary(t, { ...quickStop, CANARY_CREDENTIALS_FILE: file });
  const page = await open(t, canary, 'operator', { key });
  let asked = 0;
  page.on('request', request => { if (request.url().endsWith('/api/approval-requests')) asked++; });
  assert.match(await page.locator('#worklist-note').textContent(), /this credential cannot read them/);
  await page.getByRole('button', { name: 'Refresh', exact: true }).click();
  await page.waitForFunction(() => !document.querySelector('#refresh').disabled);
  assert.equal(asked, 0);
  assert.ok((await workTitles(page)).length, 'the rest of the work is still listed');
});

test('a failed sign-in explains itself and shows no navigation', async t => {
  const canary = await startCanary(t, quickStop);
  const page = await browser.newPage();
  t.after(() => page.close());
  await page.goto(canary.baseUrl);
  await assertAccessible(page, 'sign-in page');
  await page.getByLabel('Canary access key').fill('wrong');
  await page.getByRole('button', { name: 'Sign in' }).click();
  await page.locator('#message.error').filter({ hasText: /\w/ }).waitFor();
  assert.equal(await page.locator('#views').isVisible(), false);
  assert.equal(await page.locator('#dashboard').isVisible(), false);
});

test('the keyboard reaches the skip link, the navigation, and the work', async t => {
  const { canary } = await workspace(t);
  const page = await open(t, canary, 'operator');
  assert.equal(await page.locator('a, button, input').first().getAttribute('class'), 'skip-link', 'it is the first stop');
  await page.locator('.skip-link').focus();
  await page.keyboard.press('Enter');
  assert.equal(await focusedId(page), 'title');
  assert.ok(await page.locator('#view-urgent').isVisible(), 'skipping does not change the view');
  await nav(page, 'Risk').focus();
  await page.keyboard.press('Enter');
  await page.locator('#view-risk').waitFor();
});

for (const [name, viewport] of [['phone', phone], ['desktop', desktop]]) {
  for (const role of ['operator', 'verifier']) {
    test(`every ${role} view is accessible and fits a ${name}`, async t => {
      const { canary } = await workspace(t);
      const page = await open(t, canary, role, { viewport });
      for (const view of views) {
        await page.locator(`#views a[href="#view-${view}"]`).click();
        await page.locator('#view-' + view).waitFor();
        await page.evaluate(() => { for (const node of document.querySelectorAll('.view details')) node.open = true; });
        await assertAccessible(page, `${role} ${view} on a ${name}`);
        assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), view + ' does not scroll sideways');
        const table = page.locator('.view:visible [role=table]').first();
        if (await table.count()) assert.ok(await table.getByRole('row').count(), view + ' keeps table semantics');
      }
      // On a phone the landing view used to be the whole dashboard: about 9,300 pixels.
      await page.locator('#views a').first().click();
      await page.locator('#view-urgent').waitFor();
      const height = await page.evaluate(() => document.documentElement.scrollHeight);
      assert.ok(height < 4 * viewport.height, `the landing view is ${height}px tall`);
      assert.ok(await page.locator('#worklist a').first().evaluate(node => node.getBoundingClientRect().bottom < innerHeight),
        'the most urgent item is visible without scrolling');
    });
  }
}
