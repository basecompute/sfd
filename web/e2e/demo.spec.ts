import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { expect, test as base } from '@playwright/test';
import { chooseVariants, openAddOutput } from './support/forms';
import { spawnGroup, stopGroup } from './support/procs';

const SFD = process.env.SFD_BIN ?? resolve(process.cwd(), '../target/debug/sfd');
const PACKS = process.env.SFD_PACKS ?? resolve(process.cwd(), '../packs');
const PORT = Number(process.env.SFD_DEMO_PORT ?? 4330);
const PASSWORD = 'a demo password for the smoke test';

type Demo = { url: string; receiver: string; log: () => string };

const test = base.extend<object, { demo: Demo }>({
  demo: [
    // eslint-disable-next-line no-empty-pattern -- Playwright fixtures take a destructured first argument
    async ({}, use) => {
      const dir = mkdtempSync(join(tmpdir(), 'sfd-demo-'));
      // SFD_DEMO_SUPERFLUID=1: inference from the local model server (never started or stopped here).
      const extra = process.env.SFD_DEMO_SUPERFLUID === '1' ? ['--superfluid'] : [];
      const { proc, output } = spawnGroup(SFD, ['demo', '--exit-with-parent', '--port', String(PORT), '--data-dir', dir, '--admin-user', 'admin', '--packs-dir', PACKS, ...extra], {
        env: { ...process.env, SFD_DEMO_ADMIN_PASSWORD: PASSWORD },
      });
      const demo = await new Promise<Demo>((ok, fail) => {
        const t = setTimeout(() => fail(new Error(`sfd demo did not start: ${output().slice(-2000)}`)), 90_000);
        const check = () => {
          const buf = output();
          const m = /dashboard and API:\s+(http:\/\/127\.0\.0\.1:\d+)\//.exec(buf);
          const r = /webhook receiver:\s+(http:\/\/127\.0\.0\.1:\d+\/deliveries)/.exec(buf);
          if (m && r) {
            clearTimeout(t);
            proc.stdout?.off('data', check);
            proc.stderr?.off('data', check);
            ok({ url: m[1]!, receiver: r[1]!, log: output });
          }
        };
        proc.stdout?.on('data', check);
        proc.stderr?.on('data', check);
        proc.on('exit', (code) => fail(new Error(`sfd demo exited (${String(code)}): ${output().slice(-2000)}`)));
      });
      await use(demo);
      await stopGroup(proc);
      rmSync(dir, { recursive: true, force: true });
    },
    { scope: 'worker' },
  ],
});

type Delivery = { event_type: string; body: { subject: string; sfdrevision: number; sfdtest: boolean; data: { finding: { status: string; revision: number; pack_id: string } } } };

async function deliveries(receiver: string): Promise<Delivery[]> {
  const r = await fetch(receiver);
  return (await r.json()) as Delivery[];
}

test.describe.configure({ mode: 'serial' });

test.beforeEach(async ({ page, request, baseURL, demo }) => {
  await request.post(`${baseURL!}/__gateway/upstream`, { data: { url: demo.url } });
  await request.post(`${baseURL!}/__csp/reset`);
  await page.addInitScript(() => {
    document.addEventListener('securitypolicyviolation', (e) => {
      (window as unknown as { __v: string[] }).__v = [...((window as unknown as { __v?: string[] }).__v ?? []), `${e.violatedDirective} ${e.blockedURI}`];
    });
  });
  if (session) {
    await page.context().addCookies(session);
    await page.goto('/');
    const nav = page.getByRole('navigation', { name: 'Primary' });
    const signInHeading = page.getByRole('heading', { name: 'Sign in' });
    await expect(nav.or(signInHeading).first()).toBeVisible();
    if (await nav.isVisible()) return;
  }
  await page.goto('/sign-in');
  await page.getByLabel('Username').fill('admin');
  await page.getByLabel('Password').fill(PASSWORD);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page.getByRole('navigation', { name: 'Primary' })).toBeVisible();
  session = await page.context().cookies();
});

let session: Awaited<ReturnType<import('@playwright/test').BrowserContext['cookies']>> | null = null;

async function egressRevisionAfter(page: import('@playwright/test').Page, before: number | null): Promise<number> {
  let rev = before;
  await expect
    .poll(
      async () => {
        rev = ((await (await page.request.get('/v1/egress')).json()) as { revision: number | null }).revision;
        return rev !== before;
      },
      { timeout: 30_000 },
    )
    .toBe(true);
  await expect(page.getByTestId('egress-error')).toHaveCount(0);
  return rev!;
}

async function applyReviewed(page: import('@playwright/test').Page) {
  const review = page.getByTestId('egress-review');
  if ((await review.getByTestId('confirm-widening').count()) > 0) await review.getByTestId('confirm-widening').getByRole('checkbox').check();
  await review.getByRole('button', { name: /^(Apply|Confirm widening and apply)$/ }).click();
}

const egressRevision = async (page: import('@playwright/test').Page) => ((await (await page.request.get('/v1/egress')).json()) as { revision: number | null }).revision;

test.afterEach(async ({ page, demo }, testInfo) => {
  if (testInfo.status === testInfo.expectedStatus) return;
  const health = await page.request.get('/v1/health?detail=true').then((r) => r.text()).catch((e: unknown) => String(e));
  const healthPath = testInfo.outputPath('health.json');
  const logPath = testInfo.outputPath('daemon.log');
  writeFileSync(healthPath, health);
  writeFileSync(logPath, demo.log().slice(-200_000));
  await testInfo.attach('health.json', { path: healthPath, contentType: 'application/json' });
  await testInfo.attach('daemon.log', { path: logPath, contentType: 'text/plain' });
});

test.afterEach(async ({ page, request, baseURL }) => {
  const inPage = await page.evaluate(() => (window as unknown as { __v?: string[] }).__v ?? []);
  expect(inPage, 'CSP violations').toEqual([]);
  expect((await (await request.get(`${baseURL!}/__csp/reports`)).json()) as unknown[], 'CSP reports').toEqual([]);
});

test('demo: marker, coverage, both packs, triage one finding; browser, API and sink agree on the revision', async ({ page, demo }) => {
  test.setTimeout(240_000);
  await expect(page.getByTestId('demo-indicator')).toBeVisible();
  await expect(page.getByTestId('demo-indicator')).toHaveText(/Demo data/);

  await page.goto('/findings?status=all');
  const table = page.getByRole('table', { name: 'Findings' });
  const rows = table.locator('tbody tr[data-finding-id]');
  await expect
    .poll(
      async () => {
        if (await page.getByText(/new finding/).isVisible()) await page.keyboard.press('n');
        return rows.count();
      },
      { timeout: 120_000, intervals: [2000] },
    )
    .toBeGreaterThan(1);
  await expect(table).toContainText(/Network security|network-security/, { timeout: 60_000 });
  await expect(table).toContainText(/Compute infrastructure|compute-infrastructure/, { timeout: 60_000 });

  await page.goto('/');
  const packSelect = page.getByLabel('Pack', { exact: true });
  await expect.poll(async () => (await packSelect.locator('option').allTextContents()).join('|'), { timeout: 30_000 }).toMatch(/Network security|network-security/);
  expect((await packSelect.locator('option').allTextContents()).join('|')).toMatch(/Compute infrastructure|compute-infrastructure/);
  await expect(page.getByText('Source freshness and lag', { exact: true })).toBeVisible();
  for (const src of ['zeek-conn', 'zeek-dns', 'dcgm', 'inference-metrics']) await expect(page.locator('main')).toContainText(src);

  await page.goto('/findings?status=open');
  const open = rows.first();
  await expect(open).toBeVisible({ timeout: 30_000 });
  const findingId = (await open.getAttribute('data-finding-id'))!;
  await open.getByRole('link').first().click();
  await expect(page.getByRole('heading', { level: 1 })).toBeVisible();
  await expect(page.getByRole('heading', { name: 'Evidence' })).toBeVisible();
  const evidence = page.locator('article[id^="ev-"]');
  await expect(evidence.first()).toBeVisible();
  const showFull = evidence.getByRole('button', { name: /Show full value/ });
  if ((await showFull.count()) > 0) await showFull.first().click();

  const patched = page.waitForResponse((r) => r.request().method() === 'PATCH' && r.url().endsWith(`/v1/findings/${findingId}`));
  await page.getByLabel('Status controls').getByRole('button', { name: /Acknowledge/ }).click();
  const res = await patched;
  expect(res.status()).toBe(200);
  const apiRevision = ((await res.json()) as { revision: number }).revision;
  await expect(page.getByLabel('Status controls')).toContainText('Acknowledged');
  await expect(page.getByTestId('finding-revision')).toHaveText(`Revision ${String(apiRevision)}`);

  await expect
    .poll(
      async () => (await deliveries(demo.receiver)).some((d) => d.body.subject === findingId && d.body.sfdrevision === apiRevision && d.body.data.finding.status === 'acknowledged'),
      { timeout: 60_000, intervals: [1000] },
    )
    .toBe(true);
  const delivered = (await deliveries(demo.receiver)).find((d) => d.body.subject === findingId && d.body.data.finding.status === 'acknowledged')!;
  expect(delivered.body.data.finding.revision).toBe(apiRevision);
  expect(delivered.body.sfdtest).toBe(false);
});

test('demo: the setup checklist runs the synthetic finding through the real pipeline', async ({ page, demo }) => {
  test.setTimeout(240_000);
  await page.goto('/getting-started');
  const panel = page.getByTestId('synthetic-check');
  await panel.getByRole('button', { name: /Run the end-to-end check|Run it again/ }).click();
  await expect(panel).toHaveAttribute('data-phase', 'found', { timeout: 120_000 });
  await expect(panel.getByText('Test', { exact: true })).toBeVisible();
  const href = await panel.getByRole('link', { name: 'open it' }).getAttribute('href');
  const syntheticId = href!.split('/').pop()!;

  await expect
    .poll(async () => (await deliveries(demo.receiver)).filter((d) => d.body.subject === syntheticId).map((d) => d.body.sfdtest), { timeout: 60_000, intervals: [1000] })
    .toContain(true);
  expect((await deliveries(demo.receiver)).filter((d) => d.body.subject === syntheticId).every((d) => d.body.sfdtest)).toBe(true);

  await page.goto(`/findings/${syntheticId}`);
  await expect(page.getByTestId('synthetic-banner')).toBeVisible();
  await expect(page.locator('header').getByText('Test', { exact: true }).first()).toBeVisible();
  await expect(page.getByLabel('Status controls')).toContainText('Resolved', { timeout: 120_000 });
  await page.goto('/findings?status=all&test=include');
  const row = page.locator(`tr[data-finding-id="${syntheticId}"]`);
  await expect(row).toContainText('[SYNTHETIC TEST]');
  await expect(row.getByText('Test', { exact: true })).toBeVisible();

  const synthetic = (await (await page.request.get(`/v1/findings/${syntheticId}`)).json()) as { synthetic: boolean; finding: { severity: string; status: string } };
  expect(synthetic.synthetic, 'FindingDetail.synthetic').toBe(true);
  const sf = synthetic.finding;
  const overview = (await (await page.request.get('/v1/overview')).json()) as { status_counts: { severity: string; status: string; count: number }[]; recent_findings: { finding_id: string }[] };
  const apiCount = overview.status_counts.find((c) => c.severity === sf.severity && c.status === sf.status)?.count ?? 0;
  const same = (await (await page.request.get(`/v1/findings?status=${sf.status}&severity=${sf.severity}&limit=200`)).json()) as { items: { finding_id: string }[] };
  console.log(`overview-synthetic: status_counts[${sf.severity}/${sf.status}]=${String(apiCount)} listed by default=${String(same.items.length)} synthetic listed by default=${String(same.items.some((f) => f.finding_id === syntheticId))}`);
  expect(same.items.some((f) => f.finding_id === syntheticId), 'left out of the default list').toBe(false);
  expect(apiCount, 'left out of overview counts').toBe(same.items.length);
  expect(overview.recent_findings.some((f) => f.finding_id === syntheticId), 'left out of recent findings').toBe(false);
  await page.goto('/');
  await expect(page.getByTestId('synthetic-excluded')).toBeVisible();
});

const SLOW = process.env.SFD_DEMO_SUPERFLUID === '1' ? 4 : 1;

test('demo: an investigation from the real runtime, with its stage history and the scripted-inference note', async ({ page }) => {
  test.setTimeout(240_000 * SLOW);
  await page.goto('/investigations');
  const rows = page.locator('tbody tr').filter({ hasText: /Completed|Waiting/i });
  await expect
    .poll(
      async () => {
        const n = await rows.count();
        if (n === 0) await page.reload();
        return n;
      },
      { timeout: 120_000 * SLOW, intervals: [3000] },
    )
    .toBeGreaterThan(0);
  const hrefs = (await rows.locator('a[href^="/investigations/inv_"]').evaluateAll((as) => as.map((x) => x.getAttribute('href')))).filter((h): h is string => Boolean(h));
  let found = false;
  for (const href of [...new Set(hrefs)].slice(0, 8)) {
    await page.goto(href);
    await expect(page.getByRole('heading', { level: 1 })).toContainText('Investigation inv_');
    await expect(page.getByRole('heading', { name: 'Stage history' })).toBeVisible();
    if ((await page.getByTestId('stage-history').count()) > 0) {
      found = true;
      break;
    }
  }
  expect(found, 'an investigation with a stage history').toBe(true);
  const history = page.getByTestId('stage-history');
  await expect(history.locator('li').first()).toBeVisible();
  await expect(page.getByTestId('demo-inference-note')).toContainText(/SCRIPTED|scripted|superfluid/i);
  if (SLOW > 1) {
    // Record what a real model wrote (assessments are untrusted text, shown inertly).
    const assessments = await page.getByTestId('assessment').allTextContents();
    console.log(`SUPERFLUID-ASSESSMENTS ${JSON.stringify(assessments.map((a) => a.slice(0, 400)))}`);
    console.log(`SUPERFLUID-NOTE ${(await page.getByTestId('demo-inference-note').textContent()) ?? ''}`);
  }
  await expect(page.getByTestId('demo-indicator')).toBeVisible();
});

test('demo: what each stage contributed, from the real runtime', async ({ page }) => {
  test.setTimeout(240_000 * SLOW);
  let id: string | null = null;
  await expect
    .poll(
      async () => {
        const list = (await (await page.request.get('/v1/investigations?limit=50')).json()) as { items: { investigation_id: string }[] };
        for (const it of list.items) {
          const d = (await (await page.request.get(`/v1/investigations/${it.investigation_id}`)).json()) as { contributions?: unknown[] };
          if (d.contributions?.length) {
            id = it.investigation_id;
            return true;
          }
        }
        return false;
      },
      { timeout: 120_000 * SLOW, intervals: [3000] },
    )
    .toBe(true);
  await page.goto(`/investigations/${id!}`);
  const c = page.getByTestId('contribution').first();
  await expect(c.getByTestId('contribution-counts')).toContainText(/\d+ facts? kept/);
  await expect(page.getByTestId('demo-inference-note')).toBeVisible();
});

test('demo: incidents from the real linker: members, why each was linked, and the links from findings', async ({ page }) => {
  test.setTimeout(240_000 * SLOW);
  type Inc = { incident_id: string; member_count: number };
  let incidents: Inc[] = [];
  await expect
    .poll(
      async () => {
        incidents = ((await (await page.request.get('/v1/incidents?limit=50')).json()) as { items: Inc[] }).items;
        return incidents.some((i) => i.member_count >= 2);
      },
      { timeout: 120_000 * SLOW, intervals: [3000] },
    )
    .toBe(true);
  await page.getByRole('navigation', { name: 'Primary' }).getByRole('link', { name: 'Incidents' }).click();
  const table = page.getByRole('table', { name: /Incidents/ });
  await expect(table.locator('tbody tr')).toHaveCount(incidents.length);
  const target = incidents.find((i) => i.member_count >= 2)!;
  const detail = (await (await page.request.get(`/v1/incidents/${target.incident_id}`)).json()) as { members: { finding_id: string; reason: { kind: string; keys: string[] } }[] };
  await table.locator(`tr[data-incident-id="${target.incident_id}"]`).getByRole('link').click();
  const members = page.getByRole('table', { name: /Member findings/ });
  await expect(members.locator('tbody tr')).toHaveCount(detail.members.length);
  await expect(members.locator('[data-kind="origin"]')).toHaveCount(detail.members.filter((m) => m.reason.kind === 'origin').length);
  const shared = detail.members.find((m) => m.reason.kind === 'shared_entity' && m.reason.keys.length > 0)!;
  expect(shared, 'a member linked by a shared entity').toBeTruthy();
  const row = members.locator(`tr[data-finding-id="${shared.finding_id}"]`);
  await expect(row.getByTestId('link-reason')).toContainText(`Shares an entity: ${shared.reason.keys[0]!}`);
  await expect(page.getByTestId('time-span').first()).toContainText(' to ');
  await row.getByRole('link').first().click();
  await expect(page.getByTestId('incident-link')).toHaveAttribute('href', `/incidents/${target.incident_id}`);
  await expect(page.getByTestId('priority-badge').first()).toBeVisible();
  await page.goto('/findings?status=all');
  await expect(page.locator(`tr[data-finding-id="${shared.finding_id}"]`).getByTestId('incident-link')).toHaveAttribute('href', `/incidents/${target.incident_id}`);
});

test('demo: the swarm of an escalated stage, as the real runtime reports it', async ({ page }) => {
  test.setTimeout(240_000 * SLOW);
  type Sw = { engaged: boolean; quorum: number; outcome?: string | null; specialists: { role: string; status: string; selected_for: string }[] };
  let id: string | null = null;
  let swarm: Sw | null = null;
  await expect
    .poll(
      async () => {
        const list = (await (await page.request.get('/v1/investigations?limit=50')).json()) as { items: { investigation_id: string }[] };
        for (const it of list.items) {
          const d = (await (await page.request.get(`/v1/investigations/${it.investigation_id}`)).json()) as { swarm?: Sw | null };
          if (d.swarm?.engaged && d.swarm.outcome) {
            id = it.investigation_id;
            swarm = d.swarm;
            return true;
          }
        }
        return false;
      },
      { timeout: 180_000 * SLOW, intervals: [3000] },
    )
    .toBe(true);
  const sw = swarm as unknown as Sw;
  await page.goto(`/investigations/${id!}`);
  const card = page.getByTestId('swarm');
  await expect(card).toHaveAttribute('data-outcome', sw.outcome!);
  await expect(card.getByTestId('specialist')).toHaveCount(sw.specialists.length);
  const valid = sw.specialists.filter((s) => s.status === 'valid').length;
  await expect(card.getByTestId('swarm-outcome')).toContainText(`${String(valid)} of ${String(sw.specialists.length)} reports valid; quorum ${String(sw.quorum)}: ${sw.outcome === 'decided' ? 'met' : 'not met'}`);
  for (const s of sw.specialists) {
    const el = card.locator(`[data-role="${s.role}"]`);
    await expect(el).toHaveAttribute('data-status', s.status);
    await expect(el).toContainText('Why selected:');
    await expect(el.getByTestId('specialist-tokens')).toHaveText(/^\d+ \/ \d+$/);
  }
  if (SLOW === 1) {
    await expect(card).toHaveAttribute('data-outcome', 'decided');
    await expect(card.getByTestId('swarm-outcome')).toContainText('The lead reconciled the reports and decided');
    await expect(card.getByTestId('specialist-report').first().locator('[data-model-text]').first()).toContainText('Scripted demo specialist');
  }
  await expect(page.getByTestId('demo-inference-note')).toBeVisible();
});

test('demo: knowledge on the real daemon: the facts source, a proposal confirmed, a fact added and removed, case memory', async ({ page }) => {
  test.setTimeout(240_000 * SLOW);
  type Fact = { fact_id: string; statement: string; status: string };
  const facts = async (status: string) => ((await (await page.request.get(`/v1/knowledge/facts?status=${status}&limit=200`)).json()) as { items: Fact[] }).items;
  if (SLOW === 1) await expect.poll(async () => (await facts('proposed')).length, { timeout: 120_000, intervals: [3000] }).toBeGreaterThan(0);
  await page.getByRole('navigation', { name: 'Primary' }).getByRole('link', { name: 'Knowledge' }).click();
  const source = page.getByTestId('knowledge-sources').locator('tr[data-source-id="facts"]');
  await expect(source).toContainText('Environment facts');
  await expect(source).toContainText('Local');
  await expect(source).toContainText('Public');
  await expect(page.getByTestId('proposed-not-used')).toContainText('not used until an operator confirms it');
  const envFacts = page.getByTestId('environment-facts');
  const proposed = await facts('proposed');
  if (proposed.length > 0) {
    const p = proposed[0]!;
    const item = page.locator(`[data-fact-id="${p.fact_id}"]`);
    await expect(item.getByTestId('fact-provenance').getByRole('link').first()).toHaveAttribute('href', /\/investigations\/inv_/);
    await expect(item.getByTestId('fact-provenance')).toContainText('Stage:');
    await expect(item.getByTestId('fact-expiry')).toContainText('the proposal expires');
    await item.getByRole('button', { name: 'Confirm' }).click();
    await page.getByRole('dialog', { name: 'Confirm this fact?' }).getByRole('button', { name: 'Confirm fact' }).click();
    await expect(envFacts.locator(`tr[data-fact-id="${p.fact_id}"]`)).toContainText('Proposed by a model stage, confirmed by user:');
    expect((await facts('confirmed')).map((f) => f.fact_id)).toContain(p.fact_id);
    const audit = (await (await page.request.get('/v1/audit?action=knowledge.fact&limit=20')).json()) as { items: { action: string; actor: string }[] };
    expect(audit.items.some((a) => a.action === 'knowledge.fact.confirmed' && a.actor.startsWith('user:'))).toBe(true);
  }
  const form = page.getByTestId('add-fact');
  await form.getByLabel('Entity type').fill('host');
  await form.getByLabel('Entity id').fill('10.0.0.13');
  await form.getByLabel('Statement').fill('Demo test fact: 10.0.0.13 is a workstation.');
  await form.getByRole('button', { name: 'Add fact' }).click();
  const added = envFacts.locator('tbody tr', { hasText: 'Demo test fact: 10.0.0.13 is a workstation.' });
  await expect(added.getByTestId('fact-scope')).toContainText('host 10.0.0.13');
  await added.getByRole('button', { name: /^Remove the fact about host/ }).click();
  await page.getByRole('alertdialog', { name: 'Remove this fact?' }).getByRole('button', { name: 'Remove fact' }).click();
  await expect(added).toHaveCount(0);
  expect((await facts('confirmed')).some((f) => f.statement.startsWith('Demo test fact'))).toBe(false);

  type Case = { case_id: string; finding_id: string; verdict?: string | null; model_conclusion?: { decision: string } | null };
  let cases: Case[] = [];
  await expect
    .poll(
      async () => {
        cases = ((await (await page.request.get('/v1/cases?limit=50')).json()) as { items: Case[] }).items;
        return cases.some((c) => c.model_conclusion && !c.verdict);
      },
      { timeout: 120_000 * SLOW, intervals: [3000] },
    )
    .toBe(true);
  await page.getByRole('navigation', { name: 'Knowledge sections' }).getByRole('link', { name: 'Case memory' }).click();
  const table = page.getByRole('table', { name: /Cases/ });
  await expect(table.locator('tbody tr').first()).toBeVisible();
  const c = cases.find((x) => x.model_conclusion && !x.verdict)!;
  const row = table.locator(`tr[data-case-id="${c.case_id}"]`);
  await expect(row.getByTestId('case-review')).toContainText('Model conclusion, unreviewed');
  await row.getByRole('link').first().click();
  await expect(page.getByTestId('case-verdict')).toContainText('None yet.');
  await expect(page.getByTestId('case-model-conclusion')).toContainText('Decision:');
  await page.getByTestId('case').getByRole('link', { name: c.finding_id }).click();
  await expect(page.getByTestId('finding-case').getByTestId('case-review')).toContainText('Model conclusion, unreviewed');
  await expect(page.getByTestId('disposition')).toHaveCount(0);
});

test('demo: the approvals queue lists the pending requests; an administrator approves one and sees the outcome', async ({ page }) => {
  test.setTimeout(240_000 * SLOW);
  await page.goto('/investigations/approvals');
  const approve = page.getByRole('button', { name: /^Approve esc_/ });
  await expect
    .poll(
      async () => {
        const n = await approve.count();
        if (n === 0) await page.reload();
        return n;
      },
      { timeout: 120_000 * SLOW, intervals: [3000] },
    )
    .toBeGreaterThanOrEqual(1)
    .catch(async (e: unknown) => {
      const inv = (await (await page.request.get('/v1/investigations?limit=50')).json()) as { items: { investigation_id: string; status: string; stage: string; finding_id: string }[] };
      const queue = await (await page.request.get('/v1/escalations?state=pending')).text();
      console.log(`[approvals] investigations: ${inv.items.map((i) => `${i.investigation_id}:${i.status}/${i.stage}`).join(', ')}; queue: ${queue.slice(0, 400)}`);
      throw e;
    });
  const before = await approve.count();
  await approve.first().click();
  const dialog = page.getByRole('alertdialog');
  await expect(dialog).toContainText('permission to try, not a guarantee');
  await dialog.getByRole('button', { name: 'Approve' }).click();
  await expect(page.getByTestId('decision-outcome')).toContainText('Approved');
  await expect.poll(async () => approve.count(), { timeout: 30_000 }).toBe(before - 1);
});

test('demo: the Inference page shows the default posture, providers, roles and usage from the runtime; Runtime renders its problems and store', async ({ page }) => {
  test.setTimeout(240_000 * SLOW);
  await page.goto('/inference');
  await expect(page.getByTestId('inference-posture')).toContainText(/Default posture: no external inference\.|External inference is possible\./);
  await expect(page.locator('tr[data-provider]').first()).toBeVisible();
  await expect(page.getByRole('heading', { name: 'Roles' })).toBeVisible();
  await expect(page.getByTestId('demo-inference-note')).toBeVisible();
  await expect
    .poll(
      async () => {
        const n = await page.getByRole('table').filter({ hasText: 'Estimated cost' }).locator('tbody tr').count();
        if (n === 0) await page.reload();
        return n;
      },
      { timeout: 120_000 * SLOW, intervals: [3000] },
    )
    .toBeGreaterThan(0);
  if (SLOW > 1) console.log(`SUPERFLUID-USAGE ${(await page.getByRole('table').filter({ hasText: 'Estimated cost' }).textContent()) ?? ''}`);
  await page.goto('/runtime');
  const problems = page.getByTestId('runtime-problems');
  await expect(problems).toBeVisible();
  await expect(problems.locator('[data-problem-group] li').first()).toBeVisible();
  await expect(page.getByTestId('runtime-store')).toContainText('WAL size');
});

test('demo: egress policy on the real daemon: a confirmed new rule, a removal that names the output it cuts off, and the Runtime problem', async ({ page, demo }) => {
  test.setTimeout(240_000);
  const rev0 = await egressRevision(page);
  await page.goto('/settings/egress');
  const editor = page.getByTestId('egress-editor');
  await editor.getByRole('button', { name: 'Add a rule' }).click();
  const form = editor.getByTestId('egress-form');
  await form.getByLabel(/^Host/).fill('kafka-1.internal');
  await form.getByLabel('Address class').selectOption('private');
  await form.getByLabel(/^Transports/).fill('kafka');
  await form.getByLabel(/^Ports/).fill('9093');
  await form.getByRole('button', { name: 'Add to the allowlist' }).click();
  await editor.getByRole('button', { name: /Review the change/ }).click();
  let review = editor.getByTestId('egress-review');
  await expect(review.getByTestId('egress-widening')).toBeVisible();
  const apply = review.getByRole('button', { name: 'Confirm widening and apply' });
  await expect(apply).toBeDisabled();
  await review.getByTestId('confirm-widening').getByRole('checkbox').check();
  await apply.click();
  await expect(page.getByText('Egress policy applied').last()).toBeVisible({ timeout: 30_000 });
  const rev1 = await egressRevisionAfter(page, rev0);
  await page.goto('/settings/egress');
  const policy = (await (await page.request.get('/v1/egress')).json()) as { allow: { host?: string; ports?: number[] }[] };
  const loop = policy.allow.find((r) => r.host === '127.0.0.1')!;
  const receiverPort = Number(new URL(demo.receiver).port);
  const keep = (loop.ports ?? []).filter((p) => p !== receiverPort);
  const rules = page.getByTestId('egress-rules').locator('[data-rule]');
  await rules.filter({ hasText: '127.0.0.1' }).first().getByRole('button', { name: /Remove/ }).click();
  await page.getByTestId('egress-editor').getByRole('button', { name: 'Add a rule' }).click();
  const narrow = page.getByTestId('egress-form');
  await narrow.getByLabel(/^Host/).fill('127.0.0.1');
  await narrow.getByLabel('Address class').selectOption('loopback');
  await narrow.getByLabel(/^Ports/).fill(keep.join(', '));
  await narrow.getByRole('button', { name: 'Add to the allowlist' }).click();
  await page.getByTestId('egress-editor').getByRole('button', { name: /Review the change/ }).click();
  const blocked = page.getByTestId('egress-blocked');
  await expect(blocked).toContainText('would be cut off');
  await expect(blocked).toContainText('Output');
  await expect(blocked).not.toContainText('Inference provider');
  review = page.getByTestId('egress-review');
  await applyReviewed(page);
  await egressRevisionAfter(page, rev1);
});

test('demo: after the egress change, the Runtime page shows the output.not_approved problem', async ({ page }) => {
  test.setTimeout(240_000);
  await page.goto('/findings?status=open');
  const open = page.locator('tbody tr[data-finding-id]').first();
  await open.getByRole('link').first().click();
  await page.getByLabel('Status controls').getByRole('button', { name: /Acknowledge/ }).click();
  await expect(page.getByLabel('Status controls')).toContainText('Acknowledged');
  await expect
    .poll(
      async () => {
        await page.goto('/runtime');
        await page.getByTestId('runtime-problems').waitFor({ timeout: 10_000 }).catch(() => undefined);
        return page.getByTestId('runtime-problems').locator('[data-kind="output.not_approved"]').count();
      },
      { timeout: 60_000, intervals: [3000] },
    )
    .toBeGreaterThan(0);
});

test('demo: cutting off the inference provider is allowed, named in the review, and unmistakable on the Inference page', async ({ page }) => {
  test.setTimeout(240_000);
  const rev = await egressRevision(page);
  await page.goto('/settings/egress');
  const rules = page.getByTestId('egress-rules').locator('[data-rule]');
  await rules.filter({ hasText: '127.0.0.1' }).first().getByRole('button', { name: /Remove/ }).click();
  await page.getByTestId('egress-editor').getByRole('button', { name: /Review the change/ }).click();
  const blocked = page.getByTestId('egress-blocked');
  await expect(blocked.locator('[data-component="inference_provider"]')).toContainText('Every call to this inference provider will fail closed');
  await applyReviewed(page);
  await egressRevisionAfter(page, rev);
  await expect
    .poll(
      async () => {
        await page.goto('/inference');
        await page.locator('tr[data-provider]').first().waitFor({ timeout: 10_000 }).catch(() => undefined);
        return page.getByTestId('provider-egress-denied').count();
      },
      { timeout: 60_000, intervals: [3000] },
    )
    .toBeGreaterThan(0);
  await expect(page.getByTestId('provider-egress-denied').first()).toContainText('Refused by the egress policy: every call fails closed');
  await expect(page.getByTestId('provider-egress-denied').first().getByRole('link', { name: 'Review the egress allowlist' })).toHaveAttribute('href', '/settings/egress');
});

test('demo: testing a provider at a different endpoint runs without the stored credential and says so', async ({ page }) => {
  await page.goto('/inference');
  const row = page.locator('tr[data-provider]').first();
  await expect(row).toBeVisible();
  const id = (await row.getAttribute('data-provider')) ?? '';
  await row.getByRole('button', { name: `Test provider ${id}` }).click();
  const dlg = page.getByRole('dialog', { name: `Test provider ${id}` });
  await dlg.getByLabel('Endpoint').fill('http://127.0.0.1:9/v1');
  await dlg.getByRole('button', { name: 'Test the proposed endpoint' }).click();
  const cred = dlg.getByTestId('provider-test-credential');
  await expect(cred).toBeVisible({ timeout: 30_000 });
  const use = await cred.getAttribute('data-use');
  expect(['not_configured', 'withheld']).toContain(use);
  if (use === 'withheld') await expect(cred).toContainText('Tested without the stored credential because');
  await expect(dlg.getByTestId('provider-test-result')).toContainText('Egress');
  if (base.info().project.name === 'chromium') await page.screenshot({ path: 'test-results/demo-provider-test.png' });
});

test('demo: the output form renders every published type from its schema (no raw JSON) and adds PagerDuty end to end with the egress confirmation', async ({ page, demo }) => {
  test.setTimeout(240_000 * SLOW);
  const { form, typeSelect, options } = await openAddOutput(page);
  const values = options.map((o) => o.value);
  for (const t of ['webhook', 'slack', 'otlp', 'pagerduty', 'splunk', 'teams', 'opsgenie', 'elasticsearch', 'jira', 'servicenow', 'syslog', 'email']) expect(values).toContain(t);
  for (const o of options) {
    await typeSelect.selectOption(o.value);
    expect(o.label.replace(`(${o.value})`, '').trim().length, `${o.value}: readable name`).toBeGreaterThan(2);
    await chooseVariants(form);
    await expect(form.locator('[data-kind="json"]'), `${o.value}: raw JSON fields`).toHaveCount(0);
  }
  await typeSelect.selectOption('pagerduty');
  await form.getByLabel(/^Id/).fill('pd-demo');
  await form.locator('[data-kind="secret"] input').first().fill('secret://pd-routing-key');
  await form.getByLabel(/^API base URL/).fill(new URL(demo.receiver).origin);
  const dry = page.waitForResponse((r) => r.url().endsWith('/v1/outputs') && r.request().method() === 'POST');
  await page.getByRole('button', { name: 'Validate' }).click();
  const res = await dry;
  const body = (await res.json()) as { report?: { valid?: boolean; errors?: unknown[] }; egress_widening?: { kind: string }[] };
  console.log(`[pagerduty-add] POST /v1/outputs (dry run) ${res.request().postData() ?? ''} -> ${String(res.status())} ${JSON.stringify(body).slice(0, 1500)}`);
  await expect(form.locator('[data-field] .text-danger-fg')).toHaveCount(0);
  if (body.report?.valid === false) {
    await expect(form.getByText('This change is not valid and cannot be applied.')).toBeVisible();
    await expect(form.getByText(/pd-demo/).first()).toBeVisible();
    await expect(page.getByRole('button', { name: 'Add output' }).last()).toBeDisabled();
    if (base.info().project.name === 'chromium') await page.screenshot({ path: 'test-results/demo-pagerduty-refused.png' });
    return;
  }
  const confirm = form.getByTestId('trust-boundary-confirmation');
  if (await confirm.count()) {
    await confirm.getByRole('checkbox', { name: /I understand that findings/ }).check();
    if (await confirm.getByTestId('ack-boundary').count()) await confirm.getByTestId('ack-boundary').getByRole('checkbox').check();
  }
  const add = page.getByRole('button', { name: 'Add output' }).last();
  const widen = form.getByTestId('resource-egress-widening');
  if (!(await widen.count())) await add.click();
  await expect(widen.locator('[data-kind="output_added"]')).toBeVisible();
  await expect(add).toBeDisabled();
  await widen.getByTestId('confirm-widening').getByRole('checkbox').check();
  await add.click();
  await expect(page.getByText('The output was added')).toBeVisible();
  const card = page.getByRole('region', { name: 'Output pd-demo' });
  await expect(card.getByTestId('output-ceiling')).toContainText('Classification ceiling: Public.');
  await expect(card.getByTestId('output-test-note')).toContainText('Opens a test alert in PagerDuty');
});

test('demo: the source form lists the nine mapping presets', async ({ page }) => {
  await page.goto('/sources');
  await page.getByRole('button', { name: /Add source/ }).click();
  const form = page.getByTestId('resource-form');
  await form.getByLabel('Type', { exact: true }).selectOption('http');
  await form.locator('[data-field="/mapping"] > div select').selectOption({ label: 'Preset' });
  const preset = form.locator('[data-field="/mapping/preset"] select');
  const values = await preset.locator('option').evaluateAll((os) => os.map((o) => (o as HTMLOptionElement).value).filter(Boolean));
  expect(values).toEqual(['zeek', 'suricata', 'cef', 'leef', 'cloudtrail', 'kubernetes_audit', 'windows_event', 'osquery', 'falco']);
  if (base.info().project.name === 'chromium') await page.screenshot({ path: 'test-results/demo-source-presets.png' });
});
