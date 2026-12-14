/** Shared end-to-end fixtures. */
import { spawnGroup, stopGroup } from './procs';
import AxeBuilder from '@axe-core/playwright';
import { expect, test as base, request as pwRequest, type APIRequestContext, type Page, type TestInfo } from '@playwright/test';
import type { ChildProcess } from 'node:child_process';
import { resolve } from 'node:path';

export const PASSWORD = 'correct horse battery staple';
export const BACKEND = (process.env.E2E_BACKEND ?? 'mock') as 'mock' | 'real' | 'demo';
export const API = `http://127.0.0.1:${process.env.MOCK_API_PORT ?? '4311'}`;
export const REAL_SERVER = process.env.SFD_UI_TEST_SERVER ?? resolve(process.cwd(), '../target/debug/examples/ui_test_server');

declare global {
  interface Window {
    __cspViolations?: string[];
    __pwned?: unknown;
  }
}

/** Ids of seeded data, per backend. */
export type Seed = {
  /** A network-security finding with facts, hypotheses and evidence (one restricted). */
  network: string;
  compute: string;
  ackable: string;
  deadDelivery: string;
  staleSource: string;
  source: string;
  entity: [string, string];
  pack: string;
  packLabel: string;
  scriptEvidence: string;
};

export const MOCK_SEED: Seed = {
  network: 'fnd_exfil_1013',
  compute: 'fnd_thermal_n1',
  ackable: 'fnd_vol_1013',
  deadDelivery: 'fnd_exfil_1013',
  staleSource: 'prometheus-dc1',
  source: 'zeek-office',
  entity: ['host', '10.0.0.13'],
  pack: 'network-security',
  packLabel: 'Network security',
  scriptEvidence: 'ev_dest_77',
};

export const REAL_SEED: Seed = {
  network: 'fnd_fixture_net_1',
  compute: 'fnd_fixture_infra_1',
  ackable: 'fnd_fixture_infra_2',
  deadDelivery: 'fnd_fixture_net_1',
  staleSource: 'node-metrics',
  source: 'zeek-office',
  entity: ['host', 'host_042'],
  pack: 'network-security',
  packLabel: 'Network security',
  scriptEvidence: 'ev_fixture_001',
};

export const SEED = BACKEND === 'real' ? REAL_SEED : MOCK_SEED;

/** Skips the current test unless it runs against the mock (it needs scenario controls). */
export function mockOnly(reason: string) {
  test.skip(BACKEND !== 'mock', `mock only: ${reason}`);
}

export async function control(request: APIRequestContext, path: string, body: unknown = {}) {
  const res = await request.post(`${API}/__test/${path}`, { data: body });
  expect(res.ok(), `test control ${path}`).toBeTruthy();
  return res.json() as Promise<unknown>;
}

export async function shot(page: Page, name: string) {
  if (base.info().project.name !== 'chromium') return;
  await page.screenshot({ path: `test-results/${name}.png` });
}

export async function signIn(page: Page, username: string, password = PASSWORD) {
  try {
    await page.goto('/sign-in');
  } catch {
    await page.waitForLoadState();
    await page.goto('/sign-in');
  }
  await page.getByLabel('Username').fill(username);
  await page.getByLabel('Password', { exact: true }).fill(password);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page.getByRole('navigation', { name: 'Primary' })).toBeVisible();
  await expect(page.locator('[data-connection="live"]')).toBeVisible({ timeout: 15_000 });
}

export async function axe(page: Page) {
  await page.mouse.move(0, 0);
  await page.waitForTimeout(250);
  const results = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa']).analyze();
  const summary = results.violations.map((v) => `${v.id} (${v.impact ?? '?'}): ${v.help} - ${v.nodes.slice(0, 3).map((n) => n.target.join(' ')).join(' | ')}`);
  expect(summary, 'axe violations').toEqual([]);
}

/** Text of every visible form control or button that is clipped by its own box. */
export async function clippedControls(page: Page): Promise<string[]> {
  return page.evaluate(() => {
    const out: string[] = [];
    const visible = (el: Element) => {
      const r = el.getBoundingClientRect();
      const st = getComputedStyle(el);
      return r.width > 0 && r.height > 0 && st.visibility !== 'hidden' && st.display !== 'none';
    };
    const measure = (text: string, el: Element) => {
      const c = document.createElement('canvas').getContext('2d');
      if (!c) return 0;
      const st = getComputedStyle(el);
      c.font = `${st.fontStyle} ${st.fontWeight} ${st.fontSize} ${st.fontFamily}`;
      return c.measureText(text).width;
    };
    for (const el of Array.from(document.querySelectorAll('select'))) {
      if (!visible(el)) continue;
      const opt = el.selectedOptions[0];
      if (!opt) continue;
      const st = getComputedStyle(el);
      const room = el.clientWidth - parseFloat(st.paddingLeft) - parseFloat(st.paddingRight);
      if (measure(opt.text, el) > room + 1) out.push(`select #${el.id || el.name}: "${opt.text}"`);
    }
    for (const el of Array.from(document.querySelectorAll('button, a[role="button"], label, input[type="text"], input[type="search"]'))) {
      if (!visible(el)) continue;
      if (el instanceof HTMLInputElement) {
        if (el.value && el.scrollWidth > el.clientWidth + 1 && document.activeElement !== el) out.push(`input #${el.id}: "${el.value}"`);
        continue;
      }
      // Truncation by design (e.g. long untrusted titles) is marked with .truncate and has the full value on demand.
      if (el.closest('.truncate')) continue;
      if (el.scrollWidth > el.clientWidth + 1 && getComputedStyle(el).overflowX !== 'visible') out.push(`${el.tagName.toLowerCase()}: "${(el.textContent ?? '').trim().slice(0, 60)}"`);
    }
    return out;
  });
}

type RealServer = { proc: ChildProcess; baseUrl: string; setupToken: string | null; info: Record<string, unknown> };

async function startRealServer(tailRate = 'moderate', roles: { tail?: string | null; approval?: string | null } = {}): Promise<RealServer> {
  const cred = (u: string) => `${u}:${PASSWORD}`;
  const args = ['--port', '0', '--tail-rate', tailRate, ...(roles.tail ? ['--tail-role', roles.tail] : []), ...(roles.approval ? ['--approval-role', roles.approval] : [])];
  const { proc, output } = spawnGroup(REAL_SERVER, args, {
    env: { ...process.env, SFD_UI_ADMIN: cred('admin'), SFD_UI_OPERATOR: cred('operator'), SFD_UI_VIEWER: cred('viewer') },
  });
  const started = await new Promise<{ base_url: string; setup_token?: string | null } & Record<string, unknown>>((resolveUrl, reject) => {
    const timer = setTimeout(() => reject(new Error(`ui_test_server did not start: ${output().slice(-1000)}`)), 30_000);
    const check = () => {
      const lines = output().split('\n');
      lines.pop();
      const line = lines.find((l) => l.trim().startsWith('{'));
      if (line) {
        clearTimeout(timer);
        proc.stdout?.off('data', check);
        resolveUrl(JSON.parse(line) as { base_url: string; setup_token?: string | null } & Record<string, unknown>);
      }
    };
    proc.stdout?.on('data', check);
    proc.on('exit', (code) => reject(new Error(`ui_test_server exited (${String(code)}): ${output().slice(-1000)}`)));
  });
  return { proc, baseUrl: started.base_url, setupToken: started.setup_token ?? null, info: started };
}

/** An authenticated API client for setting up situations through the real API itself. */
export async function apiAs(baseUrl: string, username: string): Promise<{ ctx: APIRequestContext; csrf: string }> {
  const ctx = await pwRequest.newContext({ baseURL: baseUrl, extraHTTPHeaders: { Origin: baseUrl } });
  const res = await ctx.post('/v1/auth/login', { data: { username, password: PASSWORD } });
  expect(res.ok(), 'API sign-in').toBeTruthy();
  const s = (await res.json()) as { csrf_token: string };
  return { ctx, csrf: s.csrf_token };
}

const realSetupTokens = new Map<string, string | null>();
const realServerInfo = new Map<string, Record<string, unknown>>();

type Fixtures = {
  scenario: string;
  tailRate: string;
  tailRole: string | null;
  approvalRole: string | null;
  scenarioOptions: Record<string, unknown>;
  upstream: string;
  setupToken: string | null;
  serverInfo: Record<string, unknown>;
  guard: undefined;
  produceFinding: (over?: Record<string, unknown>) => Promise<{ finding_id: string | null; title: string | null }>;
};

export const test = base.extend<Fixtures>({
  scenario: ['seeded', { option: true }],
  tailRate: ['moderate', { option: true }],
  tailRole: [null, { option: true }],
  approvalRole: [null, { option: true }],
  scenarioOptions: [{}, { option: true }],
  upstream: async ({ request, scenario, scenarioOptions, tailRate, tailRole, approvalRole, baseURL }, use, testInfo: TestInfo) => {
    if (BACKEND === 'real') {
      if (scenario !== 'seeded') testInfo.skip(true, `mock only: scenario ${scenario}`);
      const server = await startRealServer(tailRate, { tail: tailRole, approval: approvalRole });
      realSetupTokens.set(testInfo.testId, server.setupToken);
      realServerInfo.set(testInfo.testId, server.info);
      await request.post(`${baseURL!}/__gateway/upstream`, { data: { url: server.baseUrl } });
      await use(server.baseUrl);
      await stopGroup(server.proc);
      return;
    }
    await control(request, 'reset', { scenario, ...scenarioOptions });
    if (tailRole || approvalRole) await control(request, 'access', { ...(tailRole ? { tail: tailRole } : {}), ...(approvalRole ? { approval: approvalRole } : {}) });
    await use(API);
  },
  setupToken: async ({ upstream }, use, testInfo: TestInfo) => {
    expect(upstream).toBeTruthy();
    await use(BACKEND === 'real' ? (realSetupTokens.get(testInfo.testId) ?? null) : 'setup-token-123');
  },
  serverInfo: async ({ upstream }, use, testInfo: TestInfo) => {
    expect(upstream).toBeTruthy();
    await use(BACKEND === 'real' ? (realServerInfo.get(testInfo.testId) ?? {}) : {});
  },
  produceFinding: async ({ request, upstream }, use) => {
    await use(async (over = {}) => {
      if (BACKEND === 'mock') {
        const f = (await control(request, 'findings', over)) as { finding_id: string; title: string };
        return { finding_id: f.finding_id, title: f.title };
      }
      const { ctx, csrf } = await apiAs(upstream, 'admin');
      const res = await ctx.post('/v1/diagnostics/synthetic-finding', { data: {}, headers: { 'X-CSRF-Token': csrf } });
      expect(res.ok(), 'synthetic check').toBeTruthy();
      const r = (await res.json()) as { finding_id?: string | null };
      await ctx.dispose();
      return { finding_id: r.finding_id ?? null, title: '[SYNTHETIC TEST]' };
    });
  },
  guard: [
    async ({ page, request, upstream, baseURL }, use) => {
      expect(upstream).toBeTruthy();
      await request.post(`${baseURL!}/__gateway/api-up`);
      await request.post(`${baseURL!}/__csp/reset`);
      const foreign: string[] = [];
      page.on('request', (r) => {
        const u = new URL(r.url());
        if (u.origin !== new URL(baseURL!).origin && !u.protocol.startsWith('data') && !u.protocol.startsWith('blob')) foreign.push(r.url());
      });
      await page.addInitScript(() => {
        window.__cspViolations = [];
        document.addEventListener('securitypolicyviolation', (e) => {
          window.__cspViolations!.push(`${e.violatedDirective} ${e.blockedURI} ${e.sourceFile}:${String(e.lineNumber)}`);
        });
      });
      await use(undefined);
      const inPage = await page.evaluate(() => window.__cspViolations ?? []).catch(() => [] as string[]);
      const reports = (await (await request.get(`${baseURL!}/__csp/reports`)).json()) as unknown[];
      expect(inPage, 'CSP violations seen in the page').toEqual([]);
      expect(reports, 'CSP violation reports').toEqual([]);
      expect(foreign, 'requests to other origins').toEqual([]);
      if (BACKEND === 'mock') {
        const violations = (await (await request.get(`${API}/__test/contract-violations`)).json()) as unknown[];
        expect(violations, 'OpenAPI contract violations (mock)').toEqual([]);
      }
    },
    { auto: true },
  ],
});

export { expect };
