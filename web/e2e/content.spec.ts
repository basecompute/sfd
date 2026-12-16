import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { execFileSync } from 'node:child_process';
import { BACKEND, expect, SEED, signIn, test } from './support/test';

test.describe('hostile content', () => {
  test.use({ scenario: 'hostile' });

  test('renders script, links, bidi overrides and megabyte strings inertly', async ({ page }) => {
    const dialogs: string[] = [];
    page.on('dialog', (d) => {
      dialogs.push(d.message());
      void d.dismiss();
    });
    await signIn(page, 'admin');
    await page.goto('/findings');
    const row = page.locator('tr[data-finding-id="fnd_hostile_1"]');
    await expect(row).toBeVisible();
    await expect(row).toContainText('<script>window.__pwned=1</script>');
    await expect(row).toContainText('⟨U+202E⟩');
    expect(await row.textContent()).not.toContain('\u202E');

    await row.getByRole('link').first().click();
    const main = page.locator('main');
    await expect(page.getByRole('heading', { level: 1 })).toContainText('<img src=x onerror=');
    expect(await main.locator('script, iframe, img:not([src="/favicon.svg"]), b').count()).toBe(0);
    await expect(main.locator('a[href^="javascript:"]')).toHaveCount(0);
    // The javascript: URL is an external incident's link, folded away until opened.
    await page.locator('summary', { hasText: 'External incidents' }).click();
    await expect(page.getByText('(not a web link; not opened)').first()).toBeVisible();
    await page.locator('summary', { hasText: 'Related entities' }).click();
    await expect(page.getByRole('link', { name: /host_042⟨U\+200B⟩/ }).first()).toBeVisible();
    const summary = page.getByLabel('Summary');
    expect((await summary.textContent())!.length).toBeLessThan(5000);
    await expect(page.getByRole('button', { name: /Show full value \(1\.1 M characters\)/ })).toBeVisible();
    expect(await page.evaluate(() => window.__pwned)).toBeUndefined();
    expect(dialogs).toEqual([]);
  });
});

test('the production build references no external origin', () => {
  const out = execFileSync('node', ['scripts/check-dist.mjs'], { encoding: 'utf8' });
  expect(out).toContain('dist check passed');
  // Belt and braces: no http(s) URL outside the allowlisted inert identifiers.
  const dist = join(process.cwd(), 'dist', 'assets');
  const hosts = new Set<string>();
  for (const f of readdirSync(dist)) {
    for (const m of readFileSync(join(dist, f), 'utf8').matchAll(/https?:\/\/([a-z0-9.-]+\.[a-z]{2,})/gi)) hosts.add(m[1]!.toLowerCase());
  }
  const allowed = ['www.w3.org', 'json-schema.org', 'react.dev', 'reactjs.org', 'tanstack.com', 'tailwindcss.com', 'echarts.apache.org', 'github.com', 'ns.adobe.com', 'purl.org', 'xmlns.com'];
  expect([...hosts].filter((h) => !allowed.includes(h))).toEqual([]);
});

test('evidence containing markup is shown as text', async ({ page }) => {
  await signIn(page, 'operator');
  await page.goto(`/findings/${SEED.network}`);
  const ev = page.locator(`#ev-${SEED.scriptEvidence}`);
  await expect(ev).toBeVisible();
  if (BACKEND === 'real') await expect(ev).toContainText('<script>alert(1)</script>');
  expect(await page.locator('main script').count()).toBe(0);
  if (BACKEND === 'mock') await expect(page.getByText(/Excerpt no longer available|No excerpt is stored|Expired/).first()).toBeVisible();
  await expect(page.getByText(/Excerpt withheld/)).toHaveCount(0);
});

test('runs under the strict CSP across every page without violations', async ({ page }) => {
  // The guard fixture fails the test on any CSP report or in-page violation event.
  await signIn(page, 'admin');
  const pages = ['/', '/findings', `/findings/${SEED.network}`, `/findings/${SEED.compute}`, '/entities', `/entities/${SEED.entity[0]}/${SEED.entity[1]}`, '/sources', `/sources/${SEED.source}`, '/packs', `/packs/${SEED.pack}`, '/integrations', '/runtime', '/settings/users', '/settings/tokens', '/settings/configuration', '/settings/audit', '/account', '/getting-started'];
  if (BACKEND === 'mock') pages.push('/monitors/inference-throughput-degradation');
  if (BACKEND === 'real') pages.push('/investigations', '/investigations/approvals', '/inference');
  for (const path of pages) {
    await page.goto(path);
    await expect(page.locator('main h1').first()).toBeVisible();
  }
  await page.goto('/');
  await expect(page.locator('[data-chart] canvas')).toBeVisible();
  await page.getByRole('button', { name: 'Show data table' }).click();
  await page.goto(`/sources/${SEED.source}`);
  await page.getByRole('button', { name: 'Test and preview' }).click();
  await expect(page.getByText(/Test passed\.|Connected, but the test failed\.|Could not connect\./)).toBeVisible();
  if (BACKEND === 'mock') await expect(page.getByLabel('Sample events')).toContainText('<script>alert(1)</script>.example');
  await page.goto('/sources');
  await page.getByRole('button', { name: 'Add source' }).click();
  await expect(page.getByTestId('resource-form')).toBeVisible();
  await page.keyboard.press('Escape');
  await page.keyboard.press('?');
  await expect(page.getByRole('dialog', { name: 'Keyboard shortcuts' })).toBeVisible();
});
