import { BACKEND, control, expect, mockOnly, SEED, signIn, test } from './support/test';

test('disconnected state with timestamps, then reconnect and resume without duplicates @tablet', async ({ page, request, produceFinding }) => {
  await signIn(page, 'viewer');
  await page.goto(BACKEND === 'real' ? '/findings?test=include' : '/findings');
  const table = page.getByRole('table', { name: 'Findings' });
  await expect(table).toBeVisible();
  const before = await table.locator('tbody tr[data-finding-id]').count();

  await request.post('/__gateway/api-down');
  const indicator = page.locator('[data-connection]');
  await expect(indicator).toHaveAttribute('data-connection', /reconnecting|offline/, { timeout: 60_000 });
  await expect(indicator).toContainText(/Reconnecting|Disconnected/);
  await expect(page.locator('[data-stale]').first()).toContainText('Not live');
  await expect(page.locator('[data-stale]').first()).toContainText(/connection lost at/);
  await expect(page.locator('[data-freshness]').first()).toContainText('Updated');

  const created = await produceFinding({ finding_id: 'fnd_during_outage', title: 'Produced while disconnected', severity: 'medium' });

  await request.post('/__gateway/api-up');
  await page.getByRole('button', { name: 'Retry now' }).click().catch(() => undefined);
  await expect(indicator).toHaveAttribute('data-connection', 'live', { timeout: 30_000 });
  await expect(page.locator('[data-stale]')).toHaveCount(0);
  await expect(page.getByText(/1 new finding/)).toBeVisible({ timeout: 20_000 });
  await page.keyboard.press('n');
  if (created.finding_id) await expect(table.locator(`tr[data-finding-id="${created.finding_id}"]`)).toHaveCount(1);
  const ids = await table.locator('tbody tr[data-finding-id]').evaluateAll((rows) => rows.map((r) => r.getAttribute('data-finding-id')));
  expect(new Set(ids).size).toBe(ids.length);
  expect(ids.length).toBe(before + 1);
});

test('history reset: the client takes a fresh snapshot', async ({ page, request }) => {
  mockOnly('needs the server to drop change history');
  await signIn(page, 'viewer');
  await page.goto('/findings');
  await expect(page.getByRole('table', { name: 'Findings' })).toBeVisible();
  await request.post('/__gateway/api-down');
  await expect(page.locator('[data-connection]')).toHaveAttribute('data-connection', /reconnecting|offline/, { timeout: 15_000 });
  await control(request, 'findings', { finding_id: 'fnd_after_reset', title: 'Created before history was truncated' });
  await control(request, 'stream/truncate-history');
  await request.post('/__gateway/api-up');
  await page.getByRole('button', { name: 'Retry now' }).click().catch(() => undefined);
  await expect(page.locator('[data-connection]')).toHaveAttribute('data-connection', 'live', { timeout: 20_000 });
  await expect(page.getByText(/1 new finding/)).toBeVisible({ timeout: 20_000 });
});

test('stale and failing sources are flagged', async ({ page }) => {
  await signIn(page, 'admin');
  await page.goto('/');
  const freshness = page.getByRole('table', { name: 'Source freshness and ingestion lag' }).first();
  await expect(freshness.getByRole('row', { name: new RegExp(SEED.staleSource) })).toContainText(/Failing|Stale/);
  await expect(freshness.getByRole('row', { name: new RegExp(SEED.staleSource) })).toContainText(/Federated|Scheduled|Live stream/);
  await page.goto('/sources');
  await expect(page.getByRole('row', { name: new RegExp(SEED.staleSource) })).toContainText(/Failing|Stale/);
  await expect(page.getByRole('row', { name: new RegExp(SEED.staleSource) }).locator('td').last()).not.toHaveText('—');
});

test('a source going quiet turns stale on the overview without a reload', async ({ page, request }) => {
  mockOnly('needs a source to go quiet on demand');
  await signIn(page, 'admin');
  await page.goto('/');
  const freshness = page.getByRole('table', { name: 'Source freshness and ingestion lag' });
  await expect(freshness.getByRole('row', { name: /zeek-office/ })).toContainText('Live');
  await control(request, 'sources/zeek-office', { last_event_at: new Date(Date.now() - 2 * 3600_000).toISOString(), events_per_second: 0 });
  await expect(freshness.getByRole('row', { name: /zeek-office/ })).toContainText('Stale');
  await expect(freshness.getByRole('row', { name: /zeek-office/ })).toContainText('2 h ago');
});

test.describe('empty inbox', () => {
  test.use({ scenario: 'empty' });
  test('shows coverage and source state instead of reassurance', async ({ page }) => {
    await signIn(page, 'viewer');
    await expect(page.getByTestId('no-findings-coverage')).toContainText('No open findings. That is not the same as safe.');
    await expect(page.getByTestId('no-findings-coverage')).toContainText('detectors cannot run');
    await page.goto('/findings');
    await expect(page.getByText('No active findings.')).toBeVisible();
    const coverage = page.getByTestId('coverage-summary');
    await expect(coverage).toContainText('An empty list is not an all-clear.');
    await expect(coverage).toContainText('1 detectors cannot run');
    await expect(coverage).toContainText('stale');
    await expect(page.getByText(/all clear|you're safe|nothing to worry/i)).toHaveCount(0);
  });
});
