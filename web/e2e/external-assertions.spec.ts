import { BACKEND, expect, shot, signIn, test } from './support/test';

const HELD = BACKEND === 'real' ? 'fnd_fixture_net_1' : 'fnd_exfil_1013';

test('a held external report is flagged in the inbox, filterable, and confirmed only by an operator action', async ({ page }) => {
  test.skip(BACKEND === 'demo', 'mock and UI test server');
  await signIn(page, 'operator');
  await page.goto('/findings');
  const row = page.locator(`tr[data-finding-id="${HELD}"]`);
  await expect(row.getByTestId('external-assertion-flag')).toHaveText(/External system reports resolved: confirm/);
  await page.getByRole('button', { name: /^Filter/ }).click();
  await page.getByTestId('filter-external').check();
  await page.keyboard.press('Escape');
  await expect(page.locator('tr[data-finding-id]')).toHaveCount(await page.getByTestId('external-assertion-flag').count());
  await expect(row).toBeVisible();
  if (BACKEND === 'mock') await expect(page.locator('tr[data-finding-id="fnd_beacon_1012"]')).toHaveCount(0);
  await expect(page.getByText(/with an external report to confirm, among the loaded findings/)).toBeVisible();

  await page.goto(`/findings/${HELD}`);
  const card = page.getByTestId('external-assertions');
  await expect(card).toContainText('Claims made by other tools, not verified facts');
  const held = card.getByTestId('external-assertion-pending');
  await expect(held).toContainText('this finding is resolved. That has not been applied.');
  await expect(card.locator('[data-assertion-state="pending"]').first()).toContainText(/reported “Resolved”/);
  await expect(card.locator('[data-assertion-state="pending"]').first()).toContainText(/about revision \d+/);
  await shot(page, 'external-assertion');
  await held.getByTestId('external-confirm-resolve').click();
  await expect(page.getByTestId('external-assertion-settled').first()).toBeVisible();
  await expect(card.getByTestId('external-assertion-pending')).toHaveCount(0);
});

test('a report refused as a replay is shown as refused, not as something to confirm', async ({ page }) => {
  test.skip(BACKEND !== 'mock', 'the mock seeds a replayed report');
  await signIn(page, 'operator');
  await page.goto('/findings');
  await expect(page.locator('tr[data-finding-id="fnd_beacon_1012"]').getByTestId('external-assertion-flag')).toHaveCount(0);
  await page.goto('/findings/fnd_beacon_1012');
  const card = page.getByTestId('external-assertions');
  await expect(card.getByTestId('external-assertion-refused')).toContainText('Refused, not trusted: its status signature had already been used (a replay). Nothing to confirm.');
  await expect(card.getByTestId('external-assertion-pending')).toHaveCount(0);
  await expect(card.getByTestId('external-confirm-resolve')).toHaveCount(0);
});

test('a viewer sees the report but cannot act on it', async ({ page }) => {
  test.skip(BACKEND === 'demo', 'mock and UI test server');
  await signIn(page, 'viewer');
  await page.goto(`/findings/${HELD}`);
  await expect(page.getByTestId('external-assertion-pending')).toBeVisible();
  await expect(page.getByTestId('external-confirm-resolve')).toHaveCount(0);
});
