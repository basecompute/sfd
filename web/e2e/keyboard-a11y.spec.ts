import { axe, BACKEND, clippedControls, expect, SEED, signIn, test } from './support/test';

test('keyboard-only triage @tablet', async ({ page, browserName }) => {
  await signIn(page, 'operator');
  await page.goto('/findings');
  await expect(page.getByRole('table', { name: 'Findings' })).toBeVisible();
  await page.keyboard.press(browserName === 'webkit' ? 'Alt+Tab' : 'Tab');
  await expect(page.getByRole('link', { name: 'Skip to main content' })).toBeFocused();

  await page.locator('body').click({ position: { x: 5, y: 600 } });
  await page.keyboard.press('j');
  await expect(page.locator('tr[data-selected] a[data-row-link]')).toBeFocused();
  const first = await page.locator('tr[data-selected]').getAttribute('data-finding-id');
  await page.keyboard.press('j');
  const second = await page.locator('tr[data-selected]').getAttribute('data-finding-id');
  expect(second).not.toBe(first);
  await page.keyboard.press('k');
  await expect(page.locator('tr[data-selected]')).toHaveAttribute('data-finding-id', first!);

  await page.keyboard.press('a');
  await expect(page.locator(`tr[data-finding-id="${first!}"]`)).toContainText('Acknowledged');
  await page.keyboard.press('Enter');
  await expect(page).toHaveURL(new RegExp(`/findings/${first!}$`));
  await expect(page.getByLabel('Status controls')).toContainText('Acknowledged');
  await page.keyboard.press('r');
  await expect(page.getByLabel('Status controls')).toContainText('Resolved');
  await page.keyboard.press('Escape');
  await expect(page).toHaveURL(/\/findings$/);

  await page.locator('body').click({ position: { x: 5, y: 600 } });
  await page.keyboard.press('j');
  await page.keyboard.press('f');
  const dialog = page.getByRole('alertdialog');
  await expect(dialog).toContainText('Mark false positive?');
  await expect(dialog.getByRole('button', { name: 'Cancel' })).toBeFocused();
  await page.keyboard.press('Escape');
  await expect(dialog).toHaveCount(0);

  await page.keyboard.press('g');
  await page.keyboard.press('o');
  await expect(page.getByRole('heading', { name: 'Overview' })).toBeVisible();
});

const PAGES: [string, string][] = [
  ['overview', '/'],
  ['findings', '/findings'],
  ['finding detail', `/findings/${SEED.network}`],
  ['compute finding', `/findings/${SEED.compute}`],
  ['entities', '/entities'],
  ['entity', `/entities/${SEED.entity[0]}/${SEED.entity[1]}`],
  ['sources', '/sources'],
  ['source', `/sources/${SEED.staleSource}`],
  ['packs', '/packs'],
  ['pack', `/packs/${SEED.pack}`],
  ['integrations', '/integrations'],
  ['runtime', '/runtime'],
  ['settings', '/settings'],
  ['users', '/settings/users'],
  ['tokens', '/settings/tokens'],
  ['configuration', '/settings/configuration'],
  ['audit', '/settings/audit'],
  ['account', '/account'],
  ['setup checklist', '/getting-started'],
  ...(BACKEND === 'mock' ? ([['monitor', '/monitors/inference-throughput-degradation']] as [string, string][]) : []),
  ...(BACKEND === 'real'
    ? ([
        ['investigations', '/investigations'],
        ['approvals', '/investigations/approvals'],
        ['inference', '/inference'],
      ] as [string, string][])
    : []),
];

for (const scheme of ['light', 'dark'] as const) {
  test.describe(`axe (${scheme} theme)`, () => {
    test.use({ colorScheme: scheme });
    test(`every page passes WCAG 2.2 AA checks in the ${scheme} theme`, async ({ page }) => {
      test.setTimeout(120_000);
      await page.goto('/sign-in');
      await expect(page.getByRole('heading', { name: 'Sign in' })).toBeVisible();
      await axe(page);
      await signIn(page, 'admin');
      for (const [, path] of PAGES) {
        await page.goto(path);
        await expect(page.locator('main h1').first()).toBeVisible();
        await expect(page.locator('[role="status"] .animate-pulse')).toHaveCount(0);
        await page.waitForTimeout(250);
        await axe(page);
      }
      await page.goto('/sources');
      await page.getByRole('button', { name: 'Add source' }).click();
      await expect(page.getByTestId('resource-form')).toBeVisible();
      await axe(page);
      await page.keyboard.press('Escape');
      await page.goto('/findings');
      await page.getByRole('button', { name: /^More actions:/ }).first().click();
      await axe(page);
      await page.keyboard.press('Escape');
      await page.keyboard.press('?');
      await axe(page);
    });
  });
}

test.describe('setup page accessibility', () => {
  test.use({ scenario: 'fresh' });
  test('first-run setup passes axe', async ({ page }) => {
    await page.goto('/setup');
    await expect(page.getByRole('heading', { name: 'Create the administrator' })).toBeVisible();
    await axe(page);
  });
});

for (const [name, viewport] of [
  ['1280', { width: 1280, height: 800 }],
  ['tablet', { width: 820, height: 1180 }],
] as const) {
  test.describe(`no clipped control text at ${name}`, () => {
    test.use({ viewport });
    test(`selects, filters and buttons are not truncated at ${name} wide`, async ({ page }) => {
      await signIn(page, 'admin');
      const problems: string[] = [];
      for (const path of ['/', '/findings', '/findings?sort=severity_desc&range=7d&status=false_positive', '/entities', '/integrations', '/settings/audit', '/settings/users', '/getting-started', `/findings/${SEED.network}`]) {
        await page.goto(path);
        await expect(page.locator('main h1').first()).toBeVisible();
        await page.waitForTimeout(300);
        for (const p of await clippedControls(page)) problems.push(`${path}: ${p}`);
      }
      await page.goto('/findings?severity=high,critical&confidence=low');
      for (const label of ['Severity', 'Confidence', 'Analysis', 'Pack']) {
        await page.getByRole('button', { name: /^Filter/ }).click();
        await page.getByRole('button', { name: new RegExp(`^${label}:`) }).click();
        for (const p of await clippedControls(page)) problems.push(`popover ${label}: ${p}`);
        await page.keyboard.press('Escape');
      }
      await page.goto('/sources');
      await page.getByRole('button', { name: 'Add source' }).click();
      await expect(page.getByTestId('resource-form')).toBeVisible();
      for (const p of await clippedControls(page)) problems.push(`source form: ${p}`);
      expect(problems).toEqual([]);
    });
  });
}

test('paged list: an explicit setting; every row of the page in a native table; keyboard paging; axe @tablet', async ({ page }) => {
  await signIn(page, 'viewer');
  await page.goto('/findings?status=all');
  const toggle = page.getByLabel('Paged list');
  await expect(toggle).not.toBeChecked();
  await toggle.focus();
  await page.keyboard.press('Space');
  const paged = page.getByTestId('paged-inbox');
  await expect(paged).toBeVisible();
  const table = paged.getByRole('table', { name: 'Findings' });
  await expect(table.locator('caption')).toContainText(/^Findings 1 to \d+ of \d+/);
  await expect(table.locator('thead th[scope="col"]')).toHaveCount(7);
  const caption = (await table.locator('caption').textContent())!;
  const [, , last] = /Findings (\d+) to (\d+)/.exec(caption)!;
  await expect(table.locator('tbody tr')).toHaveCount(Number(last));
  await expect(table.locator('tbody th[scope="row"]')).toHaveCount(Number(last));
  await axe(page);
  const next = paged.getByRole('button', { name: 'Next page' }).first();
  if (await next.isEnabled()) {
    await next.focus();
    await page.keyboard.press('Enter');
    await expect(table.locator('caption')).toBeFocused();
    await expect(table.locator('caption')).toContainText('Page 2');
  }
  await page.reload();
  await expect(page.getByTestId('paged-inbox')).toBeVisible();
  await expect(page.getByLabel('Paged list')).toBeChecked();
  await page.getByLabel('Paged list').uncheck();
  await expect(page.getByTestId('paged-inbox')).toHaveCount(0);
});
