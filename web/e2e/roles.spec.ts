import { BACKEND, control, expect, mockOnly, SEED, signIn, test } from './support/test';

test('viewer: read-only, no configuration areas, no triage controls @tablet', async ({ page }) => {
  await signIn(page, 'viewer');
  const nav = page.getByRole('navigation', { name: 'Primary' });
  await expect(nav.getByRole('link', { name: 'Findings' })).toBeVisible();
  await expect(nav.getByRole('link', { name: 'Sources' })).toHaveCount(0);
  await expect(nav.getByRole('link', { name: 'Packs and monitors' })).toHaveCount(0);
  await expect(nav.getByRole('link', { name: 'Settings' })).toHaveCount(0);
  await expect(nav.getByRole('link', { name: 'Investigations' })).toHaveCount(BACKEND === 'mock' ? 0 : 1);
  await expect(nav.getByRole('link', { name: 'Inference' })).toHaveCount(0);
  await page.goto('/findings');
  await expect(page.getByRole('table', { name: 'Findings' })).toBeVisible();
  await expect(page.getByRole('button', { name: /^Acknowledge:/ })).toHaveCount(0);
  await page.goto(`/findings/${SEED.deadDelivery}`);
  await expect(page.getByText('You can view this finding but not change its status.')).toBeVisible();
  await expect(page.getByRole('button', { name: 'Retry delivery' })).toHaveCount(0);
  await expect(page.getByRole('radio', { name: /True positive/ })).toHaveCount(0);
  // Keyboard actions are inert for a viewer.
  await page.keyboard.press('a');
  await expect(page.getByText('Status', { exact: false }).first()).toBeVisible();
  await page.goto('/sources');
  await expect(page.getByText('You cannot view source configuration on this server.')).toBeVisible();
  await page.goto('/settings/users');
  await expect(page.getByText('You cannot manage users, tokens, configuration or the audit log on this server.')).toBeVisible();
});

test('operator: triage controls, no administration @tablet', async ({ page }) => {
  await signIn(page, 'operator');
  const nav = page.getByRole('navigation', { name: 'Primary' });
  await expect(nav.getByRole('link', { name: 'Settings' })).toHaveCount(0);
  await expect(nav.getByRole('link', { name: 'Sources' })).toHaveCount(0);
  await page.goto('/findings');
  await expect(page.getByRole('button', { name: /^Acknowledge:/ }).first()).toBeVisible();
  await page.goto('/integrations');
  await expect(page.getByRole('heading', { name: 'Dead-letter queue' })).toBeVisible();
  await expect(page.getByRole('heading', { name: 'Outputs' })).toHaveCount(0);
  await expect(page.getByRole('button', { name: /^Retry delivery of/ }).first()).toBeVisible();
});

test('administrator: configuration and administration areas', async ({ page }) => {
  await signIn(page, 'admin');
  const nav = page.getByRole('navigation', { name: 'Primary' });
  for (const name of ['Overview', 'Findings', 'Entities', 'Sources', 'Packs and monitors', 'Integrations', 'Runtime', 'Settings']) {
    await expect(nav.getByRole('link', { name })).toBeVisible();
  }
  await page.goto('/settings/users');
  await expect(page.getByRole('table', { name: 'Users' })).toContainText('operator');
});

test('the server is the authority: a refused action is rolled back and explained', async ({ page, request }) => {
  mockOnly('needs the role to change on the server mid-session');
  await signIn(page, 'operator');
  await page.goto('/findings/fnd_vol_1013');
  await expect(page.getByLabel('Status controls')).toBeVisible();
  await control(request, 'users/operator/role', { role: 'viewer' });
  await page.getByLabel('Status controls').getByRole('button', { name: /Acknowledge/ }).click();
  await expect(page.getByRole('alert').filter({ hasText: 'Acknowledge failed' })).toContainText('You are not permitted to do this');
  await expect(page.getByLabel('Status controls')).toContainText('Status Open');
});

test('viewers and operators see pack labels and entity type names, not raw ids', async ({ page }) => {
  await signIn(page, 'viewer');
  await page.goto(`/findings/${SEED.network}`);
  // Properties are a term/definition list: the Pack term's definition is the label, not the id.
  await expect(page.getByRole('term').filter({ hasText: /^Pack$/ }).locator('xpath=following-sibling::dd[1]')).toHaveText(SEED.packLabel);
  await page.locator('summary', { hasText: 'Related entities' }).click();
  await expect(page.getByRole('link', { name: /^Host / }).or(page.getByTestId('entity-withheld').filter({ hasText: /^(Host|Withheld entity \(Host\))/ })).first()).toBeVisible();
  await expect(page.locator('a[href$="/entities/host/"]')).toHaveCount(0);
});

test('every visibility decision follows the session permissions of each role', async ({ page }) => {
  const expected: Record<string, Record<string, boolean>> = {
    viewer: { triage_findings: false, open_event_tail: false, administer_configuration: false, manage_users: false },
    operator: { triage_findings: true, open_event_tail: BACKEND !== 'demo', administer_configuration: false, manage_users: false },
    admin: { triage_findings: true, administer_configuration: true, manage_users: true },
  };
  for (const user of ['viewer', 'operator', 'admin']) {
    await signIn(page, user);
    const session = (await (await page.request.get('/v1/auth/session')).json()) as { capabilities: { features: Record<string, boolean>; permissions: Record<string, boolean> } };
    const perms = session.capabilities.permissions;
    for (const [k, v] of Object.entries(expected[user]!)) if (k !== 'open_event_tail' || session.capabilities.features.event_tail) expect(perms[k], `${user} ${k}`).toBe(v);
    const nav = page.getByRole('navigation', { name: 'Primary' });
    await expect(nav.getByRole('link', { name: 'Live events' })).toHaveCount(perms.open_event_tail && session.capabilities.features.event_tail ? 1 : 0);
    await expect(nav.getByRole('link', { name: 'Sources' })).toHaveCount(perms.read_sources ? 1 : 0);
    await expect(nav.getByRole('link', { name: 'Settings' })).toHaveCount(perms.manage_users || perms.manage_tokens || perms.read_audit || perms.administer_configuration ? 1 : 0);
    await page.goto('/findings');
    await expect(page.getByRole('table', { name: 'Findings' })).toBeVisible();
    await expect(page.getByRole('button', { name: /^Acknowledge:/ }).first()).toHaveCount(perms.triage_findings ? 1 : 0);
    await page.getByRole('button', { name: 'Sign out' }).click();
  }
});

test.describe('configured access: live view widened to viewers', () => {
  test.use({ tailRole: 'viewer' });
  test('a viewer sees and opens the live view; the server agrees', async ({ page }) => {
    await signIn(page, 'viewer');
    const nav = page.getByRole('navigation', { name: 'Primary' });
    await expect(nav.getByRole('link', { name: 'Live events' })).toBeVisible();
    await nav.getByRole('link', { name: 'Live events' }).click();
    await expect(page.getByTestId('live-events')).toHaveAttribute('data-state', 'streaming', { timeout: 15_000 });
  });
});

test.describe('configured access: live view restricted to administrators', () => {
  test.use({ tailRole: 'administrator' });
  test('an operator has no entry, and typing the URL explains instead of streaming', async ({ page }) => {
    await signIn(page, 'operator');
    await expect(page.getByRole('navigation', { name: 'Primary' }).getByRole('link', { name: 'Live events' })).toHaveCount(0);
    await page.goto('/live');
    await expect(page.getByText(/The live events view/)).toBeVisible();
    expect((await page.request.get('/v1/events/tail')).status()).toBe(403);
  });
});

test.describe('configured access: approvals decided by operators', () => {
  test.use({ approvalRole: 'operator' });
  test('an operator gets the decision controls and the decision is accepted', async ({ page }) => {
    test.skip(BACKEND !== 'real', 'the mock has no escalations');
    await signIn(page, 'operator');
    await page.goto('/investigations/approvals');
    await expect(page.getByTestId('cannot-decide')).toHaveCount(0);
    await page.getByRole('button', { name: /^Approve esc_/ }).first().click();
    await page.getByRole('alertdialog').getByRole('button', { name: 'Approve' }).click();
    await expect(page.getByTestId('decision-outcome')).toContainText('Approved');
  });
});

test('setup always needs the one-time token, and the harness has it from the server', async ({ page, setupToken }) => {
  expect(setupToken, 'setup token from the server startup output').toBeTruthy();
  const s = (await (await page.request.get('/v1/setup')).json()) as { setup_complete: boolean; setup_token_required: boolean };
  expect(s.setup_token_required).toBe(true);
  expect(s.setup_complete).toBe(true);
});

test('a viewer never sees a blank row: lists carry no withheld records, and every title is present', async ({ page }) => {
  await signIn(page, 'viewer');
  type F = { finding_id: string; title: string; withheld?: unknown };
  const findings = ((await (await page.request.get('/v1/findings?limit=200')).json()) as { items: F[] }).items;
  expect(findings.filter((f) => f.withheld), 'withheld rows in a list').toEqual([]);
  await page.goto('/findings');
  await expect(page.getByRole('table', { name: 'Findings' })).toBeVisible();
  await expect(page.locator('tr[data-finding-id]').first()).toBeVisible();
  for (const row of await page.locator('tr[data-finding-id]').all()) {
    expect(((await row.locator('a[data-row-link]').textContent()) ?? '').trim().length, 'title').toBeGreaterThan(0);
  }
  await page.goto('/');
  await expect(page.getByRole('heading', { name: 'Overview' })).toBeVisible();
  for (const a of await page.locator('main a[href^="/findings/"]').all()) expect(((await a.textContent()) ?? '').trim().length).toBeGreaterThan(0);
  await page.goto('/entities');
  await expect(page.getByRole('heading', { name: 'Entities' })).toBeVisible();
  await expect(page.locator('main a[href$="/entities/host/"], main a[href*="/entities/"][href$="/"]')).toHaveCount(0);
  console.log(`[clearance] ${BACKEND}: ${String(findings.length)} findings listed for the viewer`);
});
