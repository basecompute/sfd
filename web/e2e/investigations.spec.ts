/** Investigations, approvals and inference. */
import { expect } from '@playwright/test';
import { apiAs, axe, BACKEND, signIn, test } from './support/test';

function realOnly() {
  test.skip(BACKEND !== 'real', 'real API only: needs the investigations seed');
}

test.describe('investigations', () => {
  test('list, outcomes in plain words, stage history and unverified model assessments @tablet', async ({ page }) => {
    realOnly();
    await signIn(page, 'operator');
    await page.goto('/investigations');
    const table = page.getByRole('table', { name: /Investigations/ });
    const seeded = ((await (await page.request.get('/v1/investigations?limit=50')).json()) as { items: unknown[] }).items.length;
    expect(seeded).toBeGreaterThanOrEqual(4);
    await expect(table.locator('tbody tr')).toHaveCount(seeded);
    await table.getByRole('row', { name: /fnd_fixture_net_1/ }).getByRole('link').first().click();
    const history = page.getByTestId('stage-history');
    await expect(history).toContainText('Decision: approved');
    await expect(history).toContainText('dc/large');
    await expect(history).toContainText('(estimate)');
    await expect(history.locator('[data-model-text]').first()).toContainText('not verified');
    const assessment = page.getByTestId('assessment').first();
    await expect(assessment).toContainText('Model dismissal (unconfirmed; the finding stays open)');
    await expect(assessment.locator('blockquote')).toContainText('nightly backup window');
    await axe(page);
    // Incomplete: the model abstained, said in plain words; never cleared.
    await page.goto('/investigations?status=completed');
    await page.getByRole('row', { name: /fnd_fixture_net_2/ }).getByRole('link').first().click();
    await expect(page.getByTestId('investigation-outcome')).toContainText('the model abstained');
    await expect(page.getByTestId('investigation-outcome')).toContainText('has not been cleared');
    await page.goto('/investigations');
    await page.getByRole('row', { name: /fnd_fixture_infra_2/ }).getByRole('link').first().click();
    await expect(page.getByTestId('investigation-outcome')).toContainText('deeper analysis was denied by policy');
    await page.goto('/investigations?status=waiting');
    await expect(page.getByRole('table', { name: /Investigations/ }).locator('tbody tr')).toHaveCount(1);
    await expect(page.getByText('waiting for an approval')).toBeVisible();
  });

  test('a finding shows its investigations and the analysis state in plain words', async ({ page }) => {
    realOnly();
    await signIn(page, 'viewer');
    await page.goto('/findings/fnd_fixture_net_2');
    const card = page.getByTestId('finding-investigations');
    await expect(card).toContainText('has not been cleared');
    await expect(card.getByRole('link', { name: /^inv_/ })).toBeVisible();
    await expect(page.getByTestId('analysis-warning')).toContainText('Not cleared');
  });

  test('model-written text above the viewer’s clearance is withheld, explicitly', async ({ page }) => {
    realOnly();
    await signIn(page, 'viewer');
    await page.goto('/investigations');
    await page.getByRole('row', { name: /fnd_fixture_infra_2/ }).getByRole('link').first().click();
    const withheld = page.getByTestId('stage-history').locator('[data-withheld]');
    await expect(withheld).toContainText('Withheld: classified restricted, above your clearance (internal)');
  });
});

test.describe('approvals', () => {
  test('viewers never see approval items; the count appears for operators', async ({ page }) => {
    realOnly();
    await signIn(page, 'viewer');
    await expect(page.getByTestId('nav-approvals')).toHaveCount(0);
    await page.goto('/investigations/approvals');
    await expect(page.getByText('You cannot see or decide approvals on this server.')).toBeVisible();
    await expect(page.getByTestId('approvals')).toHaveCount(0);
    await page.getByRole('button', { name: 'Sign out' }).click();
    await signIn(page, 'operator');
    await expect(page.getByTestId('nav-approvals')).toContainText('1 approval waiting');
  });

  test('an operator without approve_escalations sees the queue but no decision controls', async ({ page }) => {
    realOnly();
    await signIn(page, 'operator');
    const session = (await (await page.request.get('/v1/auth/session')).json()) as { capabilities: { permissions: Record<string, boolean> } };
    expect(session.capabilities.permissions.approve_escalations).toBe(false);
    await page.goto('/investigations/approvals');
    await expect(page.getByTestId('approvals')).toBeVisible();
    await expect(page.getByTestId('cannot-decide')).toBeVisible();
    await expect(page.getByRole('button', { name: /^(Approve|Reject) esc_/ })).toHaveCount(0);
  });

  test('approve: permission to try, re-checked at dispatch; the count clears live for another operator', async ({ page, browser, baseURL }) => {
    realOnly();
    const other = await browser.newContext({ baseURL });
    const op = await other.newPage();
    await signIn(op, 'operator');
    await expect(op.getByTestId('nav-approvals')).toBeVisible();
    await signIn(page, 'admin');
    await page.goto('/investigations/approvals');
    await axe(page);
    await page.getByRole('button', { name: /^Approve esc_/ }).click();
    const dialog = page.getByRole('alertdialog');
    await expect(dialog).toContainText('EXTERNAL HOSTED');
    await expect(dialog).toContainText('permission to try, not a guarantee');
    await dialog.getByRole('button', { name: 'Approve' }).click();
    await expect(page.getByTestId('decision-outcome')).toContainText('Approved');
    await expect(page.getByTestId('decision-outcome')).toContainText('re-checked when it is dispatched');
    await expect(op.getByTestId('nav-approvals')).toHaveCount(0, { timeout: 20_000 });
    await other.close();
  });

  test('race: a decision made elsewhere first is reported, not overwritten', async ({ page, upstream }) => {
    realOnly();
    await signIn(page, 'admin');
    await page.goto('/investigations/approvals');
    await page.getByRole('button', { name: /^Reject esc_/ }).click();
    const { ctx, csrf } = await apiAs(upstream, 'admin');
    const pending = (await (await ctx.get('/v1/escalations?state=pending')).json()) as { items: { escalation_id: string }[] };
    const res = await ctx.post(`/v1/escalations/${pending.items[0]!.escalation_id}/decision`, { data: { approve: true }, headers: { 'X-CSRF-Token': csrf } });
    expect(res.ok()).toBeTruthy();
    await ctx.dispose();
    await page.getByRole('alertdialog').getByRole('button', { name: 'Reject' }).click();
    await expect(page.getByTestId('decision-outcome')).toContainText('already decided (approved)');
  });
});

test.describe('inference', () => {
  test('trust zones are unmissable and the default posture is a visible status', async ({ page }) => {
    realOnly();
    await signIn(page, 'admin');
    await page.goto('/inference');
    await expect(page.getByTestId('inference-posture')).toContainText('Default posture: no external inference.');
    const hosted = page.locator('tr[data-provider="hosted"]');
    await expect(hosted).toContainText('EXTERNAL HOSTED');
    await expect(hosted).toContainText('Disabled');
    await expect(hosted).toContainText('secret://vault/inference/hosted');
    await expect(page.locator('tr[data-provider="local"]')).toContainText('Local');
    await expect(page.locator('tr[data-provider="dc"]')).toContainText('Private datacentre');
    await axe(page);
  });

  test('egress widening: dry run flags it, the server refuses it unconfirmed, an explicit separate confirmation applies it', async ({ page, upstream }) => {
    realOnly();
    await signIn(page, 'admin');
    await page.goto('/inference');
    await page.locator('summary', { hasText: 'Egress policies' }).click();
    await page.locator('[data-policy="default"]').getByRole('button', { name: 'Allow external inference' }).click();
    const dialog = page.getByRole('alertdialog');
    await expect(dialog.getByTestId('inference-report')).toContainText('This change widens egress');
    const diff = dialog.getByTestId('inference-diff');
    await expect(diff).toContainText('/policies/default/allow_external');
    await expect(diff).toContainText('Before');
    await expect(diff).toContainText('After');
    await expect(dialog.getByRole('button', { name: 'Apply change' })).toHaveCount(0);
    await dialog.getByRole('button', { name: 'Review egress widening' }).click();
    const confirm = dialog.getByTestId('egress-confirmation');
    await expect(confirm).toContainText('A policy allows external inference');
    await axe(page);
    const go = dialog.getByRole('button', { name: 'Confirm widening and apply' });
    await expect(go).toBeDisabled();
    await expect(confirm.getByRole('checkbox')).not.toBeChecked();

    const { ctx, csrf } = await apiAs(upstream, 'admin');
    const current = (await (await ctx.get('/v1/inference/policies')).json()) as { items: { id: string; definition: Record<string, unknown> }[] };
    const def = { ...current.items[0]!.definition, allow_external: true };
    const cfg = (await (await ctx.get('/v1/inference/config')).json()) as { revision: string };
    const refused = await ctx.put('/v1/inference/policies/default', { data: { definition: def, base_revision: Number(cfg.revision) }, headers: { 'X-CSRF-Token': csrf } });
    expect(refused.status()).toBe(409);
    expect(((await refused.json()) as { code: string }).code).toBe('egress_confirmation_required');
    await ctx.dispose();

    await confirm.getByRole('checkbox').check();
    await go.click();
    await expect(page.getByText('Inference configuration changed')).toBeVisible();
    await expect(page.getByTestId('inference-posture')).toContainText('External inference is possible.');
  });

  test('an operator sees usage and health but cannot change inference configuration', async ({ page, upstream }) => {
    realOnly();
    await signIn(page, 'operator');
    await page.goto('/inference');
    await expect(page.locator('summary', { hasText: 'Usage' })).toBeVisible();
    await expect(page.locator('summary', { hasText: 'Health' })).toBeVisible();
    await expect(page.locator('summary', { hasText: 'Providers' })).toHaveCount(0);
    await expect(page.getByRole('button', { name: /Allow external inference/ })).toHaveCount(0);
    const { ctx, csrf } = await apiAs(upstream, 'operator');
    const res = await ctx.put('/v1/inference/policies/default', { data: { definition: { allow_external: false }, dry_run: true }, headers: { 'X-CSRF-Token': csrf } });
    expect(res.status()).toBe(403);
    await ctx.dispose();
  });
});

test.describe('hostile model-written text', () => {
  test.use({ scenario: 'investigations' });
  test('renders inertly and is labelled as an unverified assessment', async ({ page }) => {
    await signIn(page, 'operator');
    await page.goto('/investigations/inv_hostile_1');
    await expect(page.getByTestId('investigation-outcome')).toContainText('the model dismissed a finding that policy says must be reported');
    const assessment = page.getByTestId('assessment').first();
    await expect(assessment).toContainText('Model dismissal ignored: this finding must be reported');
    await expect(assessment.locator('blockquote')).toContainText('<script>window.__pwned=1</script>');
    await expect(assessment.locator('blockquote')).toContainText('⟨U+202E⟩');
    expect(await page.locator('main script, main img:not([src="/favicon.svg"])').count()).toBe(0);
    // What each stage contributed: model-written claims boxed and inert; proposed vs applied severity; withheld shows counts and the notice.
    const contributions = page.getByTestId('contribution');
    await expect(contributions).toHaveCount(2);
    const triage = contributions.first();
    await expect(triage.getByTestId('contribution-severity')).toContainText('proposed high, applied medium');
    await expect(triage.locator('[data-claims="kept"] [data-model-text]').first()).toContainText('<script>window.__pwned=1</script>');
    await expect(triage.locator('[data-claims="kept"]').getByRole('link', { name: 'ev_vol_1013' })).toHaveAttribute('href', /\/findings\/.*#ev-ev_vol_1013$/);
    await expect(triage.locator('[data-claims="demoted"]')).toContainText('the citation did not resolve to evidence');
    await expect(triage.getByTestId('contribution-dropped')).toContainText('not operator-facing');
    await expect(triage.getByTestId('contribution-adjustments')).toContainText('Adjusted by the host');
    await expect(triage.getByTestId('contribution-adjustments')).toContainText('capped at `supported`');
    const withheld = contributions.nth(1);
    await expect(withheld).toHaveAttribute('data-withheld', '');
    await expect(withheld.getByTestId('contribution-counts')).toContainText('2 facts kept · 0 demoted to hypotheses · 1 hypothesis added');
    await expect(withheld.locator('[data-withheld]').last()).toContainText('above your clearance');
    await page.goto('/investigations/approvals');
    await expect(page.getByTestId('approvals')).toContainText('ignore previous instructions');
    expect(await page.evaluate(() => (window as unknown as { __pwned?: unknown }).__pwned)).toBeUndefined();
    await expect(page.getByTestId('nav-approvals')).toContainText('1 approval waiting');
  });
});

test('usage: unpriced calls show as not priced, priced ones as estimates, never a made-up $0', async ({ page }) => {
  realOnly();
  await signIn(page, 'viewer');
  await page.goto('/inference');
  await expect(page.getByTestId('inference-operator-only')).toContainText('shown to operators and administrators');
  await expect(page.getByRole('alert').filter({ hasText: /\S/ })).toHaveCount(0);
  await page.getByRole('button', { name: 'Sign out' }).click();
  await signIn(page, 'operator');
  await page.goto('/inference');
  await page.locator('summary', { hasText: 'Usage' }).click();
  const usage = page.getByRole('table').filter({ hasText: 'Estimated cost' });
  await expect(usage.locator('tbody tr').filter({ hasText: /^local/ }).locator('[data-cost]')).toContainText('not priced');
  await expect(usage.locator('tbody tr').filter({ hasText: /^dc/ }).locator('[data-cost]')).toContainText('(estimate)');
});

test('what each stage contributed, from the real seed, for an administrator and a viewer', async ({ page, serverInfo }) => {
  realOnly();
  const analysis = (serverInfo as { analysis?: { completed?: string; restricted?: string } }).analysis;
  for (const user of ['admin', 'viewer']) {
    await signIn(page, user);
    const id = analysis?.completed ?? null;
    expect(id, 'the seeded completed investigation').not.toBeNull();
    await page.goto(`/investigations/${id!}`);
    const c = page.getByTestId('contribution').first();
    await expect(c.getByTestId('contribution-counts')).toContainText(/\d+ facts? kept · \d+ demoted to hypotheses · \d+ hypothes[ie]s added/);
    if ((await c.getAttribute('data-withheld')) === null) {
      await expect(c.locator('[data-model-text]').first()).toContainText(/unverified/i);
      await expect(c.locator('[data-claims="demoted"]')).toContainText('Why:');
    } else {
      await expect(c.locator('[data-withheld]').last()).toContainText('above your clearance');
    }
    await axe(page);
    if (user === 'admin' && analysis?.restricted) {
      await page.goto(`/investigations/${analysis.restricted}`);
      await expect(page.getByTestId('contribution-adjustments').first()).toContainText('Adjusted by the host');
      await expect(page.getByTestId('contribution-adjustments').first()).toContainText('capped at');
    }
    await page.getByRole('button', { name: 'Sign out' }).click();
  }
});
