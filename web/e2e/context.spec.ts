/** Operational context: likely-benign dispositions and priority, incidents, the swarm view, knowledge sources and facts, case memory. */
import type { Page } from '@playwright/test';
import { API, axe, clippedControls, control, expect, SEED, signIn, test } from './support/test';

const pwned = (page: Page) => page.evaluate(() => (window as unknown as { __pwned?: unknown }).__pwned);
const mainText = async (page: Page) => {
  await page.waitForTimeout(800);
  return (await page.locator('main').innerText()).trim();
};
const patches = (requests: string[]) => requests.filter((r) => r.startsWith('PATCH /v1/findings/'));

test.describe('likely-benign disposition, priority and incidents', () => {
  test.use({ scenario: 'context' });

  test('the inbox shows the mark, its state, the priority and the incident; filters narrow the loaded rows @tablet', async ({ page }) => {
    await signIn(page, 'operator');
    await page.goto('/findings');
    const row = (id: string) => page.locator(`tr[data-finding-id="${id}"]`);
    await expect(row('fnd_vol_1013').getByTestId('disposition-badge')).toHaveAttribute('data-state', 'unconfirmed');
    await expect(row('fnd_vol_1013').getByTestId('disposition-badge')).toContainText('Likely benign (unconfirmed)');
    await expect(row('fnd_vol_1013').getByTestId('priority-badge')).toContainText('Low priority');
    await expect(row('fnd_tput_n1').getByTestId('disposition-badge')).toHaveAttribute('data-state', 'confirmed');
    await expect(row('fnd_newdest_77').getByTestId('disposition-badge')).toHaveAttribute('data-state', 'cleared');
    await expect(row('fnd_newdest_77').getByTestId('priority-badge')).toHaveCount(0);
    await expect(row('fnd_exfil_1013').getByTestId('disposition-badge')).toHaveCount(0);
    await expect(row('fnd_vol_1013').locator('[title*="Recurrence: seen 9 earlier times on 7 days"]')).toHaveCount(1);
    await expect(row('fnd_tput_n1').locator('[title*="Change record CHG-2210 (deployment)"]')).toHaveCount(1);
    await expect(row('fnd_exfil_1013').getByTestId('incident-link')).toHaveAttribute('href', '/incidents/inc_ctx_office');
    await expect(row('fnd_beacon_1012').getByTestId('incident-link')).toHaveCount(0);

    const total = await page.locator('tr[data-finding-id]').count();
    await page.goto('/findings?disposition=unconfirmed');
    await expect(page.locator('tr[data-finding-id]')).toHaveCount(1);
    await expect(row('fnd_vol_1013')).toBeVisible();
    await expect(page.getByText(/^1 shown/)).toBeVisible();
    await expect(page.getByText(/loaded so far|filters the loaded findings/)).toHaveCount(0);
    await page.goto('/findings?priority=low');
    await expect(page.locator('tr[data-finding-id]')).toHaveCount(2);
    await page.goto('/findings?disposition=none&priority=normal');
    await expect(page.locator('tr[data-finding-id]')).toHaveCount(total - 3);
    await page.goto('/findings');
    await page.getByRole('button', { name: /^Filter/ }).click();
    await page.getByRole('button', { name: /^Likely benign:/ }).click();
    await page.getByRole('checkbox', { name: 'Confirmed by an operator' }).check();
    await expect(page).toHaveURL(/disposition=.*confirmed/);
    await expect(page.locator('tr[data-finding-id]')).toHaveCount(1);
    await page.keyboard.press('Escape');
    await page.getByRole('button', { name: /^Filter/ }).click();
    await page.getByRole('button', { name: /^Priority:/ }).click();
    await page.getByRole('checkbox', { name: 'Normal' }).check();
    await expect(page.getByText('No findings match these filters.')).toBeVisible();
    await page.keyboard.press('Escape');
    await axe(page);
  });

  test('the paged list carries the same badges and incident links', async ({ page }) => {
    await signIn(page, 'operator');
    await page.goto('/findings');
    await page.getByTestId('paged-toggle').check();
    const row = page.locator('tr[data-finding-id="fnd_vol_1013"]');
    await expect(row.getByTestId('disposition-badge')).toContainText('Likely benign (unconfirmed)');
    await expect(row.getByTestId('priority-badge')).toContainText('Low priority');
    await expect(row.getByTestId('incident-link')).toHaveAttribute('href', '/incidents/inc_ctx_office');
    await axe(page);
  });

  test('an operator confirms an unconfirmed mark after reading the consequence, then clears it', async ({ page, request }) => {
    await signIn(page, 'operator');
    await page.goto('/findings/fnd_vol_1013');
    const panel = page.getByTestId('disposition');
    await expect(panel).toHaveAttribute('data-state', 'unconfirmed');
    await expect(panel.getByTestId('disposition-consequence')).toContainText('Unconfirmed: this mark only lowers priority.');
    await expect(panel.getByTestId('disposition-consequence')).toContainText('outputs still receive it');
    await expect(panel.getByTestId('disposition-consequence')).toContainText('outputs stop receiving the finding unless an output opts in');
    await expect(panel.getByTestId('disposition-basis')).toContainText('Recurrence: seen 9 earlier times on 7 days, 6 days at this time of day (02:15 UTC), same destination 198.51.100.77');
    await expect(panel).toContainText('Recommended by the triage stage');
    await expect(panel.getByRole('link', { name: 'Open the investigation' })).toHaveAttribute('href', '/investigations/inv_swarm_1');
    await expect(page.getByTestId('priority-badge').first()).toContainText('Low priority');
    await axe(page);

    await control(request, 'requests/reset');
    await panel.getByRole('button', { name: 'Confirm likely benign' }).click();
    const dialog = page.getByRole('alertdialog', { name: 'Confirm that this finding is likely benign?' });
    await expect(dialog).toContainText('Confirming stops delivery of this finding to outputs, except outputs that opt in');
    await expect(dialog).toContainText('The finding stays open at its severity');
    await dialog.getByRole('button', { name: 'Cancel' }).click();
    expect(patches((await (await request.get(`${API}/__test/requests`)).json()) as string[])).toEqual([]);
    await panel.getByRole('button', { name: 'Confirm likely benign' }).click();
    await dialog.getByRole('button', { name: 'Confirm likely benign' }).click();
    await expect(panel).toHaveAttribute('data-state', 'confirmed');
    await expect(panel.getByTestId('disposition-consequence')).toContainText('Outputs no longer receive this finding unless an output opts in');
    await expect(panel.getByRole('button', { name: 'Confirm likely benign' })).toHaveCount(0);
    await expect(page.getByTestId('finding-revision')).toContainText('Revision 2');
    const stored = (await (await page.request.get('/v1/findings/fnd_vol_1013')).json()) as { finding: { disposition: { state: string }; priority: string; status: string; severity: string } };
    expect(stored.finding.disposition.state).toBe('confirmed');
    expect(stored.finding.status).toBe('open');
    expect(stored.finding.severity).toBe('medium');
    await expect(page.getByTestId('finding-case').getByTestId('case-review')).toContainText('Operator verdict: benign');

    await panel.getByRole('button', { name: 'Clear the mark' }).click();
    const clear = page.getByRole('alertdialog', { name: 'Clear the likely-benign mark?' });
    await expect(clear).toContainText('priority returns to normal and the finding is delivered to outputs like any other');
    await clear.getByRole('button', { name: 'Clear the mark' }).click();
    await expect(panel).toHaveAttribute('data-state', 'cleared');
    await expect(panel.getByTestId('disposition-cleared')).toContainText('Why it was cleared: an operator cleared it');
    await expect(panel.getByRole('button')).toHaveCount(0);
    await expect(page.getByTestId('priority-badge').first()).toContainText('Normal priority');
    await expect(page.getByTestId('finding-revision')).toContainText('Revision 3');
  });

  test('a mark the host cleared shows why; a stale revision is not overwritten', async ({ page, request }) => {
    await signIn(page, 'operator');
    await page.goto('/findings/fnd_newdest_77');
    const cleared = page.getByTestId('disposition');
    await expect(cleared).toHaveAttribute('data-state', 'cleared');
    await expect(cleared.getByTestId('disposition-cleared')).toContainText('another finding on the same entity joined its incident');
    await expect(cleared.getByTestId('disposition-cleared')).toContainText('fnd_exfil_1013 joined inc_ctx_office');
    await expect(cleared.getByTestId('disposition-cleared')).toContainText('Cleared by the engine');
    await page.goto('/findings/fnd_exfil_1013');
    await expect(page.getByRole('heading', { level: 1 })).toBeVisible();
    await expect(page.getByTestId('disposition')).toHaveCount(0);
    await expect(page.getByTestId('priority-badge')).toContainText('Normal priority');

    await page.goto('/findings/fnd_tput_n1');
    const panel = page.getByTestId('disposition');
    await expect(panel).toHaveAttribute('data-state', 'confirmed');
    await expect(panel.getByTestId('disposition-basis')).toContainText('Change record CHG-2210 (deployment)');
    await expect(panel.getByTestId('disposition-basis')).toContainText('recorded by source ci');
    await control(request, 'findings/fnd_tput_n1/engine-update', { silent: true });
    await panel.getByRole('button', { name: 'Clear the mark' }).click();
    await page.getByRole('alertdialog').getByRole('button', { name: 'Clear the mark' }).click();
    await expect(page.getByText('The finding changed since you opened it. It has been reloaded: review it and try again.')).toBeVisible();
    await expect(panel).toHaveAttribute('data-state', 'confirmed');
    await expect(page.getByTestId('finding-revision')).toContainText('Revision 2');
  });

  test('a viewer sees the mark and its consequence but no Confirm or Clear', async ({ page }) => {
    await signIn(page, 'viewer');
    await page.goto('/findings/fnd_vol_1013');
    const panel = page.getByTestId('disposition');
    await expect(panel.getByTestId('disposition-consequence')).toContainText('this mark only lowers priority');
    await expect(panel.getByTestId('disposition-read-only')).toBeVisible();
    await expect(panel.getByRole('button')).toHaveCount(0);
    const csrf = ((await (await page.request.get('/v1/auth/session')).json()) as { csrf_token: string }).csrf_token;
    const res = await page.request.patch('/v1/findings/fnd_vol_1013', { data: { action: 'confirm_disposition' }, headers: { 'X-CSRF-Token': csrf, 'If-Match': '"1"' } });
    expect(res.status()).toBe(403);
  });

  test('incidents: list, detail with members and linking reasons; links from findings @tablet', async ({ page }) => {
    await signIn(page, 'operator');
    await page.getByRole('navigation', { name: 'Primary' }).getByRole('link', { name: 'Incidents' }).click();
    await expect(page.getByRole('heading', { level: 1, name: 'Incidents' })).toBeVisible();
    const table = page.getByRole('table', { name: /Incidents/ });
    await expect(table.locator('tbody tr')).toHaveCount(2);
    await expect(table).not.toContainText('inc_ctx_secret');
    const office = table.locator('tr[data-incident-id="inc_ctx_office"]');
    await expect(office).toContainText('High');
    await expect(office).toContainText('Network security');
    await expect(office.getByTestId('time-span')).toContainText(' to ');
    await axe(page);
    await office.getByRole('link').click();
    await expect(page).toHaveURL(/\/incidents\/inc_ctx_office$/);
    await expect(page.getByRole('heading', { level: 1 })).toContainText('inc_ctx_office');
    const members = page.getByRole('table', { name: /Member findings/ });
    await expect(members.locator('tbody tr')).toHaveCount(3);
    const origin = members.locator('tr[data-finding-id="fnd_newdest_77"]');
    await expect(origin.getByTestId('link-reason')).toContainText('Founding member');
    const vol = members.locator('tr[data-finding-id="fnd_vol_1013"]');
    await expect(vol.getByTestId('link-reason')).toContainText('Shares an entity: host:10.0.0.13');
    await expect(vol.getByTestId('link-reason').getByRole('link')).toHaveAttribute('href', '/findings/fnd_newdest_77');
    await expect(vol).toContainText('Likely benign');
    const exfil = members.locator('tr[data-finding-id="fnd_exfil_1013"]');
    await expect(exfil.getByTestId('link-reason')).toContainText('Shares an indicator: ipv4:198.51.100.77');
    await expect(exfil.getByTestId('link-reason')).toContainText('<img src=x onerror=');
    expect(await page.locator('main img').count()).toBe(0);
    expect(await pwned(page)).toBeUndefined();
    await expect(page.getByText('Highest among members not marked likely benign (1 marked likely benign)')).toBeVisible();
    await axe(page);
    await exfil.getByRole('link').first().click();
    await expect(page).toHaveURL(/\/findings\/fnd_exfil_1013$/);
    await page.getByTestId('incident-link').click();
    await expect(page).toHaveURL(/\/incidents\/inc_ctx_office$/);
  });

  test('an incident above the caller’s clearance reads exactly like one that does not exist', async ({ page }) => {
    await signIn(page, 'operator');
    await page.goto('/incidents/inc_ctx_secret');
    await expect(page.getByTestId('not-found-or-no-access')).toBeVisible();
    const hidden = await mainText(page);
    await page.goto('/incidents/inc_zq_nonsense_9x');
    await expect(page.getByTestId('not-found-or-no-access')).toBeVisible();
    expect(await mainText(page)).toBe(hidden);
    expect((await page.content()).includes('inc_ctx_secret')).toBe(false);
    await page.getByRole('button', { name: 'Sign out' }).click();
    await signIn(page, 'admin');
    await page.goto('/incidents');
    await expect(page.getByRole('table', { name: /Incidents/ }).locator('tbody tr')).toHaveCount(3);
    await page.goto('/incidents/inc_ctx_secret');
    await expect(page.getByRole('table', { name: /Member findings/ }).locator('tbody tr')).toHaveCount(1);
  });
});

test.describe('swarm view', () => {
  test.use({ scenario: 'context' });

  test('specialists, quorum, disagreements and the lead’s decision; a report above clearance is withheld @tablet', async ({ page }) => {
    await signIn(page, 'operator');
    await page.goto('/investigations/inv_swarm_1');
    const swarm = page.getByTestId('swarm');
    await expect(swarm).toHaveAttribute('data-outcome', 'decided');
    await expect(swarm.getByTestId('swarm-outcome')).toContainText('3 of 4 reports valid; quorum 2: met');
    await expect(swarm.getByTestId('swarm-outcome')).toContainText('The lead reconciled the reports and decided: finding emitted');
    await expect(swarm.getByTestId('swarm-disagreement')).toContainText('The host refuses a likely-benign mark');
    await expect(swarm.getByTestId('swarm-host-disagreements')).toContainText('network leans harmful; historian leans benign');
    await expect(swarm.getByTestId('swarm-lead-disagreements')).toHaveCount(0);
    await expect(swarm.getByTestId('swarm-lead-withheld')).toContainText('withheld');

    const specialists = swarm.getByTestId('specialist');
    await expect(specialists).toHaveCount(4);
    const network = swarm.locator('[data-role="network"]');
    await expect(network).toContainText('Network');
    await expect(network).toContainText('Valid report');
    await expect(network).toContainText('Leans harmful');
    await expect(network).toContainText("Why selected: the finding's own signal network-security");
    await expect(network.getByTestId('specialist-tokens')).toHaveText('3600 / 410');
    await expect(network).toContainText('4.2 s');
    await expect(network).toContainText('local/reasoning');
    await expect(network.getByTestId('specialist-adjustments')).toContainText('fact 2 demoted to a hypothesis');
    await expect(network.getByTestId('specialist-adjustments')).toContainText('second round ran');
    await expect(network.getByTestId('specialist-report').locator('[data-model-text]').first()).toContainText('612 MB left host:10.0.0.13');
    await expect(network.getByTestId('specialist-report')).toContainText('Which process opened the connections.');
    await expect(network.getByTestId('specialist-report')).toContainText('<img src=x onerror=');
    await expect(network.getByTestId('specialist-report')).toContainText('⟨U+202E⟩');
    const historian = swarm.locator('[data-role="historian"]');
    await expect(historian).toContainText('Leans benign');
    await expect(historian).toContainText('950 ms');
    const intel = swarm.locator('[data-role="threat_intel"]');
    await expect(intel).toContainText('Threat intelligence');
    await expect(intel.locator('[data-withheld]')).toContainText('Withheld: classified restricted, above your clearance (confidential)');
    await expect(intel.getByTestId('leaning-adjusted')).toContainText('Stated leaning: benign; the host counts it as inconclusive');
    expect((await page.content()).includes('RESTRICTED-MARKER')).toBe(false);
    const pack = swarm.locator('[data-role="backup-jobs"]');
    await expect(pack).toHaveAttribute('data-status', 'timed_out');
    await expect(pack).toContainText('role declared by pack network-security');
    await expect(pack.getByTestId('specialist-reason')).toContainText('call timeout');
    await expect(swarm.getByTestId('swarm-lead-share')).toContainText('Set aside for the lead: 8000 tokens');

    const ctx = page.getByTestId('host-context');
    await expect(ctx.getByTestId('disposition-outcome')).toContainText('Recommended likely benign: refused by the host (specialists disagree)');
    await expect(ctx.getByTestId('disposition-outcome')).toContainText('Recurrence fact (k1)');
    await expect(ctx.getByTestId('disposition-outcome')).toContainText('Supports a likely-benign mark');
    await expect(ctx.getByTestId('disposition-outcome')).toContainText('Outside change window');
    await expect(ctx.getByTestId('knowledge-steps')).toContainText('Knowledge lookup');
    await expect(ctx.getByTestId('knowledge-steps')).toContainText('source reputation: withheld (above_ceiling)');
    await expect(ctx.getByTestId('knowledge-steps')).toContainText('Similar cases');
    expect(await page.locator('main img, main script').count()).toBe(0);
    expect(await pwned(page)).toBeUndefined();
    await axe(page);

    await page.getByRole('button', { name: 'Sign out' }).click();
    await signIn(page, 'admin');
    await page.goto('/investigations/inv_swarm_1');
    await expect(page.locator('[data-role="threat_intel"]').getByTestId('specialist-report')).toContainText('partner watch list');
    const lead = page.getByTestId('swarm-lead-disagreements');
    await expect(lead.locator('[data-model-text]')).toHaveCount(2);
    await expect(lead).toContainText('Lead (model-written, unverified)');
    await expect(lead).toContainText('<img src=x onerror=');
    expect(await page.locator('main img, main script').count()).toBe(0);
    expect(await pwned(page)).toBeUndefined();
  });

  test('quorum not met, and a stage the team did not work', async ({ page }) => {
    await signIn(page, 'viewer');
    await page.goto('/investigations/inv_swarm_2');
    const swarm = page.getByTestId('swarm');
    await expect(swarm).toHaveAttribute('data-outcome', 'quorum_not_met');
    await expect(swarm.getByTestId('swarm-outcome')).toContainText('1 of 2 reports valid; quorum 2: not met');
    await expect(swarm.getByTestId('swarm-outcome')).toContainText('No lead call was made');
    await expect(swarm.getByTestId('swarm-outcome')).toContainText('the finding is left exactly as the deterministic stages wrote it');
    await expect(swarm.locator('[data-role="historian"]')).toHaveAttribute('data-status', 'invalid_output');
    await expect(swarm.locator('[data-role="historian"]')).toContainText('No validated report.');
    await expect(swarm.getByTestId('swarm-disagreement')).toHaveCount(0);
    await page.goto('/investigations/inv_single_3');
    await expect(page.getByTestId('swarm-not-engaged')).toContainText('The team was not used: too few roles. The single investigator ran this stage instead.');
    await expect(page.getByTestId('specialist')).toHaveCount(0);
  });
});

test.describe('knowledge and case memory', () => {
  test.use({ scenario: 'context' });

  test('sources: kind, mode, ceiling, freshness and state; an operator refreshes one @tablet', async ({ page, request }) => {
    await signIn(page, 'operator');
    await page.getByRole('navigation', { name: 'Primary' }).getByRole('link', { name: 'Knowledge' }).click();
    const sources = page.getByTestId('knowledge-sources');
    const row = (id: string) => sources.locator(`tr[data-source-id="${id}"]`);
    await expect(sources.locator('tbody tr')).toHaveCount(6);
    await expect(row('attack')).toContainText('MITRE ATT&CK');
    await expect(row('attack')).toContainText('Local');
    await expect(row('attack')).toContainText('823 records');
    await expect(row('attack').getByTestId('source-freshness')).toContainText('Loaded');
    await expect(row('attack').getByTestId('source-state')).toContainText('No problem reported');
    await expect(row('kev')).toContainText('Local, then live');
    await expect(row('kev').getByTestId('source-state')).toContainText('Stale: older than three refresh intervals');
    await expect(row('kev').getByTestId('source-state')).toContainText('Last load failed: download failed: connection refused');
    await expect(row('reputation')).toContainText('Live');
    await expect(row('reputation')).toContainText('Each lookup asks the provider');
    await expect(row('reputation')).toContainText('Internal');
    await expect(row('reputation').getByTestId('source-state')).toContainText('Unreachable: live lookups are failing (timeout); breaker open');
    await expect(row('reputation')).toContainText('Nothing to refresh');
    await expect(row('old-feed').getByTestId('source-state')).toContainText('No longer configured');
    await expect(row('old-feed').getByRole('button')).toHaveCount(0);
    await axe(page);

    await control(request, 'knowledge', { refresh_fails: true });
    await row('kev').getByRole('button', { name: 'Refresh now: kev' }).click();
    await expect(row('kev').getByTestId('refresh-result')).toContainText('Refresh failed');
    await expect(row('kev').getByTestId('source-state')).toContainText('Stale');
    await control(request, 'knowledge', { refresh_fails: false });
    await row('kev').getByRole('button', { name: 'Refresh now: kev' }).click();
    await expect(row('kev').getByTestId('refresh-result')).toContainText('Refreshed: loaded, 1207 records.');
    await expect(row('kev').getByTestId('source-state')).toContainText('No problem reported');
    await expect(row('kev')).toContainText('1207 records');
  });

  test('proposed facts: provenance, expiry, not used until confirmed; Confirm and Reject', async ({ page }) => {
    await signIn(page, 'operator');
    await page.goto('/knowledge');
    const proposed = page.getByTestId('proposed-facts');
    await expect(proposed.getByTestId('proposed-not-used')).toContainText('A proposed fact is not used until an operator confirms it.');
    await expect(proposed.getByTestId('proposed-fact')).toHaveCount(2);
    const first = proposed.locator('[data-fact-id="fct_prop_1"]');
    await expect(first.locator('[data-model-text]')).toContainText('Proposed by a model stage (not confirmed, not in use)');
    await expect(first.locator('blockquote')).toContainText('host 10.0.0.13 sends its backups to 198.51.100.77.');
    await expect(first.getByTestId('fact-scope')).toContainText('host 10.0.0.13');
    await expect(first.getByTestId('fact-provenance').getByRole('link', { name: 'inv_swarm_1' })).toHaveAttribute('href', '/investigations/inv_swarm_1');
    await expect(first.getByTestId('fact-provenance')).toContainText('Stage: deep local');
    await expect(first.getByTestId('fact-provenance')).toContainText('Model: local/reasoning');
    await expect(first.getByTestId('fact-expiry')).toContainText('the proposal expires');
    const hostile = proposed.locator('[data-fact-id="fct_prop_hostile"]');
    await expect(hostile.locator('blockquote')).toContainText('<img src=x onerror=');
    await expect(hostile.getByTestId('fact-provenance')).toContainText('Model: not recorded');
    expect(await page.locator('main img').count()).toBe(0);
    await axe(page);

    const facts = page.getByTestId('environment-facts');
    await expect(facts.locator('tbody tr')).toHaveCount(2);
    await first.getByRole('button', { name: 'Confirm' }).click();
    const dialog = page.getByRole('dialog', { name: 'Confirm this fact?' });
    await expect(dialog).toContainText('investigations of matching entities are given it as an operator-confirmed statement');
    await dialog.getByLabel('How long the confirmed fact applies').selectOption('90d');
    await dialog.getByRole('button', { name: 'Confirm fact' }).click();
    await expect(proposed.getByTestId('proposed-fact')).toHaveCount(1);
    const confirmed = facts.locator('tr[data-fact-id="fct_prop_1"]');
    await expect(confirmed).toContainText('host 10.0.0.13 sends its backups to 198.51.100.77.');
    await expect(confirmed).toContainText('Proposed by a model stage, confirmed by');
    await expect(confirmed).not.toContainText('Never');
    // Reject: it never becomes a fact and is listed as rejected.
    await hostile.getByRole('button', { name: 'Reject' }).click();
    await expect(proposed.getByText('No proposals are waiting for review.')).toBeVisible();
    await expect(facts.locator('tbody tr')).toHaveCount(3);
    await page.getByTestId('rejected-facts').locator('summary').click();
    await expect(page.getByTestId('rejected-facts').locator('li')).toHaveCount(2);
    await expect(page.getByTestId('rejected-facts')).toContainText('never used');
    expect(await pwned(page)).toBeUndefined();
  });

  test('environment facts: list, add (a classification above clearance is refused in the form), remove', async ({ page }) => {
    await signIn(page, 'operator');
    await page.goto('/knowledge');
    const facts = page.getByTestId('environment-facts');
    await expect(facts.locator('tbody tr')).toHaveCount(2);
    expect((await page.content()).includes('RESTRICTED-MARKER')).toBe(false);
    await expect(facts.locator('tr[data-fact-id="fct_gpu_prefix"]').getByTestId('fact-scope')).toContainText('every inference node whose id starts with node-');
    await expect(facts.locator('tr[data-fact-id="fct_gpu_prefix"]')).toContainText('cli:ops');
    await expect(facts.locator('tr[data-fact-id="fct_gpu_prefix"]')).toContainText('Never');

    const form = page.getByTestId('add-fact');
    await expect(form.getByRole('button', { name: 'Add fact' })).toBeDisabled();
    await form.getByLabel('Entity type').fill('host');
    await form.getByLabel('Entity id').fill('10.0.0.44');
    await form.getByLabel('Statement').fill('10.0.0.44 is the build server.');
    await form.getByLabel('Classification').selectOption('restricted');
    await form.getByRole('button', { name: 'Add fact' }).click();
    await expect(form).toContainText('classification is above your clearance');
    await expect(facts.locator('tbody tr')).toHaveCount(2);
    await form.getByLabel('Classification').selectOption('internal');
    await form.getByLabel('Applies to').selectOption('prefix');
    await form.getByLabel('Start of the entity ids').fill('10.0.0.4');
    await form.getByLabel('Expiry').selectOption('30d');
    await form.getByRole('button', { name: 'Add fact' }).click();
    const added = facts.locator('tbody tr', { hasText: '10.0.0.44 is the build server.' });
    await expect(added).toBeVisible();
    await expect(added.getByTestId('fact-scope')).toContainText('every host whose id starts with 10.0.0.4');
    await expect(added).not.toContainText('Never');
    await expect(form.getByLabel('Statement')).toHaveValue('');
    await axe(page);

    await added.getByRole('button', { name: /^Remove the fact about host/ }).click();
    const dialog = page.getByRole('alertdialog', { name: 'Remove this fact?' });
    await expect(dialog).toContainText('10.0.0.44 is the build server.');
    await dialog.getByRole('button', { name: 'Remove fact' }).click();
    await expect(facts.locator('tbody tr')).toHaveCount(2);
    await expect(facts).not.toContainText('build server');
  });

  test('a viewer reads knowledge but has no refresh, add, remove, confirm or reject', async ({ page }) => {
    await signIn(page, 'viewer');
    await page.goto('/knowledge');
    await expect(page.getByTestId('knowledge-read-only')).toBeVisible();
    await expect(page.getByTestId('knowledge-sources').locator('tbody tr')).toHaveCount(6);
    await expect(page.getByTestId('proposed-fact')).toHaveCount(2);
    await expect(page.getByTestId('proposed-not-used')).toBeVisible();
    await expect(page.getByTestId('environment-facts').locator('tbody tr')).toHaveCount(2);
    await expect(page.getByTestId('add-fact')).toHaveCount(0);
    await expect(page.locator('main').getByRole('button', { name: /Refresh|Confirm|Reject|Remove|Add fact/ })).toHaveCount(0);
    const csrf = ((await (await page.request.get('/v1/auth/session')).json()) as { csrf_token: string }).csrf_token;
    const res = await page.request.post('/v1/knowledge/facts/fct_prop_1/confirm', { data: {}, headers: { 'X-CSRF-Token': csrf } });
    expect(res.status()).toBe(403);
    await axe(page);
  });

  test('case memory: operator verdict or “model conclusion, unreviewed”; detail; clearance @tablet', async ({ page }) => {
    await signIn(page, 'operator');
    await page.goto('/knowledge');
    await page.getByRole('navigation', { name: 'Knowledge sections' }).getByRole('link', { name: 'Case memory' }).click();
    const table = page.getByRole('table', { name: /Cases/ });
    await expect(table.locator('tbody tr')).toHaveCount(2);
    const reviewed = table.locator('tr[data-case-id="case_tput_n1"]');
    await expect(reviewed.getByTestId('case-review')).toHaveAttribute('data-reviewed', 'true');
    await expect(reviewed.getByTestId('case-review')).toContainText('Operator verdict: benign');
    const unreviewed = table.locator('tr[data-case-id="case_vol_1013"]');
    await expect(unreviewed.getByTestId('case-review')).toHaveAttribute('data-reviewed', 'false');
    await expect(unreviewed.getByTestId('case-review')).toContainText('Model conclusion, unreviewed');
    await expect(unreviewed).toContainText("Model's decision: dismissed");
    await axe(page);

    await unreviewed.getByRole('link').first().click();
    await expect(page).toHaveURL(/\/knowledge\/cases\/case_vol_1013$/);
    const view = page.getByTestId('case');
    await expect(view.getByTestId('case-verdict')).toContainText('None yet.');
    await expect(view.getByTestId('case-model-conclusion')).toContainText('Decision: dismissed');
    await expect(view.getByTestId('case-model-conclusion').locator('blockquote')).toContainText('<img src=x onerror=');
    await expect(view).toContainText('ip:198.51.100.77');
    await expect(view).toContainText('Likely benign: unconfirmed');
    await expect(view.getByRole('link', { name: 'fnd_vol_1013' })).toHaveAttribute('href', '/findings/fnd_vol_1013');
    await expect(view.getByRole('link', { name: 'inv_swarm_1' })).toHaveAttribute('href', '/investigations/inv_swarm_1');
    expect(await page.locator('main img').count()).toBe(0);
    expect(await pwned(page)).toBeUndefined();
    await axe(page);

    await page.goto('/knowledge/cases/case_tput_n1');
    await expect(page.getByTestId('case-verdict')).toContainText('Benign by user:usr_operator');
    await page.goto('/knowledge/cases/fnd_tput_n1');
    await expect(page.getByTestId('case-verdict')).toContainText('Benign');

    await page.goto('/knowledge/cases/case_restricted_gpu');
    await expect(page.getByTestId('not-found-or-no-access')).toBeVisible();
    const hidden = await mainText(page);
    await page.goto('/knowledge/cases/case_zq_nonsense_9x');
    await expect(page.getByTestId('not-found-or-no-access')).toBeVisible();
    expect(await mainText(page)).toBe(hidden);

    await page.goto('/findings/fnd_vol_1013');
    const card = page.getByTestId('finding-case');
    await expect(card.getByTestId('case-review')).toContainText('Model conclusion, unreviewed');
    await card.getByRole('link', { name: 'Open the case' }).click();
    await expect(page).toHaveURL(/\/knowledge\/cases\/case_vol_1013$/);
  });

  test('keyboard: g c and g k go to Incidents and Knowledge', async ({ page }) => {
    await signIn(page, 'viewer');
    await page.locator('main').focus();
    await page.keyboard.press('g');
    await page.keyboard.press('c');
    await expect(page).toHaveURL(/\/incidents$/);
    await page.keyboard.press('g');
    await page.keyboard.press('k');
    await expect(page).toHaveURL(/\/knowledge$/);
  });

  for (const [name, viewport] of [
    ['1280', { width: 1280, height: 800 }],
    ['tablet', { width: 820, height: 1180 }],
  ] as const) {
    test.describe(`new pages at ${name}`, () => {
      test.use({ viewport });
      test(`no clipped control text and no sideways page scroll at ${name} wide`, async ({ page }) => {
        await signIn(page, 'admin');
        const problems: string[] = [];
        for (const path of ['/incidents', '/incidents/inc_ctx_office', '/knowledge', '/knowledge/cases', '/knowledge/cases/case_vol_1013', '/findings/fnd_vol_1013', '/investigations/inv_swarm_1', '/findings?disposition=unconfirmed']) {
          await page.goto(path);
          await expect(page.locator('main h1').first()).toBeVisible();
          await page.waitForTimeout(400);
          for (const p of await clippedControls(page)) problems.push(`${path}: ${p}`);
          const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
          if (overflow > 1) problems.push(`${path}: the page scrolls sideways by ${String(overflow)}px`);
        }
        await page.goto('/findings');
        for (const label of ['Likely benign', 'Priority']) {
          await page.getByRole('button', { name: /^Filter/ }).click();
          await page.getByRole('button', { name: new RegExp(`^${label}:`) }).click();
          for (const p of await clippedControls(page)) problems.push(`popover ${label}: ${p}`);
          await page.keyboard.press('Escape');
        }
        expect(problems).toEqual([]);
      });
    });
  }
});

test('without incidents, sources, facts or cases the pages say so; unknown ids read as not found @tablet', async ({ page }) => {
  await signIn(page, 'viewer');
  const nav = page.getByRole('navigation', { name: 'Primary' });
  await expect(nav.getByRole('link', { name: 'Incidents' })).toBeVisible();
  await expect(nav.getByRole('link', { name: 'Knowledge' })).toBeVisible();
  await page.goto('/incidents');
  await expect(page.getByText('No incidents.')).toBeVisible();
  await axe(page);
  await page.goto('/knowledge');
  await expect(page.getByText('No knowledge sources.')).toBeVisible();
  await expect(page.getByText('No proposals are waiting for review.')).toBeVisible();
  await expect(page.getByText(/No environment facts yet/)).toBeVisible();
  await expect(page.getByTestId('proposed-not-used')).toBeVisible();
  await axe(page);
  await page.goto('/knowledge/cases');
  await expect(page.getByText('No cases yet.')).toBeVisible();
  await axe(page);
  for (const path of ['/incidents/inc_zq_nonsense_9x', '/knowledge/cases/case_zq_nonsense_9x']) {
    await page.goto(path);
    await expect(page.getByTestId('not-found-or-no-access')).toBeVisible();
    expect((await page.locator('main').innerText()).includes('nonsense')).toBe(false);
  }
  await page.goto(`/findings/${SEED.compute}`);
  await expect(page.getByTestId('priority-badge')).toContainText('Normal priority');
  await expect(page.getByTestId('disposition')).toHaveCount(0);
  await expect(page.getByTestId('incident-link')).toHaveCount(0);
  await expect(page.getByTestId('finding-case')).toContainText('No case is recorded for this finding yet.');
});

test('an operator adds and removes an environment fact; feedback gives the finding’s case an operator verdict', async ({ page }) => {
  await signIn(page, 'operator');
  await page.goto('/knowledge');
  const facts = page.getByTestId('environment-facts');
  const form = page.getByTestId('add-fact');
  await form.getByLabel('Entity type').fill('host');
  await form.getByLabel('Entity id').fill(SEED.entity[1]);
  await form.getByLabel('Statement').fill('This host is the nightly backup server.');
  await form.getByRole('button', { name: 'Add fact' }).click();
  const added = facts.locator('tbody tr', { hasText: 'This host is the nightly backup server.' });
  await expect(added).toBeVisible();
  await expect(added.getByTestId('fact-scope')).toContainText(`host ${SEED.entity[1]}`);
  await expect(added).toContainText('Never');
  const stored = (await (await page.request.get('/v1/knowledge/facts?status=confirmed')).json()) as { items: { statement: string; status: string; author: string }[] };
  expect(stored.items.filter((f) => f.statement === 'This host is the nightly backup server.' && f.status === 'confirmed' && f.author.startsWith('user:'))).toHaveLength(1);
  await added.getByRole('button', { name: /^Remove the fact about host/ }).click();
  await page.getByRole('alertdialog', { name: 'Remove this fact?' }).getByRole('button', { name: 'Remove fact' }).click();
  await expect(facts.getByText(/No environment facts yet/)).toBeVisible();
  expect(((await (await page.request.get('/v1/knowledge/facts')).json()) as { items: unknown[] }).items).toHaveLength(0);

  await page.goto(`/findings/${SEED.compute}`);
  await expect(page.getByTestId('finding-case')).toContainText('No case is recorded for this finding yet.');
  // Feedback is folded away in the side panel until it is opened.
  await page.locator('summary', { hasText: 'Feedback' }).click();
  await page.getByRole('radio', { name: /True positive/ }).check();
  await page.getByRole('button', { name: /Record feedback|Submit feedback|Send feedback/ }).click();
  await expect(page.getByTestId('finding-case').getByTestId('case-review')).toContainText('Operator verdict: true positive');
  await page.getByTestId('finding-case').getByRole('link', { name: 'Open the case' }).click();
  await expect(page.getByTestId('case-verdict')).toContainText('True positive by user:');
  await expect(page.getByTestId('case-model-conclusion')).toBeVisible();
  await page.getByRole('link', { name: 'Case memory' }).first().click();
  await expect(page.getByRole('table', { name: /Cases/ }).locator('tbody tr')).toHaveCount(1);
  await expect(page.getByRole('table', { name: /Cases/ })).toContainText('Operator verdict: true positive');
});
