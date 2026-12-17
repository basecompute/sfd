import { BACKEND, control, expect, mockOnly, SEED, signIn, test } from './support/test';

test('live triage: a finding arrives, evidence is inspected, a finding is acknowledged and a second browser sees it @tablet', async ({ page, browser, baseURL, produceFinding }) => {
  await signIn(page, 'operator');
  await page.goto(BACKEND === 'real' ? '/findings?test=include' : '/findings');
  const table = page.getByRole('table', { name: 'Findings' });
  await expect(table).toBeVisible();

  const other = await browser.newContext({ baseURL, viewport: page.viewportSize() ?? undefined });
  const page2 = await other.newPage();
  const v2: string[] = [];
  page2.on('console', (m) => {
    if (m.text().startsWith('CSP:')) v2.push(m.text());
  });
  await page2.addInitScript(() => {
    document.addEventListener('securitypolicyviolation', (e) => {
      console.log(`CSP: ${e.violatedDirective} ${e.sourceFile}:${String(e.lineNumber)} ${e.sample}`);
    });
  });
  await signIn(page2, 'admin');

  const created = await produceFinding({ finding_id: 'fnd_live_1', title: 'Unusual outbound data volume from host:10.0.0.99', severity: 'high', evidence_refs: ['ev_vol_1013'] });
  await expect(page.getByText(/1 new finding/)).toBeVisible({ timeout: 20_000 });
  await page.keyboard.press('n');
  const row = created.finding_id ? table.locator(`tr[data-finding-id="${created.finding_id}"]`) : table.locator('tr', { hasText: created.title ?? '' });
  await expect(row).toBeVisible();
  if (BACKEND === 'real') await expect(row.getByText('Test', { exact: true })).toBeVisible();
  await row.getByRole('link').first().click();
  await expect(page.getByRole('heading', { level: 1 })).toContainText(created.title ?? '');

  await page.goto(`/findings/${SEED.network}`);
  await expect(page.getByRole('heading', { name: 'Evidence' })).toBeVisible();
  await expect(page.locator('article[id^="ev-"]').first()).toBeVisible();

  await page.goto(`/findings/${SEED.ackable}`);
  await expect(page.getByTestId('finding-revision')).toHaveText('Revision 1');
  await page2.goto(`/findings/${SEED.ackable}`);
  await expect(page2.getByLabel('Status controls')).toContainText('Open');
  await page.keyboard.press('a');
  await expect(page.getByLabel('Status controls')).toContainText('Acknowledged');
  await expect(page.getByTestId('finding-revision')).not.toHaveText('Revision 1');
  const revisionText = (await page.getByTestId('finding-revision').textContent()) ?? '';
  // Revision history is folded away on the finding page until it is opened.
  await page.locator('summary', { hasText: 'Revision history' }).click();
  await expect(page.getByRole('table', { name: /Revisions of this finding/ })).toContainText('Status Open → Acknowledged');

  await expect(page2.getByLabel('Status controls')).toContainText('Acknowledged', { timeout: 20_000 });
  await expect(page2.getByTestId('finding-revision')).toHaveText(revisionText);

  const api = await page.request.get(`/v1/findings/${SEED.ackable}`);
  const body = (await api.json()) as { finding: { revision: number; status: string } };
  expect(`Revision ${String(body.finding.revision)}`).toBe(revisionText);
  expect(body.finding.status).toBe('acknowledged');
  expect(v2, 'CSP violations in the second browser').toEqual([]);
  await other.close();
});

test('revision conflict: what changed (with new evidence) is shown, and the action is retried on the new revision', async ({ page, request }) => {
  mockOnly('needs an engine update whose stream event has not arrived yet');
  await signIn(page, 'operator');
  await page.goto('/findings/fnd_vol_1013');
  await expect(page.getByTestId('finding-revision')).toHaveText('Revision 1');
  await control(request, 'findings/fnd_vol_1013/evidence-update', { silent: true, count: 3 });
  await page.getByLabel('Status controls').getByRole('button', { name: /Acknowledge/ }).click();
  const dialog = page.getByRole('alertdialog');
  await expect(dialog).toContainText('This finding changed since you opened it');
  await expect(dialog.getByTestId('conflict-summary')).toHaveText('Updated by the engine since you opened it: 3 new evidence items.');
  await expect(dialog).toContainText('Current status: Open');
  await expect(page.getByLabel('Status controls')).toContainText('Status Open');
  await dialog.getByRole('button', { name: /Acknowledge revision 2/ }).click();
  await expect(page.getByLabel('Status controls')).toContainText('Acknowledged');
  await expect(page.getByTestId('finding-revision')).toHaveText('Revision 3');
});

test('a status change can land more than one revision ahead; the UI uses the returned revision', async ({ page, request }) => {
  mockOnly('needs held engine content');
  await signIn(page, 'operator');
  await page.goto('/findings/fnd_vol_1013');
  await expect(page.getByTestId('finding-revision')).toHaveText('Revision 1');
  await control(request, 'findings/fnd_vol_1013/pending-engine-update');
  await page.getByLabel('Status controls').getByRole('button', { name: /Resolve/ }).click();
  await expect(page.getByLabel('Status controls')).toContainText('Resolved');
  await expect(page.getByTestId('finding-revision')).toHaveText('Revision 3');
  await page.getByLabel('Status controls').getByRole('button', { name: /Reopen/ }).click();
  await expect(page.getByLabel('Status controls')).toContainText('Status Open');
  await expect(page.getByTestId('finding-revision')).toHaveText('Revision 4');
  await expect(page.getByRole('alertdialog')).toHaveCount(0);
});

test('feedback and dead-letter retry from the finding page', async ({ page }) => {
  await signIn(page, 'operator');
  await page.goto(`/findings/${SEED.deadDelivery}`);
  // Feedback is folded away until it is opened; Deliveries opens by itself because one has failed.
  await page.locator('summary', { hasText: 'Feedback' }).click();
  await page.getByRole('radio', { name: /Benign/ }).check();
  await page.getByLabel('Note (optional)').fill('Backup job <b>moved</b> to a new provider.');
  await page.getByRole('button', { name: /Record feedback on revision 1/ }).click();
  await expect(page.getByText('Feedback recorded')).toBeVisible();
  await expect(page.getByLabel('Feedback note')).toHaveText('Backup job <b>moved</b> to a new provider.');
  await page.getByRole('button', { name: 'Retry delivery' }).first().click();
  await expect(page.getByText(/Delivery queued for retry|Not retried/)).toBeVisible();
});

test('a superseded delivery retry is explained, not shown as an error', async ({ page, request }) => {
  mockOnly('needs a newer delivered revision');
  await control(request, 'findings/fnd_exfil_1013/deliver-newer', { output: 'vendor-slack' });
  await signIn(page, 'operator');
  await page.goto('/findings/fnd_exfil_1013');
  await page.getByRole('button', { name: 'Retry delivery' }).click();
  await expect(page.getByText('Not retried: superseded')).toBeVisible();
  await expect(page.getByText(/Revision 2 was already delivered to this output/)).toBeVisible();
  await expect(page.getByRole('alert').filter({ hasText: 'Retry failed' })).toHaveCount(0);
});

test('a burst of stream events does not cause a refetch storm', async ({ page, request }) => {
  mockOnly('needs a burst of change events');
  await signIn(page, 'viewer');
  await page.goto('/findings');
  await expect(page.getByRole('table', { name: 'Findings' })).toBeVisible();
  await page.waitForTimeout(500);
  await control(request, 'requests/reset');
  await control(request, 'burst', { count: 60 });
  await page.waitForTimeout(2500);
  const log = (await control(request, 'requests')) as string[];
  const lists = log.filter((l) => l === 'GET /v1/findings').length;
  const overviews = log.filter((l) => l === 'GET /v1/overview').length;
  expect(lists).toBeLessThanOrEqual(2);
  expect(overviews).toBeLessThanOrEqual(1);
});
