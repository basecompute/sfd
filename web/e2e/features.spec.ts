import { chooseVariants, fillRequired } from './support/forms';
import { axe, BACKEND, control, expect, mockOnly, SEED, signIn, test, shot } from './support/test';

test('setup checklist: the end-to-end synthetic check runs and its finding is shown as a Test, out of totals @tablet', async ({ page }) => {
  await signIn(page, 'admin');
  await page.goto('/');
  const before = await page.getByText('Open findings', { exact: true }).locator('..').locator('div').nth(1).textContent();
  await page.goto('/getting-started');
  const panel = page.getByTestId('synthetic-check');
  await panel.getByRole('button', { name: 'Run the end-to-end check' }).click();
  await expect(panel).toHaveAttribute('data-phase', 'found', { timeout: 30_000 });
  await expect(panel).toContainText('The pipeline produced the synthetic finding');
  await expect(page.getByRole('heading', { name: /Verify an end-to-end synthetic finding/ }).locator('..')).toContainText('Done');
  await panel.getByRole('link', { name: 'open it' }).click();
  await expect(page.getByTestId('synthetic-banner')).toBeVisible();
  await expect(page.locator('header').getByText('Test', { exact: true }).first()).toBeVisible();
  await page.goto('/findings?status=all');
  await expect(page.locator('tr', { hasText: '[SYNTHETIC TEST]' })).toHaveCount(0);
  await page.getByRole('button', { name: /^Filter/ }).click();
  await page.getByLabel('Include test findings').check();
  await expect(page).toHaveURL(/test=include/);
  await expect(page.locator('tr', { hasText: '[SYNTHETIC TEST]' }).getByText('Test', { exact: true })).toBeVisible();
  await page.goto('/');
  await expect(page.getByTestId('synthetic-excluded')).toContainText('Test findings from the end-to-end check are not counted here');
  const after = await page.getByText('Open findings', { exact: true }).locator('..').locator('div').nth(1).textContent();
  expect(after).toBe(before);
});

test('setup checklist: a runtime without the synthetic check shows the step as unavailable', async ({ page, request }) => {
  mockOnly('needs a runtime that answers 501');
  await control(request, 'synthetic-unsupported');
  await signIn(page, 'admin');
  await page.goto('/getting-started');
  await page.getByTestId('synthetic-check').getByRole('button', { name: 'Run the end-to-end check' }).click();
  await expect(page.getByRole('heading', { name: /Verify an end-to-end synthetic finding/ }).locator('..')).toContainText('Not yet available in this build');
  await expect(page.getByText(/cannot run the end-to-end check/)).toBeVisible();
});

test('guided output form: secret fields take references only; leaving the trust boundary must be acknowledged', async ({ page }) => {
  await signIn(page, 'admin');
  await page.goto('/integrations');
  await page.getByRole('button', { name: 'Add output' }).click();
  const form = page.getByTestId('resource-form');
  await expect(form).toBeVisible();
  const type = form.getByLabel('Type', { exact: true });
  if (BACKEND === 'mock') await type.selectOption('webhook');
  await form.getByLabel(/^Id/).fill('soc-hook');
  await form.getByLabel(/^Url/).fill('https://hooks.vendor.example/sfd');
  const secret = form.getByLabel(/^Signing key/);
  await expect(secret).toHaveAccessibleDescription(/secret:\/\/vault\/path/);
  await secret.fill('plaintext-key');
  await page.getByRole('button', { name: 'Validate' }).click();
  await expect(form.getByText('Enter a secret reference (secret://…), never the secret itself.')).toBeVisible();
  await secret.fill('secret://vault/sfd/hook');
  await page.getByRole('button', { name: 'Validate' }).click();
  const confirm = form.getByTestId('trust-boundary-confirmation');
  if (BACKEND === 'mock') await expect(confirm).toHaveAttribute('data-described', 'server');
  await expect(confirm).toContainText('This output leaves your trust boundary');
  await expect(confirm).toContainText('https://hooks.vendor.example');
  const add = page.getByRole('button', { name: 'Add output' }).last();
  await expect(add).toBeDisabled();
  await confirm.getByRole('checkbox', { name: /I understand that findings/ }).check();
  await expect(add).toBeDisabled();
  await confirm.getByTestId('ack-boundary').getByRole('checkbox').check();
  const widen = form.getByTestId('resource-egress-widening');
  if (BACKEND === 'mock') await expect(widen.locator('[data-kind="output_added"]')).toContainText('A new output will receive findings');
  if ((await widen.count()) > 0) {
    await expect(add).toBeDisabled();
    await widen.getByTestId('confirm-widening').getByRole('checkbox').check();
  }
  await expect(add).toBeEnabled();
  await add.click();
  await expect(page.getByText('The output was added')).toBeVisible();
  if (BACKEND === 'mock') {
    const card = page.getByRole('region', { name: 'Output soc-hook' });
    await expect(card.getByTestId('leaves-trust-boundary')).toContainText('This output sends findings outside the trust boundary.');
  }
});

test('guided source form with JSON fallback for complex fields, and the advanced JSON editor', async ({ page }) => {
  await signIn(page, 'admin');
  await page.goto('/sources');
  await page.getByRole('button', { name: 'Add source' }).click();
  const form = page.getByTestId('resource-form');
  if (BACKEND === 'mock') {
    await form.getByLabel('Type', { exact: true }).selectOption('prometheus');
    await expect(form.locator('[data-field="/auth"][data-kind="json"]')).toBeAttached();
    await expect(form.locator('[data-field="/labels"][data-kind="map"]')).toBeVisible();
    await expect(form.locator('[data-field="/queries"][data-kind="string-list"]')).toBeVisible();
    await expect(form.locator('[data-field="/bearer_token"][data-kind="secret"]')).toBeVisible();
    await form.getByLabel('Type', { exact: true }).selectOption('jsonl');
  }
  await form.getByLabel(/^(Source id|Id)/).fill('new-source');
  await form.getByLabel(/^(File path|Path)/).fill('/var/log/app.jsonl');
  await form.getByLabel('Edit as JSON (advanced)').check();
  await expect(form.getByLabel('Configuration entry (JSON)')).toHaveValue(/"path": "\/var\/log\/app.jsonl"/);
  await form.getByLabel('Edit as JSON (advanced)').uncheck();
  await page.getByRole('button', { name: 'Validate' }).click();
  await expect(form.getByText(/No change in detection coverage|Coverage impact/)).toBeVisible();
  await page.getByRole('button', { name: 'Add source' }).last().click();
  await expect(page.getByText('The source was added')).toBeVisible();
});

test('raising an output’s maximum classification is called out before it is applied', async ({ page }) => {
  mockOnly('the mock’s output types declare max_classification');
  await signIn(page, 'admin');
  await page.goto('/integrations');
  const card = page.getByRole('region', { name: 'Output soc-webhook' });
  await card.getByRole('button', { name: 'Edit' }).click();
  const form = page.getByTestId('resource-form');
  await form.getByLabel(/^Signing key/).fill('secret://sfd/webhook-signing-key');
  await form.getByLabel(/^Max classification/).selectOption('restricted');
  await page.getByRole('button', { name: 'Validate' }).click();
  const confirm = form.getByTestId('trust-boundary-confirmation');
  await expect(confirm).toHaveAttribute('data-described', 'server');
  await expect(confirm).toContainText('More sensitive findings will be sent');
  await expect(confirm.getByTestId('ack-raise')).toContainText('raised from confidential to restricted');
  const apply = page.getByRole('button', { name: 'Apply change' });
  await confirm.getByRole('checkbox', { name: /I understand that findings/ }).check();
  await expect(apply).toBeDisabled();
  await confirm.getByTestId('ack-raise').getByRole('checkbox').check();
  await expect(apply).toBeEnabled();
});

test('when the runtime cannot describe an output, the confirmation says it is an estimate', async ({ page, request }) => {
  mockOnly('needs a runtime that cannot describe outputs');
  await control(request, 'outputs-undescribed');
  await signIn(page, 'admin');
  await page.goto('/integrations');
  await page.getByRole('button', { name: 'Add output' }).click();
  const form = page.getByTestId('resource-form');
  await form.getByLabel('Type', { exact: true }).selectOption('webhook');
  await form.getByLabel(/^Id/).fill('soc-hook-2');
  await form.getByLabel(/^Url/).fill('https://hooks.vendor.example/sfd');
  await form.getByLabel(/^Signing key/).fill('secret://vault/sfd/hook');
  await page.getByRole('button', { name: 'Validate' }).click();
  const confirm = form.getByTestId('trust-boundary-confirmation');
  await expect(confirm).toHaveAttribute('data-described', 'estimate');
  await expect(confirm).toContainText('the dashboard’s estimate from the configuration');
  await expect(confirm.getByTestId('ack-boundary')).toBeVisible();
});

test('the vendor output that leaves the trust boundary is unmissable on the integrations page', async ({ page }) => {
  mockOnly('the real seed has only an internal webhook');
  await signIn(page, 'admin');
  await page.goto('/integrations');
  await expect(page.getByRole('region', { name: 'Output vendor-slack' }).getByTestId('leaves-trust-boundary')).toBeVisible();
  await expect(page.getByRole('region', { name: 'Output soc-webhook' }).getByTestId('leaves-trust-boundary')).toHaveCount(0);
});

test('server-side confidence filter pages through short pages; severity sort', async ({ page }) => {
  await signIn(page, 'viewer');
  await page.goto('/findings?confidence=low');
  const table = page.getByRole('table', { name: 'Findings' });
  await expect(table.locator('tbody tr[data-finding-id]').first()).toBeVisible();
  const levels = await table.locator('tbody tr[data-finding-id]').evaluateAll((rows) => rows.map((r) => r.textContent ?? ''));
  expect(levels.every((t) => /Low/.test(t))).toBe(true);
  await expect(page.getByText(/applied to the findings loaded/)).toHaveCount(0);
  await page.goto('/findings?sort=severity_desc&status=all');
  await expect(table.locator('tbody tr[data-finding-id]').first()).toContainText('Critical');
});

test('finding detail shows the severity and confidence origin, its limitations and the engine notes', async ({ page }) => {
  await signIn(page, 'viewer');
  await page.goto(`/findings/${SEED.network}`);
  const origin = page.getByTestId('origin');
  await expect(origin).toContainText('Initially');
  if (BACKEND === 'mock') {
    await expect(origin).toContainText('What cannot be reconstructed');
    await expect(page.getByTestId('engine-notes')).toContainText('held for the current 5-minute bucket');
  }
});

test('administrator unlocks a locked-out user', async ({ page, request }) => {
  mockOnly('needs a locked-out user');
  await control(request, 'users/viewer/lock');
  await signIn(page, 'admin');
  await page.goto('/settings/users');
  const row = page.getByRole('row', { name: /viewer/ });
  await expect(row).toContainText('Locked until');
  await row.getByRole('button', { name: 'Unlock viewer' }).click();
  await expect(page.getByText('Unlocked viewer')).toBeVisible();
  await expect(row).toContainText('Active');
});

test('configuration rollback is confirmed with the server’s own dry run', async ({ page }) => {
  mockOnly('the real seed has a single configuration revision');
  await signIn(page, 'admin');
  await page.goto('/sources/zeek-office');
  await page.getByRole('button', { name: 'Disable source' }).click();
  await page.getByRole('dialog', { name: /Disable source/ }).getByRole('button', { name: 'Disable source' }).click();
  await expect(page.getByText('Configuration changed')).toBeVisible();
  await page.goto('/settings/configuration?revision=1');
  await page.getByRole('button', { name: 'Roll back to revision 1' }).click();
  const dialog = page.getByRole('alertdialog');
  await expect(dialog).toContainText('validated by the server');
  await expect(dialog).toContainText('/sources/0/enabled');
  await dialog.getByRole('button', { name: /Apply 1 change/ }).click();
  await expect(page.getByText(/Rolled back/)).toBeVisible();
});

test('links to your own tools: values encoded, observed range filled, https or loopback only', async ({ page, request, upstream }) => {
  await signIn(page, 'viewer');
  const detail = (await (await page.request.get(`/v1/findings/${SEED.network}`)).json()) as { finding: { entities: { type: string; id: string }[]; first_observed_at: string } };
  const entity = detail.finding.entities[0]!;
  await page.goto(`/findings/${SEED.network}`);
  // The finding's own look-ups (observed range) sit in Related entities, folded away until opened.
  const related = page.locator('details', { has: page.locator('summary', { hasText: 'Related entities' }) });
  await related.locator('summary').click();
  const kibana = related.getByRole('link', { name: /Logs in Kibana/ }).first();
  await expect(kibana).toHaveAttribute('href', new RegExp(`^https://kibana\\.example\\.internal/.*host:${encodeURIComponent(entity.id).replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}`));
  await expect(kibana).toHaveAttribute('rel', 'noopener noreferrer');
  await expect(kibana).toContainText('(kibana.example.internal)');
  const grafana = related.getByRole('link', { name: /Metrics in Grafana/ }).first();
  await expect(grafana).toHaveAttribute('href', new RegExp(`from=${String(Date.parse(detail.finding.first_observed_at))}`));
  await expect(page.locator('article[id^="ev-"]').first().getByTestId('external-links')).toBeVisible();
  expect(upstream).toBeTruthy();
  if (BACKEND === 'mock') {
    // Unsafe templates are never built, whatever an administrator configured.
    await control(request, 'links', {
      items: [
        { purpose: 'logs', label: 'Plain http', url_template: 'http://logs.example/?h={entity_id}' },
        { purpose: 'logs', label: 'Script', url_template: 'javascript:alert({entity_id})' },
        { purpose: 'logs', label: 'Host placeholder', url_template: 'https://{entity_id}.example/' },
      ],
    });
    await page.reload();
    await expect(page.getByRole('heading', { level: 1 })).toBeVisible();
    await expect(page.getByTestId('external-links')).toHaveCount(0);
  }
});

test('packs show their summary from the display metadata', async ({ page }) => {
  await signIn(page, 'admin');
  await page.goto('/packs');
  const table = page.getByRole('table').first();
  await expect(table).toBeVisible();
  const display = (await (await page.request.get('/v1/packs/display')).json()) as { items: { display: { summary?: string | null } | null }[] };
  const withSummary = display.items.filter((x) => x.display?.summary).length;
  await expect(page.getByTestId('pack-summary')).toHaveCount(withSummary);
  if (BACKEND === 'mock') await expect(page.getByTestId('pack-summary').first()).toContainText('Flow and DNS anomalies');
});

test('runtime problems (plain strings): every problem is shown, grouped, unknown kinds under Other; store telemetry', async ({ page, request }) => {
  mockOnly('needs a runtime that reports these problems on demand');
  await control(request, 'health', {
    problems: [
      'store: writer held for 12 s by ingest batch 4411',
      'store: 3 read-pool waiters',
      'source zeek-office: capture dropped 1,200 events (ring buffer full)',
      'pack network-security: reduced coverage for streaming source kafka-flows',
      'quantum flux capacitor reports ‮unknown condition',
    ],
    store: { current_writer: { owner: 'ingest', held_ms: 12000 }, read_waiters: 3, write_waiters: 1, readers_in_use: 4, wal_bytes: 734003200, slow_logged: 2, stuck_reader_ms: 45000 },
  });
  await signIn(page, 'admin');
  await page.goto('/runtime');
  const problems = page.getByTestId('runtime-problems');
  await expect(problems).toContainText('5 problems reported by the runtime');
  await expect(problems.locator('[data-problem-group="store"] li')).toHaveCount(2);
  await expect(problems.locator('[data-problem-group="source"] li')).toHaveCount(1);
  await expect(problems.locator('[data-problem-group="pack"] li')).toHaveCount(1);
  await expect(problems.locator('[data-problem-group="other"]')).toContainText('quantum flux capacitor');
  await expect(problems.locator('[data-problem-group="other"]')).toContainText('⟨U+202E⟩');
  const store = page.getByTestId('runtime-store');
  await expect(store).toContainText('Held');
  await expect(store).toContainText('700.0 MB');
  await expect(store).toContainText('Stuck reader ms: 45000');
  await axe(page);
});

test('typed runtime problems: grouped by kind, severity and since shown, subjects linked, unknown kinds under Other', async ({ page, request }) => {
  mockOnly('needs a runtime that reports these problems on demand');
  await control(request, 'health', {
    problems: ['store writer held', 'source capture drops', 'odd'],
    details: [
      { kind: 'store.writer_held', severity: 'critical', subject: null, message: 'The store writer has been held for 12 s.', since: '2026-12-12T06:00:00Z' },
      { kind: 'source.capture_drops', severity: 'warning', subject: 'zeek-office', message: 'Dropping captured data (ring buffer full).', since: null },
      { kind: 'quantum.flux', severity: 'info', subject: null, message: 'Something this dashboard has never heard of \u202E.', since: null },
    ],
  });
  await signIn(page, 'admin');
  await page.goto('/runtime');
  const problems = page.getByTestId('runtime-problems');
  await expect(problems).toHaveAttribute('data-typed', 'true');
  await expect(problems).toContainText('3 problems reported by the runtime');
  const store = problems.locator('[data-problem-group="store"] [data-kind="store.writer_held"]');
  await expect(store).toContainText('critical');
  await expect(store).toContainText('since');
  await problems.locator('[data-problem-group="source"]').getByRole('link', { name: 'zeek-office' }).click();
  await expect(page).toHaveURL(/\/sources\/zeek-office$/);
  await page.goBack();
  await expect(page.getByTestId('runtime-problems').locator('[data-problem-group="other"]')).toContainText('⟨U+202E⟩');
  await axe(page);
});

test('egress policy: add a rule (widening confirmed separately), then remove one and see the blocked output; Runtime shows output.not_approved', async ({ page, request }) => {
  mockOnly('the real flows are covered against the UI test server and the daemon');
  expect(request).toBeTruthy();
  await signIn(page, 'admin');
  await page.goto('/settings/egress');
  const editor = page.getByTestId('egress-editor');
  await editor.getByRole('button', { name: 'Add a rule' }).click();
  const form = editor.getByTestId('egress-form');
  await form.getByLabel('Host', { exact: true }).fill('kafka-1.internal');
  await form.getByLabel('Address class').selectOption('private');
  await form.getByLabel(/^Transports/).fill('kafka');
  await form.getByRole('button', { name: 'Add to the allowlist' }).click();
  await expect(form.getByText('Ports are required for kafka.')).toBeVisible();
  await form.getByLabel(/^Ports/).fill('9093');
  await form.getByRole('button', { name: 'Add to the allowlist' }).click();
  await editor.getByRole('button', { name: /Review the change/ }).click();
  const review = editor.getByTestId('egress-review');
  await expect(review.getByTestId('egress-widening')).toContainText('A new destination becomes reachable.');
  const apply = review.getByRole('button', { name: 'Confirm widening and apply' });
  await expect(review.getByTestId('confirm-widening').getByRole('checkbox')).not.toBeChecked();
  await expect(apply).toBeDisabled();
  await review.getByTestId('confirm-widening').getByRole('checkbox').check();
  await apply.click();
  await expect(page.getByText('Egress policy applied').last()).toBeVisible({ timeout: 30_000 });
  await expect(editor.getByTestId('egress-rules').locator('[data-rule]')).toHaveCount(3);
  await editor.getByTestId('egress-rules').locator('[data-rule]').first().getByRole('button', { name: /Remove/ }).click();
  await editor.getByRole('button', { name: /Review the change/ }).click();
  const blocked = editor.getByTestId('egress-blocked');
  await expect(blocked).toContainText('would be cut off');
  await expect(blocked).toContainText('Output');
  await expect(editor.getByTestId('egress-review')).toContainText('This change does not widen egress.');
  await editor.getByTestId('egress-review').getByRole('button', { name: 'Apply' }).click();
  await expect(page.getByText('Egress policy applied').last()).toBeVisible({ timeout: 30_000 });
  await page.goto('/runtime');
  await expect(page.getByTestId('runtime-problems').locator('[data-kind="output.not_approved"]')).toBeVisible();
});

test('egress policy: switching to external needs its own confirmation; a stale base asks for a reload; field errors land on the rules', async ({ page, request }) => {
  mockOnly('needs a concurrent change and an invalid rule on demand');
  await signIn(page, 'admin');
  await page.goto('/settings/egress');
  const editor = page.getByTestId('egress-editor');
  await editor.getByLabel('Mode').selectOption('external');
  await expect(editor).toContainText('the most consequential setting');
  await editor.getByRole('button', { name: /Review the change/ }).click();
  const review = editor.getByTestId('egress-review');
  await expect(review.locator('[data-kind="network_mode_external"]')).toBeVisible();
  await review.getByTestId('confirm-widening').getByRole('checkbox').check();
  const apply = review.getByRole('button', { name: 'Confirm widening and apply' });
  await expect(apply).toBeDisabled();
  await review.getByTestId('confirm-external').getByRole('checkbox').check();
  await expect(apply).toBeEnabled();
  await control(request, 'config-bump');
  await apply.click();
  await expect(editor.getByTestId('egress-error')).toContainText('changed since you loaded this page');
  await editor.getByRole('button', { name: 'Reload the current policy' }).click();
  await expect(page.getByTestId('egress-editor').getByLabel('Mode')).toHaveValue('local-only');
  await page.getByTestId('egress-editor').getByRole('button', { name: 'Add a rule' }).click();
  const form = page.getByTestId('egress-form');
  await form.getByLabel('Host', { exact: true }).fill('bad..host');
  await form.getByRole('button', { name: 'Add to the allowlist' }).click();
  await page.getByTestId('egress-editor').getByRole('button', { name: /Review the change/ }).click();
  await expect(page.getByTestId('egress-rules').locator('[data-rule]').last()).toContainText('not a valid host name');
});

test('egress policy against the real API: add a rule with confirmation, remove it, see the blocked output and output.not_approved on Runtime', async ({ page }) => {
  test.skip(BACKEND !== 'real', 'real API');
  await signIn(page, 'admin');
  await page.goto('/settings/egress');
  const editor = page.getByTestId('egress-editor');
  await editor.getByRole('button', { name: 'Add a rule' }).click();
  const form = editor.getByTestId('egress-form');
  await form.getByLabel(/^Host/).fill('hooks.example.internal');
  const cls = form.getByLabel('Address class');
  if ((await cls.count()) > 0) await cls.selectOption('private');
  const ports = form.getByLabel(/^Ports/);
  await ports.fill('443');
  await form.getByRole('button', { name: 'Add to the allowlist' }).click();
  await editor.getByRole('button', { name: /Review the change/ }).click();
  const review = editor.getByTestId('egress-review');
  await expect(review.getByTestId('egress-widening')).toBeVisible();
  await review.getByTestId('confirm-widening').getByRole('checkbox').check();
  await review.getByRole('button', { name: 'Confirm widening and apply' }).click();
  await expect(page.getByText('Egress policy applied').last()).toBeVisible({ timeout: 30_000 });
  const rules = page.getByTestId('egress-rules').locator('[data-rule]');
  await rules.filter({ hasText: 'hooks.example.internal' }).getByRole('button', { name: /Remove/ }).click();
  await page.getByTestId('egress-editor').getByRole('button', { name: /Review the change/ }).click();
  const blocked = page.getByTestId('egress-blocked');
  await expect(blocked).toContainText('would be cut off');
  await page.getByTestId('egress-review').getByRole('button', { name: 'Apply' }).click();
  await expect(page.getByText('Egress policy applied').last()).toBeVisible({ timeout: 30_000 });
  await expect
    .poll(
      async () => {
        await page.goto('/runtime');
        await expect(page.getByRole('heading', { name: 'Runtime', level: 1 })).toBeVisible();
        await page.waitForTimeout(1000);
        return page.getByTestId('runtime-problems').locator('[data-kind="output.not_approved"]').count();
      },
      { timeout: 30_000 },
    )
    .toBeGreaterThan(0);
});

test('typed problems arrive on the live stream and update the Runtime page without a reload; every documented prefix has a group', async ({ page, request }) => {
  mockOnly('needs a health change pushed on demand');
  await signIn(page, 'admin');
  await page.goto('/runtime');
  await expect(page.locator('[data-connection="live"]')).toBeVisible();
  const kinds = ['output.not_approved', 'delivery.breaker_open', 'pipeline.held', 'stream.in_order_recovery', 'config.warning', 'config.file_differs', 'config.removed_output', 'investigation.backlog', 'inference.evaluation_mode', 'something.new'];
  await control(request, 'health-event', {
    status: 'degraded',
    problems: kinds,
    problem_details: kinds.map((kind) => ({ kind, severity: 'warning', subject: kind.startsWith('output') || kind.startsWith('delivery') ? 'soc-webhook' : null, message: `problem ${kind}`, since: null })),
  });
  const problems = page.getByTestId('runtime-problems');
  await expect(problems).toContainText(`${String(kinds.length)} problems reported by the runtime`);
  await expect(page.getByTestId('health-stream-at')).toBeVisible();
  for (const g of ['output', 'delivery', 'pipeline', 'stream', 'config', 'investigation', 'inference', 'other']) await expect(problems.locator(`[data-problem-group="${g}"]`)).toBeVisible();
  await expect(problems.locator('[data-problem-group="config"] li')).toHaveCount(3);
  await expect(problems.locator('[data-problem-group="other"]')).toContainText('something.new');
  await expect(problems.locator('[data-problem-group="output"]').getByRole('link', { name: 'soc-webhook' })).toHaveAttribute('href', /\/integrations\?output=soc-webhook/);
});

test('an idle source says so from the source list (no administrator-only detail needed)', async ({ page }) => {
  mockOnly('the mock marks one source idle');
  await signIn(page, 'admin');
  await page.goto('/sources');
  const row = page.locator('tr').filter({ hasText: 'prometheus-dc1' });
  await expect(row.getByTestId('source-idle')).toContainText('Treated as idle since');
  await expect(page.locator('tr').filter({ hasText: 'zeek-office' }).getByTestId('source-idle')).toHaveCount(0);
  await page.getByRole('button', { name: 'Sign out' }).click();
  await signIn(page, 'viewer');
  await expect(page.locator('tr').filter({ hasText: 'prometheus-dc1' }).getByTestId('source-idle')).toContainText('Treated as idle since');
});

test('a rollback that widens egress needs the same explicit confirmation', async ({ page, request }) => {
  mockOnly('needs a rollback that widens on demand');
  await control(request, 'rollback-widens');
  await signIn(page, 'admin');
  await page.goto('/sources/zeek-office');
  await page.getByRole('button', { name: 'Disable source' }).click();
  await page.getByRole('dialog', { name: /Disable source/ }).getByRole('button', { name: 'Disable source' }).click();
  await expect(page.getByText('Configuration changed')).toBeVisible();
  await page.goto('/settings/configuration?revision=1');
  await page.getByRole('button', { name: 'Roll back to revision 1' }).click();
  const dialog = page.getByRole('alertdialog');
  const widening = dialog.getByTestId('rollback-widening');
  await expect(widening).toContainText('Restoring this revision widens egress');
  const apply = dialog.getByRole('button', { name: /^Apply \d+ change/ });
  await expect(apply).toBeDisabled();
  await widening.getByRole('checkbox').check();
  await apply.click();
  await expect(page.getByText(/Rolled back: revision/)).toBeVisible();
});

test('a configuration write that widens egress needs the separate confirmation (pack toggle)', async ({ page, request }) => {
  mockOnly('needs a write that widens on demand');
  await control(request, 'write-widens');
  await signIn(page, 'admin');
  await page.goto('/packs/compute-infrastructure');
  await page.getByRole('button', { name: /^(Disable|Enable) pack$/ }).click();
  const dialog = page.getByRole('dialog', { name: /(Disable|Enable) pack/ });
  await expect(dialog.getByTestId('egress-widening')).toContainText('A new destination becomes reachable.');
  const apply = dialog.getByRole('button', { name: /^(Disable|Enable) pack$/ });
  await expect(apply).toBeDisabled();
  await dialog.getByTestId('confirm-widening').getByRole('checkbox').check();
  await apply.click();
  await expect(page.getByText('Configuration changed')).toBeVisible();
});

test('evidence deleted by retention is shown as a tombstone (full clearance only), not as a vague gap', async ({ page }) => {
  mockOnly('the mock seeds one deleted evidence record');
  await signIn(page, 'viewer');
  await page.goto('/findings/fnd_thermal_n1');
  await expect(page.getByRole('heading', { name: /Evidence/ })).toBeVisible();
  await page.waitForTimeout(800);
  await expect(page.getByTestId('evidence-tombstone')).toHaveCount(0);
  await page.getByRole('button', { name: 'Sign out' }).click();
  await signIn(page, 'admin');
  await page.goto('/findings/fnd_thermal_n1');
  const t = page.getByTestId('evidence-tombstone');
  await expect(t).toContainText('Expired on');
  await expect(t).toContainText('under retention policy evidence-30d');
  await expect(t).toContainText('retention period of 30 days elapsed');
  await expect(page.getByText(/never stored/)).toHaveCount(0);
  await t.scrollIntoViewIfNeeded();
  await shot(page, 'expired-evidence');
});

async function mainText(page: import('@playwright/test').Page): Promise<string> {
  await page.waitForTimeout(800);
  return (await page.locator('main').innerText()).replace(/Updated .*?\)/g, '').trim();
}

test('a finding above the viewer clearance is absent from lists; its URL reads exactly like a missing record', async ({ page, request }) => {
  mockOnly('the mock seeds a restricted finding; the real test uses the UI test server seed');
  await signIn(page, 'viewer');
  // Lists never contain it: no row, no title, no count.
  await page.goto('/findings');
  await expect(page.locator('tr[data-finding-id]').first()).toBeVisible();
  await expect(page.locator('tr[data-finding-id="fnd_restricted_gpu"]')).toHaveCount(0);
  await expect(page.getByText('classified training cluster')).toHaveCount(0);
  await control(request, 'requests/reset');
  await page.goto('/findings/fnd_restricted_gpu');
  await expect(page.getByText('Not found, or you do not have access to it.')).toBeVisible();
  const restricted = await mainText(page);
  await page.goto('/findings/fnd_does_not_exist_9x');
  await expect(page.getByText('Not found, or you do not have access to it.')).toBeVisible();
  expect(await mainText(page), 'a restricted id reads exactly like a missing one').toBe(restricted);
  for (const marker of ['fnd_restricted_gpu', 'fnd_does_not_exist_9x', 'Withheld', 'classified']) expect(restricted.includes(marker), marker).toBe(false);
  await expect(page.getByRole('button', { name: /Retry|Try again/ })).toHaveCount(0);
  await expect(page.getByRole('link', { name: 'Findings' }).first()).toBeVisible();
  const reqs = ((await control(request, 'requests')) as string[]).filter((r) => r === 'GET /v1/findings/fnd_restricted_gpu');
  expect(reqs.length).toBe(1);
  await page.goto('/entities/inference_node/node-secret');
  await expect(page.getByText('Not found, or you do not have access to it.')).toBeVisible();
  const entity = await mainText(page);
  await page.goto('/entities/inference_node/no-such-node-9x');
  expect(await mainText(page)).toBe(entity);
  await shot(page, 'not-found-or-no-access');
  await page.goto('/entities/host/build-cache-7');
  await expect(page.getByRole('heading', { level: 1 })).toContainText('build-cache-7');
  await expect(page.getByText('No findings reference this entity.')).toBeVisible();
  for (const marker of ['fnd_restricted_gpu', 'classified training cluster']) expect((await page.content()).includes(marker), marker).toBe(false);
});

async function seedEntityPaging(request: import('@playwright/test').APIRequestContext) {
  for (let i = 0; i < 20; i++) await control(request, 'findings', { finding_id: `fnd_head_${String(i)}`, title: `Visible head ${String(i)}`, classification: 'internal', entities: [{ type: 'host', id: 'build-cache-7' }] });
  for (let i = 0; i < 6; i++) await control(request, 'findings', { finding_id: `fnd_bulk_r${String(i)}`, title: `Restricted bulk ${String(i)}`, classification: 'restricted', entities: [{ type: 'host', id: 'build-cache-7' }] });
  for (let i = 0; i < 2; i++) await control(request, 'findings', { finding_id: `fnd_tail_${String(i)}`, title: `Visible tail ${String(i)}`, classification: 'internal', entities: [{ type: 'host', id: 'build-cache-7' }] });
  await control(request, 'entity-page-limit', { value: 3 });
}

test('an entity list keeps paging past short and empty pages; records above the clearance are simply absent', async ({ page, request }) => {
  mockOnly('needs many findings on one entity and a small page size');
  await seedEntityPaging(request);
  await signIn(page, 'viewer');
  await page.goto('/entities/host/build-cache-7');
  await expect(page.getByText('Visible head 19')).toBeVisible();
  await expect(page.getByTestId('withheld-count')).toHaveCount(0);
  await page.getByTestId('more-findings').click();
  await expect(page.getByText('Visible tail 0')).toBeVisible();
  await expect(page.getByText('Visible tail 1')).toBeVisible();
  await expect(page.getByTestId('more-findings')).toHaveCount(0);
  for (const marker of ['Restricted bulk', 'fnd_bulk_r', 'fnd_restricted_gpu']) expect((await page.content()).includes(marker), marker).toBe(false);
  await control(request, 'entity-page-limit', { value: null });
});

test('an invalid cursor (server restart) quietly starts the list over from page 1', async ({ page, request }) => {
  mockOnly('the mock can invalidate every cursor');
  await seedEntityPaging(request);
  await signIn(page, 'viewer');
  await page.goto('/entities/host/build-cache-7');
  await expect(page.getByText('Visible head 19')).toBeVisible();
  await control(request, 'requests/reset');
  await control(request, 'rotate-cursors');
  await page.getByTestId('more-findings').click();
  await expect.poll(async () => ((await control(request, 'cursor-stats')) as { invalid: number }).invalid).toBeGreaterThan(0);
  await expect.poll(async () => ((await control(request, 'requests')) as string[]).filter((r) => r === 'GET /v1/entities/host/build-cache-7').length).toBeGreaterThan(0);
  await expect(page.getByRole('alert').filter({ hasText: /\S/ })).toHaveCount(0);
  await expect(page.getByText(/cursor/i)).toHaveCount(0);
  await expect(page.getByTestId('more-findings')).toBeVisible();
  await page.getByTestId('more-findings').click();
  await expect(page.getByText('Visible tail 1')).toBeVisible();
  await control(request, 'entity-page-limit', { value: null });

  // The findings list: a refetch after a restart starts over instead of failing.
  await page.goto('/findings?confidence=low');
  const rows = page.locator('tr[data-finding-id]');
  await expect(rows.first()).toBeVisible();
  const before = await rows.count();
  const refused = ((await control(request, 'cursor-stats')) as { invalid: number }).invalid;
  await control(request, 'rotate-cursors');
  await control(request, 'findings', { finding_id: 'fnd_after_restart', title: 'Arrived after the restart', confidence: { level: 'low', calibrated: false } });
  await expect.poll(async () => ((await control(request, 'cursor-stats')) as { invalid: number }).invalid, { timeout: 20_000 }).toBeGreaterThan(refused);
  await page.getByRole('button', { name: /^Show/ }).click({ timeout: 20_000 });
  await expect(page.getByText('Arrived after the restart')).toBeVisible();
  await expect(page.getByRole('alert').filter({ hasText: /\S/ })).toHaveCount(0);
  await expect(page.getByText(/cursor/i)).toHaveCount(0);
  await expect.poll(() => rows.count()).toBeGreaterThanOrEqual(before);
});

test('clearance follows the role: an operator (confidential) also gets 404 for the restricted finding; an administrator reads it', async ({ page }) => {
  mockOnly('mock clearance model (a port of the server clearance layer)');
  await signIn(page, 'operator');
  await page.goto('/findings/fnd_restricted_gpu');
  await expect(page.getByText('Not found, or you do not have access to it.')).toBeVisible();
  await expect(page.getByRole('button', { name: /^Acknowledge/ })).toHaveCount(0);
  await page.getByRole('button', { name: 'Sign out' }).click();
  await signIn(page, 'admin');
  await page.goto('/findings/fnd_restricted_gpu');
  await expect(page.getByRole('heading', { name: /classified training cluster/ })).toBeVisible();
});

test('a request with a host name the server does not answer to gets a full-page explanation', async ({ page, request }) => {
  mockOnly('the mock can refuse the host');
  await signIn(page, 'admin');
  await control(request, 'host-refused', { value: true });
  await page.goto('/findings');
  await expect(page.getByTestId('host-not-allowed')).toBeVisible();
  await expect(page.getByRole('heading', { name: 'This address is not an allowed name for this server' })).toBeVisible();
  await expect(page.getByRole('navigation', { name: 'Primary' })).toHaveCount(0);
  await control(request, 'host-refused', { value: false });
});

test('service tokens: ingest tokens name their sources, never-expires is deliberate, a legacy token can be bound', async ({ page }) => {
  mockOnly('the mock seeds a legacy unbound ingest token');
  await signIn(page, 'admin');
  await page.goto('/settings/tokens');
  await expect(page.getByTestId('unbound-tokens')).toBeVisible();
  const legacy = page.locator('tr', { hasText: 'old-collector' });
  await expect(legacy.getByTestId('token-unbound')).toContainText('accepted for every source');
  await expect(page.locator('tr', { hasText: 'automation' }).getByTestId('token-revoked-reason')).toContainText('its creator lost the administrator role');

  await legacy.getByRole('button', { name: 'Bind to sources: token old-collector' }).click();
  const bind = page.getByRole('dialog', { name: /Sources this token may write to/ });
  await expect(bind.getByRole('button', { name: 'Bind to these sources' })).toBeDisabled();
  await bind.getByTestId('token-sources').getByRole('checkbox').first().check();
  await bind.getByRole('button', { name: 'Bind to these sources' }).click();
  await expect(page.getByText('Token bound to its sources').last()).toBeVisible();
  await expect(legacy.getByTestId('token-ingest-sources')).toContainText('Writes to');
  await expect(page.getByTestId('unbound-tokens')).toHaveCount(0);

  await page.getByRole('button', { name: 'Issue token' }).click();
  const dlg = page.getByRole('dialog', { name: 'Issue a service token' });
  await dlg.getByLabel('Name').fill('collector-dc1');
  await dlg.getByRole('checkbox', { name: /Read findings/ }).uncheck();
  await dlg.getByRole('checkbox', { name: /^Ingest/ }).check();
  await expect(dlg.getByRole('button', { name: 'Issue token' })).toBeDisabled();
  await dlg.getByTestId('token-sources').getByRole('checkbox').first().check();
  await expect(dlg.getByText(/default of 90 days/)).toBeVisible();
  await dlg.getByTestId('token-never-expires').check();
  await expect(dlg.getByTestId('token-never-expires-warning')).toContainText('stays valid until someone revokes it');
  await shot(page, 'token-create');
  await dlg.getByRole('button', { name: 'Issue token' }).click();
  await expect(page.getByRole('alertdialog', { name: 'Copy the token secret now' })).toBeVisible();
});

test('new health kinds read plainly; an unresolved investigator says the pack is not analysed and the line to add; worker detectors are listed', async ({ page, request }) => {
  mockOnly('needs a crafted health report');
  const t = new Date().toISOString();
  const kinds: [string, string, string | null, string][] = [
    ['investigation.unresolved', 'critical', 'network-security/beaconing', 'investigator network-security/beaconing does not resolve: pack "network-security" uses scope "zeek.conn", which the deployment has not granted: add `investigations.pack_scopes: {network-security: [zeek.conn]}` (together with the pack\'s other scopes)'],
    ['store.disk_space', 'warning', null, 'the data directory has 3 % free (1.2 GB)'],
    ['plugin.worker', 'critical', 'py-dga', 'worker detector py-dga did not start and is not running'],
    ['store.retention', 'warning', null, 'retention is 2 runs behind'],
    ['store.backup', 'warning', null, 'the last backup is 3 days old'],
    ['store.quota', 'warning', null, 'evidence is at 96 % of its quota'],
    ['store.integrity', 'critical', null, 'the audit chain does not verify at record 1182'],
    ['pipeline.coverage_gap', 'warning', 'intel', 'intel skipped 1840 events over its time budget'],
    ['pipeline.processor_stuck', 'critical', 'correlator', 'the correlator has not advanced for 10 minutes'],
    ['rules.cost_budget', 'warning', 'network-security', 'rules in network-security exceed their cost budget'],
  ];
  await control(request, 'health', {
    status: 'failed',
    problems: kinds.map((k) => k[3]),
    details: kinds.map(([kind, severity, subject, message]) => ({ kind, severity, subject, message, since: t })),
    workers: [
      { detector_id: 'py-dga', command: 'python3 -m dga_worker', state: 'not_started', pid: null, restarts: 0, calls: 0, failed_calls: 0, start_error: 'exited with status 1 before the handshake', event_kinds: ['network.dns'], sources: [], rules: [], output_tail: ['Traceback (most recent call last):', "ModuleNotFoundError: No module named 'sfd_sdk'"] },
      { detector_id: 'go-beacon', command: '/opt/workers/beacon', state: 'running', pid: 4242, restarts: 1, calls: 1834, failed_calls: 2, version: '1.4.0', sdk: 'go/0.3', event_kinds: ['network.flow'], sources: ['zeek-office'], rules: [], output_tail: ['ready'] },
    ],
  });
  await signIn(page, 'admin');
  await page.goto('/runtime');
  const problems = page.getByTestId('runtime-problems');
  for (const [kind] of kinds) await expect(problems.locator(`[data-kind="${kind}"]`).getByTestId('problem-title')).not.toBeEmpty();
  await expect(problems.locator('[data-problem-group="store"]')).toContainText('Disk space is low');
  await expect(problems.locator('[data-problem-group="store"]')).toContainText('Store or audit integrity check failed');
  await expect(problems.locator('[data-problem-group="plugin"]')).toContainText('Worker detector problem');
  await expect(problems.locator('[data-problem-group="rules"]')).toContainText('Rules over their cost budget');
  await expect(problems.locator('[data-problem-group="pipeline"]')).toContainText('A processor is stuck');
  const unresolved = problems.locator('[data-kind="investigation.unresolved"]');
  await expect(unresolved.getByTestId('investigation-unresolved')).toContainText('Findings of network-security are not being analysed.');
  await expect(unresolved.getByTestId('line-to-add')).toHaveText('investigations.pack_scopes: {network-security: [zeek.conn]}');
  const workers = page.getByTestId('runtime-workers');
  await expect(workers.getByTestId('worker-isolation')).toContainText('process isolation, not a sandbox');
  await expect(workers.locator('[data-worker="py-dga"]')).toContainText('Did not start: exited with status 1 before the handshake');
  await expect(workers.locator('[data-worker="py-dga"]')).toContainText("ModuleNotFoundError: No module named 'sfd_sdk'");
  await expect(workers.locator('[data-worker="go-beacon"]')).toContainText('pid 4242 · 1 restart · 1834 calls, 2 failed');
  await workers.scrollIntoViewIfNeeded();
  await shot(page, 'runtime-workers');
  await control(request, 'health', { status: 'degraded', problems: [], details: [], coverage_gaps: [{ processor: 'intel', unit: 'network-security', events: 1840, skips: 3, reason: 'over its 50 ms budget per transaction', first_event_time: t, last_event_time: t }] });
  await page.reload();
  await expect(page.getByTestId('coverage-gaps')).toContainText('1,840');
  await expect(page.getByTestId('coverage-gaps')).toContainText('over its 50 ms budget per transaction');
  await page.getByTestId('coverage-gaps').scrollIntoViewIfNeeded();
  await shot(page, 'coverage-gaps');
});

test.describe('analysis not run', () => {
  test.use({ scenario: 'investigations' });
  test('a finding whose pack investigator does not resolve says why it was not analysed, and the line to add', async ({ page }) => {
    mockOnly('the mock seeds an admission_not_eligible investigation');
    await signIn(page, 'admin');
    await page.goto('/findings/fnd_beacon_1012');
    const why = page.getByTestId('analysis-warning').getByTestId('why-not-analysed');
    await expect(why).toHaveAttribute('data-reason', 'admission_not_eligible');
    await expect(why).toContainText("its pack's investigator cannot be used because a role or scope it needs is not granted");
    await expect(why.getByTestId('line-to-add')).toHaveText('investigations.pack_scopes: {network-security: [zeek.conn]}');
  });
});

test('worker and plugin text is for administrators: others see state and counts with a note', async ({ page, request }) => {
  mockOnly('needs a worker problem on demand');
  await control(request, 'health', {
    status: 'degraded',
    problems: ['worker detector py-dga did not start: secret-token-in-traceback'],
    details: [{ kind: 'plugin.worker', severity: 'critical', subject: 'py-dga', message: 'worker detector py-dga did not start: secret-token-in-traceback', since: new Date().toISOString() }],
  });
  await signIn(page, 'operator');
  await page.goto('/runtime');
  await expect(page.getByRole('row', { name: /nats-server/ }).getByTestId('component-details-admin-only')).toHaveText('Details are shown to administrators.');
  await expect(page.getByTestId('runtime-problems').locator('[data-kind="plugin.worker"]')).toContainText('details are shown to administrators');
  expect((await page.content()).includes('secret-token-in-traceback')).toBe(false);
  await page.getByRole('button', { name: 'Sign out' }).click();
  await signIn(page, 'admin');
  await page.goto('/runtime');
  await expect(page.getByRole('row', { name: /nats-server/ })).toContainText('nats-server 2.11 listening');
  await expect(page.getByTestId('runtime-problems').locator('[data-kind="plugin.worker"]')).toContainText('secret-token-in-traceback');
});

test('a widening found only when applying (409) is shown in the dialog for confirmation, in plain words', async ({ page, request }) => {
  mockOnly('needs a runtime whose dry run does not report the widening');
  await control(request, 'widening-on-apply-only', { value: true });
  await signIn(page, 'admin');
  await page.goto('/integrations');
  await page.getByRole('button', { name: 'Add output' }).click();
  const form = page.getByTestId('resource-form');
  await form.getByLabel('Type', { exact: true }).selectOption('webhook');
  await form.getByLabel(/^Id/).fill('soc-hook-3');
  await form.getByLabel(/^Url/).fill('https://hooks.vendor.example/sfd');
  await form.getByLabel(/^Signing key/).fill('secret://vault/sfd/hook');
  await page.getByRole('button', { name: 'Validate' }).click();
  const confirm = form.getByTestId('trust-boundary-confirmation');
  await confirm.getByRole('checkbox', { name: /I understand that findings/ }).check();
  await confirm.getByTestId('ack-boundary').getByRole('checkbox').check();
  const add = page.getByRole('button', { name: 'Add output' }).last();
  await add.click();
  const widen = form.getByTestId('resource-egress-widening');
  await expect(widen.locator('[data-kind="output_added"]')).toContainText('A new output will receive findings');
  await expect(page.getByText(/This change widens egress: findings would reach a destination/)).toBeVisible();
  await expect(add).toBeDisabled();
  await shot(page, 'output-widening-confirmation');
  await widen.getByTestId('confirm-widening').getByRole('checkbox').check();
  await add.click();
  await expect(page.getByText('The output was added')).toBeVisible();
  await control(request, 'widening-on-apply-only', { value: false });
});

test('every output type has a schema-driven form: readable name and description, secret-reference fields, validates, and the card says its ceiling and what the test does', async ({ page }) => {
  mockOnly('the mock serves every published output type schema (real and demo run once at the end)');
  test.setTimeout(180_000);
  await signIn(page, 'admin');
  await page.goto('/integrations');
  await page.getByRole('button', { name: 'Add output' }).click();
  const form = page.getByTestId('resource-form');
  const typeSelect = form.getByLabel('Type', { exact: true });
  await expect(typeSelect.locator('option[value="email"]')).toHaveCount(1);
  const options = await typeSelect.locator('option').evaluateAll((os) => os.map((o) => ({ value: (o as HTMLOptionElement).value, label: o.textContent ?? '' })));
  for (const t of ['pagerduty', 'splunk', 'teams', 'opsgenie', 'elasticsearch', 'jira', 'servicenow', 'syslog', 'email']) expect(options.map((o) => o.value)).toContain(t);
  for (const o of options) {
    await typeSelect.selectOption(o.value);
    expect(o.label.replace(`(${o.value})`, '').trim().length, `${o.value} title`).toBeGreaterThan(2);
    await expect(form.getByText('schema is beyond the form'), `${o.value}: raw JSON fields`).toHaveCount(0);
    await chooseVariants(form);
    await fillRequired(form, o.value);
    const secrets = form.locator('[data-kind="secret"] input');
    if ((await secrets.count()) > 0) {
      const first = secrets.first();
      await first.fill('plaintext-secret');
      await page.getByRole('button', { name: 'Validate' }).click();
      await expect(form.getByText('Enter a secret reference (secret://…), never the secret itself.').first(), `${o.value}: plaintext secret`).toBeVisible();
      await first.fill('secret://sfd-test');
    }
    await page.getByRole('button', { name: 'Validate' }).click();
    await expect(form.locator('[data-field] .text-danger-fg'), `${o.value}: field errors`).toHaveCount(0);
    await expect(form.getByText(/Changes to the configuration document|No change in detection coverage/).first(), `${o.value}: dry run`).toBeVisible();
    await expect(form.getByTestId('resource-egress-widening').locator('[data-kind="output_added"]'), `${o.value}: widening`).toBeVisible();
  }
  await typeSelect.selectOption('pagerduty');
  await form.getByLabel(/^Id/).fill('pd-oncall');
  await form.locator('[data-kind="secret"] input').first().fill('secret://pd-routing');
  await page.getByRole('button', { name: 'Validate' }).click();
  const confirm = form.getByTestId('trust-boundary-confirmation');
  await confirm.getByRole('checkbox', { name: /I understand that findings/ }).check();
  if ((await confirm.getByTestId('ack-boundary').count()) > 0) await confirm.getByTestId('ack-boundary').getByRole('checkbox').check();
  await form.getByTestId('resource-egress-widening').getByTestId('confirm-widening').getByRole('checkbox').check();
  await page.getByRole('button', { name: 'Add output' }).last().click();
  await expect(page.getByText('The output was added')).toBeVisible();
  const card = page.getByRole('region', { name: 'Output pd-oncall' });
  await expect(card.getByTestId('output-ceiling')).toContainText('Classification ceiling: Public. Only public findings are sent in full.');
  await expect(card.getByTestId('output-test-note')).toContainText('Opens a test alert in PagerDuty and closes it immediately.');
  await card.scrollIntoViewIfNeeded();
  await shot(page, 'output-card-pagerduty');
});

test('the source form offers the nine mapping presets (a mapping or a preset)', async ({ page }) => {
  mockOnly('the mock serves the daemon\'s HTTP source schema; the demo suite checks the real one');
  await signIn(page, 'admin');
  await page.goto('/sources');
  await page.getByRole('button', { name: /Add source/ }).click();
  const form = page.getByTestId('resource-form');
  await form.getByLabel('Type', { exact: true }).selectOption('http');
  await form.locator('[data-field="/mapping"] > div select').selectOption({ label: 'Preset' });
  const preset = form.locator('[data-field="/mapping/preset"] select');
  const values = await preset.locator('option').evaluateAll((os) => os.map((o) => (o as HTMLOptionElement).value).filter(Boolean));
  expect(values).toEqual(['zeek', 'suricata', 'cef', 'leef', 'cloudtrail', 'kubernetes_audit', 'windows_event', 'osquery', 'falco']);
  await expect(form.getByText(/suricata: Suricata EVE JSON/)).toBeVisible();
  await shot(page, 'source-preset-picker');
});
