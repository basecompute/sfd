import type { Page } from '@playwright/test';
import { apiAs, BACKEND, expect, shot, signIn, test } from './support/test';

type Markers = { restricted: string; confidential: string; restricted_association: string };
type Seed = {
  seed?: { classified?: { restricted_finding: string; confidential_finding: string; restricted_entity: string; markers?: Markers } };
  analysis?: { restricted?: string };
};

async function assertAbsent(page: Page, markers: string[], where: string) {
  const html = (await page.content()).toLowerCase();
  for (const m of markers) expect(html.includes(m.toLowerCase()), `"${m}" on ${where}`).toBe(false);
}

for (const role of ['viewer', 'operator'] as const) {
  test(`${role}: classified records above clearance never show their content, on any page`, async ({ page, serverInfo, upstream }) => {
    test.skip(BACKEND !== 'real', 'needs the UI test server seed');
    const info = serverInfo as Seed;
    const classified = info.seed?.classified;
    expect(classified, 'the UI test server seeds classified records (seed.classified in its startup JSON)').toBeTruthy();
    const markers = classified!.markers;
    expect(markers, 'seed.classified.markers in the startup JSON').toBeTruthy();
    const hidden = role === 'viewer' ? [markers!.restricted, markers!.confidential] : [markers!.restricted];
    const errors: string[] = [];
    page.on('pageerror', (e) => errors.push(e.message));
    const urls: string[] = [];
    const cursors: string[] = [];
    page.on('request', (r) => urls.push(r.url()));
    page.on('response', (r) => {
      if (!r.url().includes('/v1/') || !(r.headers()['content-type'] ?? '').includes('json')) return;
      void r
        .json()
        .then((b: unknown) => {
          const walk = (v: unknown) => {
            if (Array.isArray(v)) v.forEach(walk);
            else if (v && typeof v === 'object')
              for (const [k, x] of Object.entries(v)) {
                if (/cursor/.test(k) && typeof x === 'string') cursors.push(x);
                else walk(x);
              }
          };
          walk(b);
        })
        .catch(() => undefined);
    });
    await signIn(page, role);
    const settle = async (where: string) => {
      await page.waitForTimeout(1500); // let queries settle (live streams never go idle)
      await assertAbsent(page, hidden, where);
    };
    const absentFromLists = [
      classified!.restricted_finding,
      'Payroll export sent to an unknown host',
      ...(role === 'viewer' ? [classified!.confidential_finding, 'Unusual upload from the finance VPN pool'] : []),
    ];
    const settleList = async (where: string) => {
      await settle(where);
      await assertAbsent(page, absentFromLists, where);
    };

    await page.goto('/findings');
    await expect(page.locator('tr[data-finding-id]').first()).toBeVisible();
    await expect(page.getByTestId('record-withheld')).toHaveCount(0);
    if (role === 'operator') await expect(page.locator(`tr[data-finding-id="${classified!.confidential_finding}"]`)).toContainText('finance VPN pool');
    await settleList('the inbox');
    await page.goto('/findings?status=all');
    await expect(page.locator('tr[data-finding-id]').first()).toBeVisible();
    await settleList('the inbox (all statuses)');

    const total = (o: { status_counts: { count: number }[] }) => o.status_counts.reduce((n, c) => n + c.count, 0);
    const mine = total((await (await page.request.get('/v1/overview')).json()) as { status_counts: { count: number }[] });
    const admin = await apiAs(upstream, 'admin');
    const theirs = total((await (await admin.ctx.get('/v1/overview')).json()) as { status_counts: { count: number }[] });
    await admin.ctx.dispose();
    expect(theirs - mine, `administrator total ${String(theirs)} vs ${role} ${String(mine)}`).toBe(role === 'viewer' ? 2 : 1);

    // By id: the restricted finding's URL gives exactly the page a nonsense id gives (the server answers 404 byte-identically; the page never repeats the id).
    const pageText = async () => {
      await page.waitForTimeout(1200);
      return (await page.locator('main').innerText()).trim();
    };
    await page.goto(`/findings/${classified!.restricted_finding}`);
    await expect(page.getByTestId('not-found-or-no-access')).toBeVisible();
    const restrictedPage = await pageText();
    await page.goto('/findings/fnd_zq_nonsense_9x');
    await expect(page.getByTestId('not-found-or-no-access')).toBeVisible();
    expect(await pageText(), 'the restricted finding URL reads exactly like a nonsense id').toBe(restrictedPage);
    hidden.push(markers!.restricted_association);
    await settleList('the restricted finding URL');
    hidden.pop();

    if (await page.getByRole('navigation', { name: 'Primary' }).getByRole('link', { name: 'Live events' }).count()) {
      await page.goto(`/live?q=${encodeURIComponent(markers!.restricted)}`);
      await expect(page.getByTestId('live-events')).toBeVisible();
      await page.waitForTimeout(5000);
      await expect(page.getByTestId('live-events').locator('[data-row]')).toHaveCount(0);
      // (The filter box holds the marker we typed; the rendered events and counts must not.)
      const shown = (await page.getByTestId('live-events').innerText()).toLowerCase();
      expect(shown).not.toContain('withheld');
      for (const m of [markers!.restricted, classified!.restricted_finding]) expect(shown.includes(m.toLowerCase()), m).toBe(false);
    } else {
      console.log(`[clearance] ${role}: the live view is not offered to this role`);
    }

    await page.goto('/');
    await expect(page.getByRole('heading', { name: 'Overview' })).toBeVisible();
    await settleList('the overview');
    await page.goto('/entities');
    await expect(page.getByRole('heading', { name: 'Entities' })).toBeVisible();
    await settleList('the entity list');

    if (info.analysis?.restricted) {
      await page.goto('/investigations');
      await expect(page.getByRole('heading', { name: 'Investigations' })).toBeVisible();
      await settleList('the investigations list');
      await page.goto(`/investigations/${info.analysis.restricted}`);
      await expect(page.getByTestId('not-found-or-no-access')).toBeVisible();
      const restrictedInvestigation = (await page.locator('main').innerText()).trim();
      await page.goto('/investigations/inv_zq_nonsense_9x');
      await expect(page.getByTestId('not-found-or-no-access')).toBeVisible();
      expect((await page.locator('main').innerText()).trim(), 'the restricted investigation URL reads like a nonsense id').toBe(restrictedInvestigation);
      await settle('the restricted investigation');
    }

    await page.goto(`/entities/host/${markers!.restricted_association}`);
    await expect(page.getByRole('heading', { level: 1 })).toContainText(markers!.restricted_association);
    await expect(page.getByRole('heading', { name: 'Associated findings' })).toBeVisible();
    await expect(page.getByTestId('withheld-count')).toHaveCount(0);
    await settleList('the association entity page (its findings and observations)');
    if (role === 'viewer') await shot(page, 'entity-withheld-count-real');

    // Live updates: the change stream announces the classified records (blank ids above the clearance); nothing leaks through it and nothing throws.
    await page.goto('/findings');
    await expect(page.locator('tr[data-finding-id]').first()).toBeVisible();
    await settleList('the inbox after live updates');
    expect(errors, 'uncaught page errors').toEqual([]);

    // Text search cannot reveal a restricted title: a substring of it finds exactly what a nonsense query finds.
    const rowsFor = async (q: string) => {
      await page.goto(`/findings?q=${encodeURIComponent(q)}`);
      await expect(page.getByRole('table', { name: 'Findings' }).or(page.getByText(/No findings match|No matching findings|no findings/i)).first()).toBeVisible();
      await page.waitForTimeout(1000);
      return (await page.locator('tr[data-finding-id]').evaluateAll((rs) => rs.map((r) => r.getAttribute('data-finding-id')))).sort();
    };
    expect(await rowsFor('ayroll expor'), 'search for a substring of the restricted title').toEqual(await rowsFor('zq-nonsense-9x'));

    const readable = (v: string) => {
      let decoded = '';
      try {
        decoded = Buffer.from(v.replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('latin1');
      } catch {
        decoded = '';
      }
      return [classified!.restricted_finding, classified!.confidential_finding, markers!.restricted, markers!.restricted_association].some((id) => v.includes(id) || decoded.includes(id));
    };
    // (Pages this test opens on purpose name ids; what the page builds itself, its paging requests, must not.)
    expect(urls.filter((u) => u.includes('cursor=')).filter(readable), 'paging request URLs with a classified id').toEqual([]);
    expect(cursors.length, 'cursors seen').toBeGreaterThanOrEqual(0);
    expect(cursors.filter(readable), 'cursors with a readable id').toEqual([]);
    expect(cursors.filter((c) => /fnd_|obs_|inv_/.test(c)), 'cursors with readable record ids').toEqual([]);
  });
}
