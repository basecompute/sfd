/** Live events view: browser safety under load. */
import type { Page } from '@playwright/test';
import { axe, BACKEND, control, expect, mockOnly, signIn, test } from './support/test';

type TailConn = { run: string; requested: number | null; source: string | null; dropped: number; lastDropped: number; delivered: number; statuses: number; open: boolean };
const conns = async (request: Parameters<typeof control>[0]) => (await control(request, 'tail/connections')) as { open: number; connections: TailConn[] };

async function openLive(page: Page, path = '/live') {
  await page.goto(path);
  const view = page.getByTestId('live-events');
  await expect(view).toHaveAttribute('data-state', 'streaming', { timeout: 15_000 });
  await expect.poll(async () => Number(await view.getAttribute('data-rows')), { timeout: 15_000 }).toBeGreaterThan(0);
  return view;
}

async function instrument(page: Page) {
  await page.addInitScript(() => {
    const w = window as unknown as { __maxInput: number; __longTasks: number[]; __maxNodes: number };
    w.__maxInput = 0;
    w.__longTasks = [];
    w.__maxNodes = 0;
    try {
      new PerformanceObserver((l) => {
        for (const e of l.getEntries()) w.__maxInput = Math.max(w.__maxInput, e.duration);
      }).observe({ type: 'event', durationThreshold: 16, buffered: true } as PerformanceObserverInit);
    } catch {
      /* Event Timing not supported (WebKit) */
    }
    try {
      new PerformanceObserver((l) => {
        for (const e of l.getEntries()) w.__longTasks.push(e.duration);
        if (w.__longTasks.length > 5000) w.__longTasks.splice(0, 1000);
      }).observe({ type: 'longtask', buffered: true });
    } catch {
      /* Long Tasks API not supported */
    }
    setInterval(() => {
      w.__maxNodes = Math.max(w.__maxNodes, document.getElementsByTagName('*').length);
    }, 250);
  });
}

const metrics = (page: Page) =>
  page.evaluate(() => {
    const w = window as unknown as { __maxInput: number; __longTasks: number[]; __maxNodes: number };
    return { maxInput: w.__maxInput, longTasks: w.__longTasks.length, worstLongTask: Math.max(0, ...w.__longTasks), maxNodes: w.__maxNodes, nodes: document.getElementsByTagName('*').length, rowsInDom: document.querySelectorAll('[data-row]').length };
  });

async function heapMb(page: Page): Promise<number | null> {
  if (page.context().browser()?.browserType().name() !== 'chromium') return null;
  const cdp = await page.context().newCDPSession(page);
  await cdp.send('HeapProfiler.collectGarbage');
  const { usedSize } = (await cdp.send('Runtime.getHeapUsage')) as { usedSize: number };
  await cdp.detach();
  return usedSize / 1024 / 1024;
}

async function timedToggle(page: Page): Promise<number> {
  const t0 = Date.now();
  await page.getByTestId('tail-pause').click({ timeout: 5_000 });
  await expect(page.getByTestId('tail-resume')).toBeVisible({ timeout: 5_000 });
  const dt = Date.now() - t0;
  await page.getByTestId('tail-resume').click();
  await expect(page.getByTestId('tail-pause')).toBeVisible();
  return dt;
}

test.describe('live events (fake tail)', () => {
  test.beforeEach(() => mockOnly('the fake tail can exceed every server promise; the real generator is used below'));

  test('moderate load: follow, scroll-up pauses the view, explicit pause stops the stream, navigation closes it', async ({ page, request }) => {
    await control(request, 'tail', { mode: 'moderate' });
    await signIn(page, 'admin');
    const view = await openLive(page);
    await expect(page.getByText('It is not a search tool, not complete and not evidence')).toBeVisible();
    await expect(view).toHaveAttribute('data-following', 'true');
    await expect(page.locator('[data-row]').first()).toContainText('internal');

    await expect.poll(async () => Number(await view.getAttribute('data-rows')), { timeout: 20_000 }).toBeGreaterThan(60);
    const scroller = page.getByTestId('tail-scroll');
    await scroller.evaluate((el) => el.scrollTo({ top: 0 }));
    await expect(view).toHaveAttribute('data-following', 'false');
    const firstVisible = () => page.locator('[data-row]').first().textContent();
    const reading = await firstVisible();
    await expect(page.getByTestId('tail-follow')).toContainText(/new: jump to newest/, { timeout: 10_000 });
    expect(await firstVisible()).toBe(reading);
    expect((await conns(request)).open).toBe(1);
    await page.getByTestId('tail-follow').click();
    await expect(view).toHaveAttribute('data-following', 'true');

    await page.getByTestId('tail-pause').click();
    await expect.poll(async () => (await conns(request)).open).toBe(0);
    await page.getByTestId('tail-resume').click();
    await expect.poll(async () => (await conns(request)).open).toBe(1);

    await page.getByRole('navigation', { name: 'Primary' }).getByRole('link', { name: 'Overview' }).click();
    await expect.poll(async () => (await conns(request)).open).toBe(0);
  });

  test('a hidden tab stops the stream after a grace period and resumes with a fresh backfill', async ({ page, request }) => {
    await control(request, 'tail', { mode: 'moderate' });
    await signIn(page, 'admin');
    const view = await openLive(page);
    const setHidden = (hidden: boolean) =>
      page.evaluate((h) => {
        Object.defineProperty(document, 'visibilityState', { configurable: true, get: () => (h ? 'hidden' : 'visible') });
        document.dispatchEvent(new Event('visibilitychange'));
      }, hidden);
    await setHidden(true);
    await page.waitForTimeout(2_000);
    expect((await conns(request)).open, 'still open inside the grace period').toBe(1);
    await expect(view).toHaveAttribute('data-state', 'hidden', { timeout: 8_000 });
    await expect.poll(async () => (await conns(request)).open).toBe(0);
    await setHidden(false);
    await expect(view).toHaveAttribute('data-state', 'streaming');
    await expect.poll(async () => (await conns(request)).connections.length).toBe(2);
  });

  test('hostile content is inert; no withheld rows ever appear; copying a row copies plain text', async ({ page, request, context, browserName }) => {
    const dialogs: string[] = [];
    page.on('dialog', (d) => {
      dialogs.push(d.message());
      void d.dismiss();
    });
    await control(request, 'tail', { mode: 'moderate', hostile: true });
    await signIn(page, 'admin');
    await openLive(page);
    const live = page.getByTestId('live-events');
    const hostileRow = live.locator('[data-row]').filter({ hasText: '⟨U+202E⟩' }).first();
    await expect(hostileRow).toBeVisible({ timeout: 15_000 });
    await page.getByTestId('tail-pause').click();
    await hostileRow.click();
    const expanded = page.getByTestId('tail-expanded');
    await expect(expanded).toContainText('<script>window.__pwned=1</script>');
    // ANSI escapes are never interpreted: inside JSON they show escaped, as text.
    await expect(expanded).toContainText('"msg":"\\u001b[31mRED\\u001b[0m"');
    const text = (await expanded.textContent())!;
    expect(text).not.toContain('\u001b');
    expect(text).not.toContain('‮');
    expect(await live.locator('a[href], script, img, iframe').count()).toBe(0);
    expect(await page.evaluate(() => (window as unknown as { __pwned?: number }).__pwned)).toBeUndefined();

    // Events above the clearance never arrive: no withheld row, no withheld count.
    expect((await page.locator('main').innerText()).toLowerCase()).not.toContain('withheld');

    if (browserName === 'chromium') {
      await context.grantPermissions(['clipboard-read', 'clipboard-write']);
      await hostileRow.click();
      await expanded.getByRole('button', { name: /Copy as text/ }).click();
      await expect(expanded.getByRole('button', { name: 'Copied as text' })).toBeVisible();
      const copied = await page.evaluate(() => navigator.clipboard.readText());
      expect(copied).toContain('<script>window.__pwned=1</script>');
      expect(copied).not.toContain('\u001b');
    }
    expect(dialogs).toEqual([]);
  });

  test('keyboard operation and accessibility', async ({ page, request }) => {
    await control(request, 'tail', { mode: 'moderate' });
    await signIn(page, 'admin');
    await page.keyboard.press('g');
    await page.keyboard.press('l');
    await expect(page).toHaveURL(/\/live$/);
    const view = page.getByTestId('live-events');
    await expect(view).toHaveAttribute('data-state', 'streaming');
    await page.getByTestId('tail-pause').focus();
    await page.keyboard.press('Enter');
    await expect(page.getByTestId('tail-resume')).toBeFocused();
    await expect(view).toHaveAttribute('data-state', 'paused');
    await page.locator('[data-row]').last().focus();
    await page.keyboard.press('Enter');
    await expect(page.getByTestId('tail-expanded')).toBeVisible();
    await page.getByTestId('tail-scroll').focus();
    await page.keyboard.press('Home');
    await axe(page);
  });

  test('screen readers: a bounded polite summary, and pause-and-read puts every paused row in the document', async ({ page, request }) => {
    await control(request, 'tail', { mode: 'flood' });
    await signIn(page, 'operator');
    const view = await openLive(page);
    const summary = page.getByTestId('tail-summary');
    await expect(summary).toHaveAttribute('aria-live', 'polite');
    await expect(summary).toContainText(/^Streaming\. [\d,]+ of at most 2,000 rows kept/);
    const seen = new Set<string>();
    for (let i = 0; i < 8; i++) {
      seen.add((await summary.textContent()) ?? '');
      await page.waitForTimeout(500);
    }
    expect(seen.size).toBeLessThanOrEqual(2);
    await page.getByTestId('tail-pause').click();
    await expect(summary).toContainText(/^Paused\./);
    const rows = Number(await view.getAttribute('data-rows'));
    await page.getByTestId('tail-read').click();
    const list = page.getByTestId('tail-read-list');
    await expect(list.getByRole('heading')).toBeFocused();
    await expect(list.getByRole('listitem')).toHaveCount(rows);
    await axe(page);
    await list.getByRole('button', { name: 'Back to the live list' }).click();
    await expect(page.getByTestId('tail-scroll')).toBeVisible();
  });

  test('truncated attributes are shown as an inert prefix with a marker and the original size', async ({ page, request }) => {
    await control(request, 'tail', { mode: 'abuse' });
    await signIn(page, 'operator');
    await openLive(page);
    await page.getByLabel('Filter shown rows').fill('YYYY');
    const row = page.locator('[data-row]').filter({ hasText: '[truncated' }).first();
    await expect(row).toBeVisible({ timeout: 15_000 });
    await expect(row).toContainText(/\[truncated, [\d.]+ kB\]/);
    await page.getByTestId('tail-pause').click();
    await row.click();
    await expect(page.getByTestId('tail-truncated')).toContainText('Truncated: this is a prefix of the event’s attributes; the original was');
  });

  test("a source's Live events tab is pre-filtered to that source", async ({ page, request }) => {
    await control(request, 'tail', { mode: 'moderate' });
    await signIn(page, 'admin');
    await page.goto('/sources');
    await page.locator('main a[href^="/sources/"]').first().click();
    const sourceId = decodeURIComponent(page.url().split('/sources/')[1]!.split('?')[0]!);
    await page.getByRole('tab', { name: 'Live events' }).click();
    await expect(page.getByTestId('live-events')).toHaveAttribute('data-state', 'streaming');
    await expect.poll(async () => (await conns(request)).connections.at(-1)?.source).toBe(sourceId);
    await expect(page.locator('[data-row]').first()).toContainText(sourceId);
    await expect(page).toHaveURL(/tab=live/);
    const links = page.getByTestId('live-events').getByTestId('external-links');
    const jaeger = links.getByRole('link', { name: /Traces in Jaeger/ });
    await expect(jaeger).toHaveAttribute('href', new RegExp(`^http://127\\.0\\.0\\.1:16686/search\\?service=${encodeURIComponent(sourceId)}&start=\\d+000&end=\\d+000$`));
    await expect(jaeger).toHaveAttribute('rel', 'noopener noreferrer');
    await expect(jaeger).toHaveAttribute('target', '_blank');
    await expect(jaeger).toContainText('(127.0.0.1:16686)');
    await expect(links.getByRole('link', { name: /Kibana|Grafana/ })).toHaveCount(0);
    await expect(page.getByTestId('live-events')).toContainText('for the complete data use your own tools');
  });

  test('flood: the sampling banner states the true arrival rate and matches the status items', async ({ page, request }) => {
    await control(request, 'tail', { mode: 'flood' });
    await signIn(page, 'admin');
    const view = await openLive(page);
    const banner = page.getByTestId('tail-sampling');
    await expect(banner).toContainText(/^Showing a sample: about 4,200 events per second arriving, [\d,]+ per second shown, [\d,]+ not shown since you opened this view\./, { timeout: 15_000 });
    await page.waitForTimeout(4_000);
    await page.getByTestId('tail-pause').click();
    await expect.poll(async () => (await conns(request)).open).toBe(0);
    await page.waitForTimeout(500);
    const all = (await conns(request)).connections;
    const serverDropped = Number(await view.getAttribute('data-server-dropped'));
    const sampled = Number(await view.getAttribute('data-client-sampled'));
    const oversize = Number(await view.getAttribute('data-oversize'));
    const sent = all.reduce((n, c) => n + c.dropped, 0);
    expect(serverDropped).toBeLessThanOrEqual(sent);
    expect(serverDropped).toBeGreaterThanOrEqual(sent - all.reduce((n, c) => n + c.lastDropped, 0));
    const shown = /([\d,]+) not shown/.exec((await banner.textContent())!)![1]!.replace(/,/g, '');
    expect(Number(shown)).toBe(serverDropped + sampled + oversize);
  });

  test('abuse (10x rate, 100,000-event burst, megabyte fields): stays interactive and bounded', async ({ page, request, browserName }) => {
    test.setTimeout(120_000);
    await instrument(page);
    await control(request, 'tail', { mode: 'abuse' });
    await signIn(page, 'admin');
    const view = await openLive(page);
    const delays: number[] = [];
    for (let i = 0; i < 5; i++) {
      await page.waitForTimeout(3_000);
      delays.push(await timedToggle(page));
      const t0 = Date.now();
      await page.getByLabel('Filter shown rows').fill('dns');
      await page.getByLabel('Filter shown rows').fill('');
      delays.push(Date.now() - t0);
    }
    const m = await metrics(page);
    const heap = await heapMb(page);
    const rows = Number(await view.getAttribute('data-rows'));
    const oversize = Number(await view.getAttribute('data-oversize'));
    console.log(`LIVE-METRIC ${browserName} abuse: worst click-to-response ${String(Math.max(...delays))} ms (driver side); worst Event Timing duration ${m.maxInput.toFixed(0)} ms; long tasks ${String(m.longTasks)} (worst ${m.worstLongTask.toFixed(0)} ms); DOM nodes max ${String(m.maxNodes)}; rows in DOM ${String(m.rowsInDom)}; rows in buffer ${String(rows)}; oversize discarded ${String(oversize)}; heap after GC ${heap === null ? 'n/a' : `${heap.toFixed(1)} MB`}`);
    expect(Math.max(...delays), 'click-to-response under flood').toBeLessThan(1_500);
    if (browserName === 'chromium') expect(m.maxInput, 'worst input event duration').toBeLessThan(500);
    expect(m.maxNodes, 'DOM nodes stay bounded').toBeLessThan(2_500);
    expect(m.rowsInDom, 'only visible rows in the DOM').toBeLessThan(80);
    expect(rows).toBeLessThanOrEqual(2_000);
    expect(oversize, 'megabyte messages were discarded, not parsed').toBeGreaterThan(0);
    await expect(page.getByTestId('tail-sampling')).toContainText('about 42,000 events per second arriving');
    await page.getByRole('navigation', { name: 'Primary' }).getByRole('link', { name: 'Overview' }).click();
    await expect(page).toHaveURL(/\/$/, { timeout: 5_000 });
    await expect(page.getByTestId('live-events')).toHaveCount(0);
    await expect.poll(async () => (await conns(request)).open, { timeout: 15_000 }).toBe(0);
  });

  test('a busy main thread lowers the requested rate and says so', async ({ page, request, browserName }) => {
    test.skip(browserName !== 'chromium', 'needs the Long Tasks API');
    await instrument(page);
    await control(request, 'tail', { mode: 'flood' });
    await signIn(page, 'admin');
    const view = await openLive(page);
    // Simulate a main thread that cannot keep up: repeated 700 ms blocks.
    for (let i = 0; i < 8; i++) {
      await page.evaluate(
        () =>
          new Promise<void>((done) =>
            setTimeout(() => {
              const end = performance.now() + 700;
              while (performance.now() < end) {
                /* busy */
              }
              done();
            }, 0),
          ),
      );
      await page.waitForTimeout(300);
      if ((await view.getAttribute('data-requested-rate')) !== '20') break;
    }
    await expect(page.getByTestId('tail-reduced')).toContainText('lowered from 20 to 10 events per second', { timeout: 10_000 });
    await expect.poll(async () => (await conns(request)).connections.at(-1)?.requested).toBe(10);
  });

  test('soak: JS heap stays bounded over minutes of flood @soak', async ({ page, request, browserName }) => {
    test.skip(browserName !== 'chromium', 'heap measurement uses the Chromium DevTools protocol');
    test.skip(process.env.E2E_SOAK !== '1', 'long run: set E2E_SOAK=1');
    const seconds = Number(process.env.LIVE_SOAK_SECONDS ?? 180);
    test.setTimeout((seconds + 90) * 1000);
    await instrument(page);
    await control(request, 'tail', { mode: 'abuse' });
    await signIn(page, 'admin');
    await openLive(page);
    await page.waitForTimeout(10_000);
    const samples: number[] = [];
    const end = Date.now() + seconds * 1000;
    while (Date.now() < end) {
      samples.push((await heapMb(page))!);
      await page.waitForTimeout(15_000);
    }
    samples.push((await heapMb(page))!);
    const m = await metrics(page);
    console.log(`LIVE-METRIC chromium soak ${String(seconds)} s: heap after GC MB ${samples.map((x) => x.toFixed(1)).join(' ')}; DOM nodes max ${String(m.maxNodes)}; worst input ${m.maxInput.toFixed(0)} ms`);
    expect(Math.max(...samples), 'heap ceiling').toBeLessThan(80);
    const third = Math.max(1, Math.floor(samples.length / 3));
    const avg = (xs: number[]) => xs.reduce((a, b) => a + b, 0) / xs.length;
    expect(avg(samples.slice(-third)), 'no sustained growth').toBeLessThan(avg(samples.slice(0, third)) * 1.25 + 3);
    const rises = samples.slice(1).filter((x, i) => x > samples[i]! + 0.5).length;
    expect(rises, 'not monotonic growth').toBeLessThan(samples.length - 1);
    expect(m.maxNodes).toBeLessThan(2_500);
  });
});

test.describe('live events (UI test server generator)', () => {
  test.beforeEach(() => test.skip(BACKEND !== 'real', 'real API only'));
  test.use({ tailRate: 'flood' });

  test('flood (20,000/s offered): honest sampling banner, no withheld rows, hostile text inert, accessible', async ({ page }) => {
    const dialogs: string[] = [];
    page.on('dialog', (d) => {
      dialogs.push(d.message());
      void d.dismiss();
    });
    await signIn(page, 'operator');
    const view = await openLive(page);
    const banner = page.getByTestId('tail-sampling');
    await expect(banner).toContainText(/^Showing a sample: about [\d,]+ events per second arriving, [\d,]+ per second shown, [\d,]+ not shown since you opened this view\./, { timeout: 15_000 });
    await expect
      .poll(async () => Number(/about ([\d,]+) events per second/.exec((await banner.textContent()) ?? '')?.[1]?.replace(/,/g, '') ?? 0), { message: 'true source rate from the status items' })
      .toBeGreaterThan(5_000);
    await page.waitForTimeout(3_000);
    await page.getByTestId('tail-pause').click();
    await expect(view).toHaveAttribute('data-state', 'paused');
    const serverDropped = Number(await view.getAttribute('data-server-dropped'));
    const shown = Number(/([\d,]+) not shown/.exec((await banner.textContent())!)![1]!.replace(/,/g, ''));
    expect(serverDropped).toBeGreaterThan(0);
    expect(shown).toBe(serverDropped + Number(await view.getAttribute('data-client-sampled')) + Number(await view.getAttribute('data-oversize')));
    expect(Number(await view.getAttribute('data-requested-rate')), 'effective rate from ready').toBeLessThanOrEqual(20);

    // Restricted events (above an operator's clearance) never arrive: no withheld rows at all.
    const live = page.getByTestId('live-events');
    expect((await live.innerText()).toLowerCase()).not.toContain('withheld');
    const expanded = page.getByTestId('tail-expanded');

    await page.getByLabel('Filter shown rows').fill('SYSTEM');
    const hostile = live.locator('[data-row]').first();
    await expect(hostile).toBeVisible();
    await hostile.click();
    const text = (await expanded.textContent())!;
    expect(text).toContain('SYSTEM:');
    expect(text).not.toContain('\u0007');
    expect(await live.locator('a[href], script, img, iframe').count()).toBe(0);
    await page.getByLabel('Filter shown rows').fill('');
    await axe(page);
    expect(dialogs).toEqual([]);
  });

  test('a third live view gets a clear "too many open" message', async ({ page, context }) => {
    await signIn(page, 'operator');
    await openLive(page);
    const second = await context.newPage();
    await openLive(second);
    const third = await context.newPage();
    await third.goto('/live');
    await expect(third.getByTestId('tail-reason')).toContainText('Too many live views are open', { timeout: 15_000 });
    await expect(third.getByTestId('live-events')).toHaveAttribute('data-state', 'paused');
    await second.close();
    await third.getByTestId('tail-resume').click();
    await expect(third.getByTestId('live-events')).toHaveAttribute('data-state', 'streaming', { timeout: 15_000 });
  });

  test('a viewer without open_event_tail has no entry, and the server refuses the stream anyway', async ({ page }) => {
    await signIn(page, 'viewer');
    const session = (await (await page.request.get('/v1/auth/session')).json()) as { capabilities: { features: Record<string, boolean>; permissions: Record<string, boolean> } };
    expect(session.capabilities.features.event_tail).toBe(true);
    expect(session.capabilities.permissions.open_event_tail).toBe(false);
    await expect(page.getByRole('navigation', { name: 'Primary' }).getByRole('link', { name: 'Live events' })).toHaveCount(0);
    await page.goto('/live');
    await expect(page.getByText(/The live events view/)).toBeVisible();
    expect((await page.request.get('/v1/events/tail')).status()).toBe(403);
  });
});
