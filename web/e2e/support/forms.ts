/** Helpers for the schema-driven resource dialog, shared by the mock and demo suites. */
import { expect, type Locator, type Page } from '@playwright/test';

/** Picks the first variant of every union and alternatives field that has none yet. */
export async function chooseVariants(form: Locator) {
  for (const sel of await form.locator('[data-kind="union"] > div select, [data-kind="alternatives"] > div select').all()) {
    if (!(await sel.inputValue())) await sel.selectOption({ index: 1 });
  }
}

/** Fills every empty required field with a plausible value (secret references for secrets). */
export async function fillRequired(form: Locator, typeId: string) {
  for (const input of await form.locator('[aria-required="true"]').all()) {
    if (!(await input.isVisible())) continue;
    const tag = await input.evaluate((el) => el.tagName.toLowerCase());
    const kind = await input.evaluate((el) => el.closest('[data-kind]')?.getAttribute('data-kind') ?? '');
    const type = await input.getAttribute('type');
    if (await input.inputValue().catch(() => 'x')) continue;
    const ph = await input.getAttribute('placeholder');
    if (tag === 'select') await input.selectOption({ index: 1 });
    else if (kind === 'secret') await input.fill('secret://sfd-test');
    else if (kind === 'string-list') await input.fill('ops@example.com');
    else if (ph && kind === 'string') await input.fill(ph);
    else if (type === 'url') await input.fill('https://dest.example');
    else if (type === 'number') await input.fill('1');
    else await input.fill(typeId === 'email' ? 'sfd@example.com' : `${typeId}-test`);
  }
}

/** Opens "Add output" and returns the form and the type options it offers. */
export async function openAddOutput(page: Page) {
  await page.goto('/integrations');
  await page.getByRole('button', { name: 'Add output' }).click();
  const form = page.getByTestId('resource-form');
  const typeSelect = form.getByLabel('Type', { exact: true });
  await expect(typeSelect.locator('option').first()).toBeAttached();
  await expect.poll(async () => typeSelect.locator('option').count()).toBeGreaterThan(1);
  const options = await typeSelect.locator('option').evaluateAll((os) => os.map((o) => ({ value: (o as HTMLOptionElement).value, label: o.textContent ?? '' })));
  return { form, typeSelect, options };
}
