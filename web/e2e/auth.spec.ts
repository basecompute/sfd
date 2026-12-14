import { expect, PASSWORD, signIn, test, shot } from './support/test';

test.describe('first-run setup', () => {
  test.use({ scenario: 'fresh' });

  test('creates the administrator, signs in, then sign-out and sign-in work', async ({ page }) => {
    await page.goto('/');
    await expect(page).toHaveURL(/\/setup$/);
    await expect(page.getByRole('heading', { name: 'Create the administrator' })).toBeVisible();
    await page.getByLabel('Username').fill('alice');
    await expect(page.getByText(/prints it when it first starts/)).toBeVisible();
    await page.getByLabel('Setup token').fill('setup-token-123');
    await page.getByLabel('Password', { exact: true }).fill('short');
    await page.getByLabel('Confirm password').fill('short');
    await page.getByRole('button', { name: /Create administrator/ }).click();
    await expect(page.getByText('At least 12 characters.')).toBeVisible();
    await page.getByLabel('Password', { exact: true }).fill('a much longer passphrase');
    await page.getByLabel('Confirm password').fill('a much longer passphrase');
    await page.getByRole('button', { name: /Create administrator/ }).click();

    await expect(page.getByRole('heading', { name: 'Setup checklist' })).toBeVisible();
    await expect(page.getByRole('heading', { name: /Connect a source/ })).toBeVisible();
    await expect(page.getByText('Not done').first()).toBeVisible();
    await expect(page.getByText('Not yet available in this build').first()).toBeVisible();

    await page.getByRole('button', { name: 'Sign out' }).click();
    await expect(page).toHaveURL(/\/sign-in/);
    await expect(page.getByText('You are signed out.')).toBeVisible();
    await page.getByLabel('Username').fill('alice');
    await page.getByLabel('Password').fill('wrong password!!');
    await page.getByRole('button', { name: 'Sign in' }).click();
    await expect(page.getByRole('alert')).toContainText('not correct');
    await page.getByLabel('Password').fill('a much longer passphrase');
    await page.getByRole('button', { name: 'Sign in' }).click();
    await expect(page.getByRole('heading', { name: 'Overview' })).toBeVisible();
  });
});

test.describe('setup token', () => {
  test.use({ scenario: 'fresh' });

  test('is always required; a refusal does not reveal why', async ({ page }) => {
    await page.goto('/setup');
    await page.getByLabel('Password', { exact: true }).fill('a much longer passphrase');
    await page.getByLabel('Confirm password').fill('a much longer passphrase');
    await page.getByRole('button', { name: /Create administrator/ }).click();
    await expect(page.getByText('Enter the setup token.')).toBeVisible();
    await page.getByLabel('Setup token').fill('wrong');
    await page.getByRole('button', { name: /Create administrator/ }).click();
    await expect(page.getByText(/The setup token was not accepted\./)).toBeVisible();
    await shot(page, 'setup-with-token');
    await page.getByLabel('Setup token').fill('setup-token-123');
    await page.getByRole('button', { name: /Create administrator/ }).click();
    await expect(page.getByRole('heading', { name: 'Setup checklist' })).toBeVisible();
  });
});

test('sign-in failure, then session expiry returns to sign-in and back to where the operator was @tablet', async ({ page }) => {
  await page.goto('/sign-in');
  await page.getByLabel('Username').fill('operator');
  await page.getByLabel('Password').fill('not the password');
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page.getByRole('alert')).toContainText('not correct');

  await signIn(page, 'operator');
  await page.goto('/findings?severity=high');
  await expect(page.getByRole('table', { name: 'Findings' })).toBeVisible();
  await page.context().clearCookies();
  await page.getByRole('link', { name: 'Entities' }).click({ timeout: 2000 }).catch(() => undefined);
  await expect(page).toHaveURL(/\/sign-in\?redirect=/, { timeout: 30_000 });
  await expect(page.getByText('Your session ended.')).toBeVisible();
  await page.getByLabel('Username').fill('operator');
  await page.getByLabel('Password').fill(PASSWORD);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page).toHaveURL(/\/(findings|entities)/);
});

test('change password', async ({ page }) => {
  await signIn(page, 'viewer');
  await page.goto('/account');
  await page.getByLabel('Current password').fill(PASSWORD);
  await page.getByLabel('New password', { exact: true }).fill('another long passphrase');
  await page.getByLabel('Confirm new password').fill('another long passphrase');
  await page.getByRole('button', { name: 'Change password' }).click();
  await expect(page.getByText('Password changed')).toBeVisible();
  await page.getByRole('button', { name: 'Sign out' }).click();
  await signIn(page, 'viewer', 'another long passphrase');
});
