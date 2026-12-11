import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { expect, test, type Browser, type Page } from '@playwright/test';

// One admin journey through the real UI, in order: setup → project → secret →
// connection → token → layout/theme/language → read-only viewer.

const here = path.dirname(fileURLToPath(import.meta.url));
const SHOTS = path.join(here, 'screenshots');
const PASSWORD = 'correct-horse-battery-staple';
const state = () => JSON.parse(fs.readFileSync(path.join(here, '.state.json'), 'utf8')) as { setupToken: string; oauthBase: string };
const setupToken = () => state().setupToken;

async function newPage(browser: Browser, locale = 'en'): Promise<Page> {
  const context = await browser.newContext();
  await context.addInitScript((l) => {
    if (!localStorage.getItem('keynest.locale')) localStorage.setItem('keynest.locale', l);
  }, locale);
  return context.newPage();
}

async function shot(page: Page, name: string) {
  if (process.env.E2E_SCREENSHOTS === '0') return;
  fs.mkdirSync(SHOTS, { recursive: true });
  await page.waitForTimeout(250); // let the inspector slide in
  await page.screenshot({ path: path.join(SHOTS, `${name}.png`) });
}

test.describe.serial('admin journey', () => {
  let page: Page;

  test.beforeAll(async ({ browser }) => {
    page = await newPage(browser);
  });

  test('setup validates while typing, then creates the owner', async () => {
    await page.goto('/');
    await expect(page.getByRole('heading', { name: 'Set up Keynest' })).toBeVisible();

    const password = page.getByLabel('Password', { exact: true });
    await password.fill('short');
    await expect(page.getByText('7 more characters needed (minimum 12)')).toBeVisible();
    await expect(password).toHaveAttribute('aria-invalid', 'true');
    await password.fill(PASSWORD);
    await expect(page.getByText('Length OK')).toBeVisible();

    const confirm = page.getByLabel('Confirm password');
    await confirm.fill('correct-x');
    await expect(page.getByText('Passwords do not match')).toBeVisible();
    await shot(page, '01-setup-validation');

    // Submitting with errors focuses the first invalid field.
    await page.getByRole('button', { name: 'Create administrator' }).click();
    await expect(page.getByLabel('Setup token')).toBeFocused();

    await confirm.fill(PASSWORD);
    await page.getByLabel('Setup token').fill(setupToken());
    await page.getByRole('button', { name: 'Create administrator' }).click();
    await expect(page.getByRole('heading', { level: 1, name: 'Overview', exact: true })).toBeVisible();
  });

  test('creates a project with live slug validation', async () => {
    await page.getByRole('button', { name: 'New project' }).click();
    const dialog = page.getByRole('dialog');
    await dialog.getByLabel('Name').fill('Payments Team');
    await expect(dialog.getByLabel('Slug')).toHaveValue('payments-team');
    await dialog.getByLabel('Slug').fill('Bad Slug');
    await expect(dialog.getByText('1–32 lowercase letters, digits or "-"', { exact: false })).toBeVisible();
    await dialog.getByLabel('Slug').fill('payments');
    await dialog.getByRole('button', { name: 'Create project' }).click();
    await expect(page.getByRole('heading', { level: 1, name: 'Connections', exact: true })).toBeVisible();
  });

  test('adds a secret and shows its version history', async () => {
    await page.locator('#sidebar').getByRole('link', { name: 'Secrets' }).click();
    await page.getByRole('button', { name: 'Add secret' }).first().click();
    const dialog = page.getByRole('dialog');
    await dialog.getByLabel('Name').fill('9bad');
    await dialog.getByLabel('Value').fill('sk-test-0123456789abcdef');
    await expect(dialog.getByText('Start with a letter', { exact: false })).toBeVisible();
    await dialog.getByLabel('Name').fill('STRIPE_KEY');
    await dialog.getByRole('button', { name: 'Save' }).click();
    await expect(page.getByRole('cell', { name: 'STRIPE_KEY' })).toBeVisible();
    await expect(page.getByText('sk-test-0123456789abcdef')).toHaveCount(0); // never displayed
    await expect(page.getByRole('complementary').getByText('Version history')).toBeVisible();
    await shot(page, '02-secrets');
  });

  test('the refresh button reloads data changed elsewhere', async () => {
    // Change data behind the page's back, through the API with the same session.
    const { csrfToken } = await (await page.request.get('/api/auth/session')).json();
    const { projects } = await (await page.request.get('/api/projects')).json();
    const project = projects.find((p: { slug: string }) => p.slug === 'payments');
    const res = await page.request.post(`/api/projects/${project.id}/secrets`, {
      headers: { 'x-csrf-token': csrfToken },
      data: { name: 'ADDED_ELSEWHERE', type: 'api_key', value: 'v-0123456789' },
    });
    expect(res.ok()).toBeTruthy();

    await expect(page.getByRole('cell', { name: 'ADDED_ELSEWHERE' })).toHaveCount(0);
    await page.getByRole('button', { name: 'Refresh' }).click();
    await expect(page.getByRole('cell', { name: 'ADDED_ELSEWHERE' })).toBeVisible();
  });

  test('finds a connection template by searching', async () => {
    await page.locator('#sidebar').getByRole('link', { name: 'Connections' }).click();
    await page.getByRole('button', { name: 'Add connection' }).first().click();
    const dialog = page.getByRole('dialog');
    const search = dialog.getByRole('combobox', { name: 'Template' });
    await search.click();
    await search.fill('netlify mcp');
    const list = dialog.getByRole('listbox');
    await expect(list.getByRole('option')).toHaveCount(1);
    await expect(list.getByRole('option')).toContainText('Netlify MCP');
    await search.fill('zzz-nothing');
    await expect(list.getByText(/No template matches/)).toBeVisible();
    await search.fill('supabase data');
    await search.press('Enter');
    await expect(dialog.getByRole('listbox')).toBeHidden();
    await expect(search).toHaveValue('Supabase project Data API');
    await expect(dialog.locator('#c-name')).toHaveValue('Supabase project Data API');
    await search.focus();
    await search.press('Escape');
    await expect(dialog).toBeVisible();
    await dialog.getByRole('button', { name: 'Cancel' }).click();
    await expect(dialog).toBeHidden();
  });

  test('adds an HTTP connection, creating a secret inline', async () => {
    await page.locator('#sidebar').getByRole('link', { name: 'Connections' }).click();
    await page.getByRole('button', { name: 'Add connection' }).first().click();
    const dialog = page.getByRole('dialog');
    await dialog.locator('#c-name').fill('GitHub API');
    await dialog.locator('#c-url').fill('not a url');
    await dialog.locator('#c-url').blur();
    await expect(dialog.getByText('Enter a full URL starting with https:// or http://')).toBeVisible();
    await dialog.locator('#c-url').fill('https://api.github.com');
    await dialog.locator('#c-bearer').selectOption('new');
    await dialog.getByPlaceholder('SECRET_NAME').fill('GITHUB_TOKEN');
    await dialog.getByPlaceholder('Paste value…').fill('ghp_e2eFakeTokenValue0123456789');
    await shot(page, '03-connection-dialog');
    // Optional parts start folded, with a summary of what they hold.
    const access = dialog.getByRole('button', { name: /What agents may do/ });
    await expect(access).toHaveAttribute('aria-expanded', 'false');
    await expect(access).toContainText(/1 allow, \d+ deny rules/);
    await expect(dialog.locator('#c-rules')).toBeHidden();
    await access.click();
    await expect(dialog.locator('#c-rules')).toBeVisible();
    await dialog.locator('#c-testpath').fill('no-slash');
    await access.click();
    await expect(access).toContainText('Needs attention');
    await dialog.getByRole('button', { name: 'Create connection' }).click();
    await expect(access).toHaveAttribute('aria-expanded', 'true'); // reopened by Save to show the problem
    await expect(dialog.locator('#c-testpath')).toBeFocused();
    await dialog.locator('#c-testpath').fill('/user');
    const gitPart = dialog.getByRole('button', { name: /^Git/ });
    await expect(gitPart).toContainText('Clone, fetch, pull and push'); // on by default for a GitHub template
    await gitPart.click();
    await expect(dialog.getByLabel('Allow clone, fetch and pull')).toBeChecked();
    await expect(dialog.getByLabel('Also allow push')).toBeChecked();
    await dialog.getByLabel('Also allow push').uncheck();
    await expect(dialog.locator('#c-giturl')).toHaveAttribute('placeholder', 'https://github.com');
    await dialog.locator('#c-gitrepos').fill('acme/../x');
    await dialog.locator('#c-gitrepos').blur();
    await expect(dialog.getByText('Use paths such as group/repo, group/* or group/**.')).toBeVisible();
    await dialog.locator('#c-gitrepos').fill('acme/**');
    await shot(page, '03b-connection-git');
    await dialog.getByRole('button', { name: 'Create connection' }).click();
    await expect(page.getByRole('cell', { name: /github-api/ })).toBeVisible();
    await expect(page.getByRole('complementary').getByText('Agent endpoint')).toBeVisible();
    await expect(page.getByRole('complementary').getByText(/\/git\/github-api\/<group>\/<repo>\.git$/)).toBeVisible();
    await expect(page.getByRole('complementary').getByText('Clone and fetch URL (push is off)', { exact: false })).toBeVisible();
    await shot(page, '04-connections-inspector');
  });

  test('signs a connection in with OAuth through a real browser redirect', async () => {
    await page.getByRole('button', { name: 'Add connection' }).first().click();
    const dialog = page.getByRole('dialog');
    await dialog.locator('#c-name').fill('Protected API');
    await dialog.locator('#c-url').fill(`${state().oauthBase}/api`);
    await dialog.locator('#c-auth').selectOption('oauth2_authorization_code');
    await expect(dialog.getByText('An administrator signs in once with the provider', { exact: false })).toBeVisible();
    await dialog.getByRole('button', { name: /Network and limits/ }).click();
    await dialog.getByLabel('Allow private / internal addresses').check(); // the fake provider runs on 127.0.0.1
    await dialog.getByRole('button', { name: 'Create connection' }).click();

    const inspector = page.getByRole('complementary');
    await expect(inspector.getByText('Not signed in')).toBeVisible();
    await expect(page.getByRole('row', { name: /protected-api/ }).getByText('Sign-in needed')).toBeVisible();
    await shot(page, '04b-oauth-not-signed-in');

    await inspector.getByRole('button', { name: 'Sign in' }).click();
    const confirm = page.getByRole('dialog');
    await expect(confirm.getByText('Your browser will go to 127.0.0.1', { exact: false })).toBeVisible();
    await confirm.getByRole('button', { name: 'Continue' }).click();

    // Provider → /api/oauth/callback (no session cookie on this cross-site hop) → back to the connection.
    await expect(page.getByText('Signed in. Agents can use this connection now.')).toBeVisible();
    await expect(page).toHaveURL(/#\/p\/payments\/connections$/);
    await expect(inspector.getByText('Signed in', { exact: true })).toBeVisible();
    await expect(inspector.getByText(/admin · /)).toBeVisible();
    await inspector.getByRole('button', { name: 'Test' }).click();
    await expect(inspector.getByText('from the protected API', { exact: false })).toBeVisible();
    await shot(page, '04c-oauth-signed-in');
  });

  test('issues a token once and edits it later', async () => {
    await page.locator('#sidebar').getByRole('link', { name: 'Agent tokens' }).click();
    await page.getByRole('button', { name: 'Issue token' }).first().click();
    let dialog = page.getByRole('dialog');
    await dialog.getByLabel('IP allowlist').fill('10.0.0.0/33');
    await dialog.getByLabel('IP allowlist').blur();
    await expect(dialog.getByText('Not an IP address or CIDR range: 10.0.0.0/33')).toBeVisible();
    await dialog.getByLabel('IP allowlist').fill('10.0.0.0/8');
    await dialog.getByLabel('Name').fill('claude-code-laptop');
    await dialog.getByRole('button', { name: 'Create token' }).click();
    await expect(dialog.getByText('Token created')).toBeVisible();
    await expect(dialog.locator('.code').first()).toContainText('kn_');
    await expect(dialog.getByText('claude mcp add', { exact: false })).toBeVisible();
    await shot(page, '05-token-issued');
    await dialog.getByRole('button', { name: 'git', exact: true }).click();
    await expect(dialog.getByText(/\.extraHeader "Authorization: Bearer kn_/)).toBeVisible();
    await dialog.getByRole('button', { name: 'Done' }).click();

    await page.getByRole('cell', { name: 'claude-code-laptop' }).click();
    await page.getByRole('complementary').getByRole('button', { name: 'Edit' }).click();
    dialog = page.getByRole('dialog');
    await dialog.getByLabel('Rate limit').fill('120');
    await dialog.getByRole('button', { name: 'Save' }).click();
    await expect(page.getByText('Token updated')).toBeVisible();
    await expect(page.getByRole('complementary').getByText('120 / min')).toBeVisible();
  });

  test('resizes a table column by dragging, keeps it, and resets on double-click', async () => {
    await page.locator('#sidebar').getByRole('link', { name: 'Agent tokens' }).click();
    const header = page.getByRole('columnheader', { name: 'Name', exact: true });
    const handle = page.getByRole('separator', { name: 'Resize column Name' });
    const before = (await header.boundingBox())!.width;
    const grip = (await handle.boundingBox())!;
    await page.mouse.move(grip.x + grip.width / 2, grip.y + grip.height / 2);
    await page.mouse.down();
    await page.mouse.move(grip.x + grip.width / 2 + 120, grip.y + grip.height / 2, { steps: 5 });
    await page.mouse.up();
    expect(Math.abs((await header.boundingBox())!.width - (before + 120))).toBeLessThan(3);
    await handle.hover();
    await shot(page, '05a-column-resized');

    // remembered across a reload
    await page.reload();
    expect(Math.abs((await header.boundingBox())!.width - (before + 120))).toBeLessThan(3);

    // the keyboard moves a focused edge
    await handle.focus();
    await page.keyboard.press('ArrowLeft');
    expect(Math.abs((await header.boundingBox())!.width - (before + 104))).toBeLessThan(3);

    await handle.dblclick();
    await expect(page.locator('table.table')).not.toHaveClass(/sized/);
    expect(await page.evaluate(() => Object.keys(localStorage).filter((k) => k.startsWith('keynest.columns.')))).toEqual([]);
  });

  test('blocks an agent request picked from the activity log, then unblocks it', async () => {
    await page.locator('#sidebar').getByRole('link', { name: 'Agent tokens' }).click();
    await page.getByRole('button', { name: 'Issue token' }).first().click();
    const dialog = page.getByRole('dialog');
    await dialog.getByLabel('Name').fill('blocklist-agent');
    await dialog.getByRole('button', { name: 'Create token' }).click();
    const token = ((await dialog.locator('.code').first().textContent()) ?? '').match(/kn_[A-Za-z0-9_-]+/)![0];
    await dialog.getByRole('button', { name: 'Done' }).click();

    const proxy = `http://127.0.0.1:${process.env.E2E_PROXY_PORT ?? 18544}/p/payments/http/protected-api/blocked-path`;
    await fetch(proxy, { headers: { authorization: `Bearer ${token}` } });

    await page.locator('#sidebar').getByRole('link', { name: 'Project activity' }).click();
    const row = page.getByRole('row', { name: /protected-api GET \/blocked-path/ }).first();
    await row.getByRole('checkbox', { name: 'Select this entry' }).check();
    await page.getByRole('button', { name: 'Block 1 request' }).click();
    const confirm = page.getByRole('dialog');
    await expect(confirm.getByText('protected-api GET /blocked-path')).toBeVisible();
    await shot(page, '05b-block-confirm');
    await confirm.getByRole('button', { name: 'Block', exact: true }).click();
    await expect(page.getByText('1 request blocked')).toBeVisible();

    const blocked = await fetch(proxy, { headers: { authorization: `Bearer ${token}` } });
    expect(blocked.status).toBe(403);
    expect(await blocked.text()).toContain('blocked');

    await page.locator('#sidebar').getByRole('link', { name: /Blocklist/ }).click();
    const entry = page.getByRole('row', { name: /GET \/blocked-path/ });
    await expect(entry).toBeVisible();
    await shot(page, '05c-blocklist');
    await entry.getByRole('button', { name: 'Unblock' }).click();
    await page.getByRole('dialog').getByRole('button', { name: 'Unblock' }).click();
    await expect(page.getByText('1 request unblocked')).toBeVisible();
    await expect(page.getByText('Nothing is blocked')).toBeVisible();
    // Unblocked: whatever the connection rules say now, it is no longer the blocklist.
    expect(await (await fetch(proxy, { headers: { authorization: `Bearer ${token}` } })).text()).not.toContain('blocked on connection');
  });

  test('the overview shows today per hour, from local midnight', async () => {
    await page.locator('#sidebar').getByRole('link', { name: 'Overview', exact: true }).click();
    await expect(page.getByText('Activity per day')).toBeVisible();
    await page.getByRole('group', { name: 'Time range' }).getByRole('button', { name: 'Today' }).click();
    await expect(page.getByText('Activity per hour')).toBeVisible();
    // The agent calls made earlier in this run happened today.
    await expect(page.getByText(/^Today, .* · [1-9]\d* requests?$/)).toBeVisible();
    await expect(page.getByText('No agent traffic in this period.').first()).toBeHidden();
    await page.getByRole('group', { name: 'Time range' }).getByRole('button', { name: '30 days' }).click();
    await expect(page.getByText('Activity per day')).toBeVisible();
  });

  test('collapses the sidebar with the button and the [ key', async () => {
    await page.locator('#sidebar').getByRole('link', { name: 'Overview', exact: true }).click();
    const toggle = page.getByRole('button', { name: /Hide menu/ });
    await toggle.click();
    await expect(page.locator('.shell')).toHaveClass(/collapsed/);
    await expect(page.getByRole('button', { name: /Show menu/ })).toHaveAttribute('aria-expanded', 'false');
    await shot(page, '06-overview-collapsed');
    await page.locator('body').press('[');
    await expect(page.locator('.shell')).not.toHaveClass(/collapsed/);
    await shot(page, '07-overview-light');
  });

  test('switches theme and language', async () => {
    await page.locator('#sidebar').getByRole('link', { name: 'Settings', exact: true }).click();
    await page.getByRole('button', { name: 'Dark' }).click();
    await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark');
    await shot(page, '08-settings-dark');
    await page.locator('#sidebar').getByRole('link', { name: 'Overview', exact: true }).click();
    await shot(page, '09-overview-dark');
    await page.locator('#sidebar').getByRole('link', { name: 'Connections' }).click();
    await page.getByRole('cell', { name: /github-api/ }).click();
    await shot(page, '10-connections-dark');

    await page.locator('#sidebar').getByRole('link', { name: 'Settings', exact: true }).click();
    await page.getByLabel('Language').selectOption('vi');
    await expect(page.locator('#sidebar').getByRole('link', { name: 'Tổng quan' })).toBeVisible();
    await shot(page, '11-settings-vi');
    await page.getByLabel('Ngôn ngữ').selectOption('en');
    await page.getByRole('button', { name: 'Light' }).click();
  });

  test('a viewer sees projects read-only and no user management', async ({ browser }) => {
    await page.locator('#sidebar').getByRole('link', { name: 'Users', exact: true }).click();
    await page.getByRole('button', { name: 'Add user' }).click();
    const dialog = page.getByRole('dialog');
    await dialog.getByLabel('Username').fill('auditor');
    await dialog.getByLabel('Password').fill('short');
    await expect(dialog.getByText('7 more characters needed (minimum 12)')).toBeVisible();
    await dialog.getByLabel('Password').fill(PASSWORD);
    await dialog.getByRole('button', { name: 'Viewer' }).click();
    await dialog.getByLabel(/All projects/).check();
    await dialog.getByRole('button', { name: 'Create user' }).click();
    await expect(page.getByRole('cell', { name: /auditor/ })).toBeVisible();
    await shot(page, '12-users');

    const viewer = await newPage(browser);
    await viewer.goto('/');
    await viewer.getByLabel('Username').fill('auditor');
    await viewer.getByLabel('Password').fill(PASSWORD);
    await viewer.getByRole('button', { name: 'Sign in' }).click();
    await expect(viewer.getByRole('heading', { level: 1, name: 'Overview', exact: true })).toBeVisible();
    await expect(viewer.locator('#sidebar').getByRole('link', { name: 'Users', exact: true })).toHaveCount(0);
    await expect(viewer.getByRole('button', { name: 'New project' })).toHaveCount(0);
    await viewer.locator('#sidebar').getByRole('link', { name: 'Secrets' }).click();
    await expect(viewer.getByRole('cell', { name: 'STRIPE_KEY' })).toBeVisible();
    await expect(viewer.getByRole('button', { name: 'Add secret' })).toHaveCount(0);
    await expect(viewer.getByText('Read-only').first()).toBeVisible();
    await shot(viewer, '13-viewer-secrets');
  });
});
