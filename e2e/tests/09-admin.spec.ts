// SPDX-License-Identifier: AGPL-3.0-or-later
import { expect, test, type Page } from '@playwright/test';
import { ADMIN, CLUSTERS, pveLogin, pveLoginWindow, readyAs, select, treeReady, watchErrors } from './helpers';

// Hub administration (Phase 4): datacenters (add with fingerprint, edit, order, remove), hub
// users, settings, the audit log, and the own hub password, all in the stock look.

/** Opens the user menu (a click on the focused button may close it again) and picks an item. */
async function userMenu(page: Page, item: string) {
	const entry = page.locator('.x-menu-item-text').locator('visible=true').getByText(item, { exact: true });
	await expect(async () => {
		if (!(await entry.isVisible())) {
			await page.locator('#userinfo').click();
		}
		await expect(entry).toBeVisible({ timeout: 1000 });
	}).toPass();
	await entry.click();
}

async function openAdmin(page: Page) {
	await userMenu(page, 'Hub Administration');
	const win = page.locator('.x-window').filter({ hasText: 'Hub Administration' }).first();
	await expect(win).toBeVisible();
	return win;
}

async function closeAdmin(page: Page, reload: boolean) {
	await page.locator('.x-window').filter({ hasText: 'Hub Administration' }).first().locator('.x-tool-close').first().click();
	const ask = page.locator('.x-message-box').filter({ hasText: 'Reload the page' });
	if (reload) {
		await ask.getByRole('button', { name: 'Yes' }).click();
		await page.waitForLoadState('load');
	} else if (await ask.isVisible()) {
		await ask.getByRole('button', { name: 'No' }).click();
	}
}

function row(win: ReturnType<Page['locator']>, text: string) {
	return win.locator('.x-grid-row', { hasText: text }).first();
}

async function rootOrder(page: Page): Promise<string[]> {
	return page.evaluate(() =>
		(window as any).Ext.ComponentQuery.query('pveResourceTree')[0]
			.getStore()
			.getRootNode()
			.childNodes.map((n: any) => n.data.mcCluster),
	);
}

test('datacenters: add with fingerprint, order, consent text, remove', async ({ page }) => {
	test.setTimeout(120_000);
	// the browser logs the 401s of the logged-out datacenter until its login window opens
	const errors = watchErrors(page);
	await readyAs(page);
	let win = await openAdmin(page);
	await expect(row(win, 'Remote')).toBeVisible();

	// add a third datacenter (the lab mock under another ID), fingerprint from the probe
	await win.getByRole('button', { name: 'Add', exact: true }).click();
	const add = page.locator('.x-window').filter({ hasText: 'Add: Datacenter' });
	await expect(add).toBeVisible();
	await add.locator('input[name=id]').fill('extra');
	await add.locator('input[name=name]').fill('Extra');
	await add.locator('textarea[name=nodes]').fill(CLUSTERS[0].url);
	await add.getByRole('button', { name: 'Get fingerprints' }).click();
	await expect(add.locator('textarea[name=fingerprints]')).toHaveValue(/^([0-9A-F]{2}:){31}[0-9A-F]{2}$/);
	await add.getByRole('button', { name: 'Add', exact: true }).click();
	await expect(add).toBeHidden();
	await expect(row(win, 'Extra')).toBeVisible();

	// move it to the top, give it a consent text
	await row(win, 'Extra').click();
	await win.getByRole('button', { name: 'Up' }).click();
	await expect(win.locator('.x-grid-row').nth(1)).toContainText('Extra');
	await win.getByRole('button', { name: 'Up' }).click();
	await expect
		.poll(() => win.locator('.x-grid-row').allInnerTexts().then((t) => t.map((x) => x.split('\t')[0].trim())))
		.toEqual(['Extra', 'Lab', 'Remote']);
	await row(win, 'Extra').dblclick();
	const edit = page.locator('.x-window').filter({ hasText: 'Edit: Datacenter' });
	await edit.locator('textarea[name=consentText]').fill('Authorised use only.');
	await edit.getByRole('button', { name: 'OK' }).click();
	await expect(edit).toBeHidden();

	// the tree shows it after the reload, first; its login shows the consent text first
	await closeAdmin(page, true);
	await treeReady(page, 'lab');
	expect(await rootOrder(page)).toEqual(['extra', 'lab', 'remote']);
	await select(page, 'extra|root');
	const consent = page.locator('.x-window').filter({ hasText: 'Authorised use only.' });
	await expect(consent).toBeVisible();
	await consent.getByRole('button', { name: 'OK' }).click();
	await pveLogin(page);
	await expect(page.locator('.x-tree-node-text', { hasText: 'Datacenter (Extra)' })).not.toContainText('not logged in');

	// remove it again, and put lab and remote back in their order
	win = await openAdmin(page);
	await row(win, 'Extra').click();
	await win.getByRole('button', { name: 'Remove' }).click();
	await page.locator('.x-message-box').getByRole('button', { name: 'Yes' }).click();
	await expect(row(win, 'Extra')).toBeHidden();
	await closeAdmin(page, true);
	await treeReady(page, 'lab');
	expect(await rootOrder(page)).toEqual(['lab', 'remote']);
	expect(errors.filter((e) => !/\/c\/extra\//.test(e))).toEqual([]);
});

test('hub users: add, sign in without admin rights, make admin, remove', async ({ page, browser }) => {
	const errors = watchErrors(page);
	await readyAs(page);
	let win = await openAdmin(page);
	await win.locator('.x-tab', { hasText: 'Users' }).click();
	await win.getByRole('button', { name: 'Add', exact: true }).click();
	const add = page.locator('.x-window').filter({ hasText: 'Add: User' });
	await add.locator('input[name=username]').fill('carol');
	await add.locator('input[name=password]').fill('carol password 1');
	await add.locator('input[name=confirm]').fill('carol password 1');
	await add.getByRole('button', { name: 'Add', exact: true }).click();
	await expect(add).toBeHidden();
	await expect(row(win, 'carol')).toBeVisible();

	// carol: no administration in her menu, the hub refuses her admin calls
	const ctx = await browser.newContext();
	const carol = await ctx.newPage();
	expect((await carol.request.post('/hub/api/login', { data: { username: 'carol', password: 'carol password 1' } })).ok()).toBeTruthy();
	await carol.goto('/');
	await expect(pveLoginWindow(carol)).toBeVisible(); // her own PVE logins: none yet
	await pveLoginWindow(carol).locator('.x-tool-close').click();
	await carol.locator('#userinfo').click();
	await expect(carol.getByText('Hub Password', { exact: true })).toBeVisible();
	await expect(carol.getByText('Hub Administration', { exact: true })).toHaveCount(0);
	expect((await carol.request.get('/hub/api/users')).status()).toBe(403);

	// make her admin, then remove her: her session ends
	await row(win, 'carol').dblclick();
	const edit = page.locator('.x-window').filter({ hasText: 'Edit: User' });
	await edit.locator('input[name=admin]').check();
	await edit.getByRole('button', { name: 'OK' }).click();
	await expect(edit).toBeHidden();
	await expect(row(win, 'carol')).toContainText('Yes');
	expect((await carol.request.get('/hub/api/users')).status()).toBe(200);
	await row(win, 'carol').click();
	await win.getByRole('button', { name: 'Remove' }).click();
	await page.locator('.x-message-box').getByRole('button', { name: 'Yes' }).click();
	await expect(row(win, 'carol')).toBeHidden();
	expect((await carol.request.get('/hub/api/users')).status()).toBe(401);
	await ctx.close();

	// the last admin cannot lose the flag
	await row(win, ADMIN.username).dblclick();
	const self = page.locator('.x-window').filter({ hasText: 'Edit: User' });
	await self.locator('input[name=admin]').uncheck();
	await self.getByRole('button', { name: 'OK' }).click();
	await expect(page.locator('.x-message-box')).toContainText('at least one admin');
	await page.locator('.x-message-box').getByRole('button', { name: 'OK' }).click();
	await self.locator('.x-tool-close').click();
	await closeAdmin(page, false);
	expect(errors.filter((e) => !/409 PUT \/hub\/api\/users\//.test(e) && !/status of 409/.test(e))).toEqual([]);
});

test('settings, startup configuration, audit log and own password', async ({ page, browser }) => {
	const errors = watchErrors(page);
	await readyAs(page);
	let win = await openAdmin(page);
	await win.locator('.x-tab', { hasText: 'Settings' }).click();
	await expect(win).toContainText('Startup configuration');
	await expect(win.locator('.x-grid-row', { hasText: 'OpenID Connect' }).first()).toBeVisible();
	await win.locator('textarea[name=consentText]').fill('Hub use is logged.');
	await win.getByRole('button', { name: 'Save' }).click();
	await expect(page.locator('.x-toast')).toBeVisible();

	// the hub consent text is shown before the hub login
	const ctx = await browser.newContext();
	const other = await ctx.newPage();
	await other.goto('/');
	await expect(other.locator('.x-window').filter({ hasText: 'Hub use is logged.' })).toBeVisible();
	await ctx.close();
	await win.locator('textarea[name=consentText]').fill('');
	await win.getByRole('button', { name: 'Save' }).click();

	// the audit log lists the change; the filter narrows it
	await win.locator('.x-tab', { hasText: 'Audit log' }).click();
	await expect(row(win, 'consent text changed')).toBeVisible();
	await win.locator('input[placeholder="Search"]').fill('cluster_order');
	await expect(win.locator('.x-grid-row', { hasText: 'consent text' })).toHaveCount(0);
	await closeAdmin(page, false);

	// own hub password: change and back
	const change = async (from: string, to: string) => {
		await userMenu(page, 'Hub Password');
		const w = page.locator('.x-window').filter({ hasText: 'Change Hub Password' });
		await w.locator('input[name=current]').fill(from);
		await w.locator('input[name=password]').fill(to);
		await w.locator('input[name=confirm]').fill(to);
		await w.getByRole('button', { name: 'OK' }).click();
		await expect
			.poll(async () => ((await w.isVisible()) ? (await page.locator('.x-message-box').allInnerTexts()).join(' | ') || 'open' : 'closed'), {
				timeout: 15_000,
			})
			.toBe('closed');
	};
	// sign-ins checked from another browser context (a sign-in here would replace this page's session)
	const signIn = async (password: string) => {
		const c = await browser.newContext();
		const ok = (await c.request.post('/hub/api/login', { data: { username: ADMIN.username, password } })).ok();
		await c.close();
		return ok;
	};
	await change(ADMIN.password, 'temporary admin password');
	expect(await signIn('temporary admin password')).toBeTruthy();
	await change('temporary admin password', ADMIN.password);
	expect(await signIn(ADMIN.password)).toBeTruthy();
	expect(errors).toEqual([]);
});

test('source code link (AGPL) on the hub login and in About', async ({ page, browser }) => {
	const errors = watchErrors(page);
	const ctx = await browser.newContext();
	const visitor = await ctx.newPage();
	await visitor.goto('/');
	const link = visitor.locator('.mc-source-link a');
	await expect(link).toHaveAttribute('href', /^https:\/\/github\.com\//);
	await ctx.close();

	await readyAs(page);
	await userMenu(page, 'About');
	const about = page.locator('.x-window').filter({ hasText: 'About PVE MultiCluster' });
	await expect(about.locator('a', { hasText: 'Source code' })).toBeVisible();
	await expect(about.locator('a', { hasText: 'pve-manager' })).toHaveAttribute('href', '/mc/licenses/pve-manager');
	expect(errors).toEqual([]);
});
