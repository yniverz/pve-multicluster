// SPDX-License-Identifier: AGPL-3.0-or-later
import { expect, test, type Page } from '@playwright/test';
import {
	BACKGROUND,
	fallbacks,
	mockOutage,
	mockRequests,
	mockSeq,
	openTab,
	pveLogin,
	pveLoginWindow,
	readyAs,
	select,
	settle,
	tabs,
	treeIds,
	treeReady,
	watchErrors,
	watchRequests,
} from './helpers';

// Two datacenters side by side ("lab" and "remote": same node names and VMIDs). Every request
// goes to the cluster of the object it is about; logins, logouts and lost logins are per
// datacenter; a reload returns to the same object.


/** Makes sure a second datacenter is logged in (as root@pam), through its tree root. */
async function loginTo(page: Page, cluster: string) {
	const info = await page.request.get(`/hub/api/clusters/${cluster}/login-info`);
	if (!info.ok()) {
		await select(page, `${cluster}|root`);
		await expect(pveLoginWindow(page)).toContainText(cluster === 'remote' ? 'Remote' : 'Lab');
		await pveLogin(page);
	}
	await treeReady(page, cluster);
}

async function active(page: Page): Promise<string> {
	return page.evaluate(() => (window as any).MC.activeId);
}

function root(page: Page, name: string) {
	return page.locator('.x-tree-node-text', { hasText: `Datacenter (${name})` }).first();
}

test('second datacenter: every object type and tab, requests to its cluster only', async ({ page }) => {
	test.setTimeout(600_000);
	const errors = watchErrors(page);
	const reqs = watchRequests(page);
	await readyAs(page);
	await loginTo(page, 'remote');
	await select(page, 'remote|root');
	expect(await active(page)).toBe('remote');

	const labSeq = await mockSeq('lab');
	reqs.length = 0;
	const ids = { root: 'root', ...(await treeIds(page)) };
	expect(Object.keys(ids)).toEqual(expect.arrayContaining(['root', 'node', 'qemu', 'lxc', 'storage', 'pool']));
	let visited = 0;
	for (const [type, id] of Object.entries(ids)) {
		await select(page, `remote|${id}`);
		for (const tab of await tabs(page)) {
			await openTab(page, tab);
			visited++;
			expect(errors, `after ${type} ${id} tab ${tab}`).toEqual([]);
		}
	}
	console.log(`visited ${visited} tabs in the second datacenter`);

	// in the browser: everything to /c/remote/, lab only polls in the background
	expect(reqs.filter((r) => r.cluster === '')).toEqual([]);
	expect(reqs.filter((r) => r.cluster === 'lab' && !BACKGROUND.test(r.path))).toEqual([]);
	expect(reqs.filter((r) => r.cluster === 'remote').length).toBeGreaterThan(100);
	// at the clusters: the lab mock saw nothing but background polling
	const labGot = await mockRequests('lab', labSeq);
	expect(labGot.filter((e) => !BACKGROUND.test(e.path))).toEqual([]);
	expect(await fallbacks(page)).toEqual([]);
	expect(errors).toEqual([]);
});

test('windows and wizards use the datacenter they were opened in', async ({ page }) => {
	const errors = watchErrors(page);
	const reqs = watchRequests(page);
	await readyAs(page);
	await loginTo(page, 'remote');

	for (const [cluster, other] of [
		['lab', 'remote'],
		['remote', 'lab'],
	]) {
		await select(page, `${cluster}|qemu/100`);
		reqs.length = 0;
		await page.getByRole('button', { name: 'Create VM' }).click();
		const wizard = page.locator('.x-window').filter({ hasText: 'Create: Virtual Machine' });
		await expect(wizard).toBeVisible();
		await settle(page, 800);
		expect(await page.evaluate(() => (window as any).Ext.ComponentQuery.query('pveQemuCreateWizard')[0].mcCluster)).toBe(cluster);
		await page.keyboard.press('Escape');
		await expect(wizard).toBeHidden();
		expect(reqs.filter((r) => r.cluster === cluster).length).toBeGreaterThan(0);
		expect(reqs.filter((r) => r.cluster === other && !BACKGROUND.test(r.path))).toEqual([]);

		// an edit window of the VM (Options → Name)
		await openTab(page, 'options');
		reqs.length = 0;
		await page.locator('.x-grid-cell', { hasText: /^Name$/ }).first().dblclick();
		const edit = page.locator('.x-window').filter({ hasText: 'Edit: Name' });
		await expect(edit).toBeVisible();
		await settle(page, 300);
		await page.keyboard.press('Escape');
		await expect(edit).toBeHidden();
		expect(reqs.filter((r) => r.cluster === other && !BACKGROUND.test(r.path))).toEqual([]);
	}
	expect(await fallbacks(page)).toEqual([]);
	expect(errors).toEqual([]);
});

test('logout and a lost login concern one datacenter only', async ({ page }) => {
	// the lost login answers polling requests with 401 until the tree notices
	const errors = watchErrors(page, [/response: 401 GET \/c\/lab\/api2\/json\//, /status of 401/]);
	await readyAs(page);
	await loginTo(page, 'remote');
	await select(page, 'remote|qemu/100');

	// the hub loses the login of the datacenter in the background: its root says so, no window
	const csrf = (await (await page.request.get('/hub/api/session')).json()).data.csrf;
	const r = await page.request.delete('/hub/api/clusters/lab/credentials', { headers: { 'X-PVEMC-CSRF': csrf } });
	expect(r.ok()).toBeTruthy();
	await expect(root(page, 'Lab')).toContainText('not logged in', { timeout: 15_000 });
	await expect(pveLoginWindow(page)).toBeHidden();
	expect(await active(page)).toBe('remote');
	await expect(root(page, 'Remote')).not.toContainText('not logged in');
	expect(await page.evaluate(() => (window as any).Ext.getCmp('content').getLayout().getActiveItem().xtype)).toBe(
		'PVE.qemu.Config',
	);

	// Logout (user menu) logs out of the active datacenter
	await page.locator('#userinfo').click();
	await page.getByRole('menuitem', { name: 'Logout' }).click();
	await expect(pveLoginWindow(page)).toContainText('Remote');
	await expect(root(page, 'Remote')).toContainText('not logged in');
	expect((await page.request.get('/hub/api/clusters/remote/login-info')).status()).toBe(401);
	await pveLoginWindow(page).locator('.x-tool-close').click();
	await expect(pveLoginWindow(page)).toBeHidden();

	// selecting a datacenter that is not logged in opens its login window
	await select(page, 'lab|root');
	await expect(pveLoginWindow(page)).toContainText('Lab');
	await pveLogin(page);
	await treeReady(page, 'lab');
	expect(await active(page)).toBe('lab');
	expect(await fallbacks(page)).toEqual([]);
	expect(errors).toEqual([]);
});

test('a reload returns to the same object in the same datacenter', async ({ page }) => {
	const errors = watchErrors(page);
	await readyAs(page);
	await loginTo(page, 'remote');
	await select(page, 'remote|lxc/200');
	await page.reload();
	await treeReady(page, 'remote');
	await expect
		.poll(() =>
			page.evaluate(() => {
				const tree = (window as any).Ext.ComponentQuery.query('pveResourceTree')[0];
				return tree.getSelection()[0]?.getId();
			}),
		)
		.toBe('remote|lxc/200');
	expect(await active(page)).toBe('remote');
	expect(await page.evaluate(() => (window as any).Ext.getCmp('content').getLayout().getActiveItem().xtype)).toBe('pveLXCConfig');
	expect(await fallbacks(page)).toEqual([]);
	expect(errors).toEqual([]);
});

test('an unreachable datacenter shows on its root, pauses and recovers', async ({ page }) => {
	test.setTimeout(90_000);
	// the requests in flight when the nodes go away fail with 502
	const errors = watchErrors(page, [/response: 502 GET \/c\/remote\/api2\/json\//, /status of 502/]);
	const reqs = watchRequests(page);
	await readyAs(page);
	await loginTo(page, 'remote');
	await select(page, 'lab|root');
	try {
		await mockOutage('remote', true);
		await expect(root(page, 'Remote')).toContainText('not reachable', { timeout: 15_000 });
		// a background datacenter's trouble shows on its root, never as a dialog
		await expect(page.locator('.x-window').filter({ hasText: 'Error' })).toHaveCount(0);
		// its polling pauses
		await settle(page, 500);
		const before = reqs.filter((r) => r.cluster === 'remote').length;
		await page.waitForTimeout(5_000);
		expect(reqs.filter((r) => r.cluster === 'remote').length).toBe(before);
	} finally {
		await mockOutage('remote', false);
	}
	// the hub is probed and the root recovers (the login is still valid)
	await expect(root(page, 'Remote')).not.toContainText('not reachable', { timeout: 25_000 });
	await treeReady(page, 'remote');
	expect(await active(page)).toBe('lab');
	expect(await fallbacks(page)).toEqual([]);
	expect(errors).toEqual([]);
});

test('add dialogs of the second datacenter load from it', async ({ page }) => {
	test.setTimeout(120_000);
	const errors = watchErrors(page);
	const reqs = watchRequests(page);
	await readyAs(page);
	await loginTo(page, 'remote');

	// [tree node, tab, button, menu item or '', window title]
	const dialogs: [string, string, string, string, RegExp][] = [
		['qemu/100', 'hardware', 'Add', 'Hard Disk', /Add: Hard Disk/],
		['qemu/100', 'hardware', 'Add', 'Network Device', /Add: Network Device/],
		['lxc/200', 'resources', 'Add', 'Mount Point', /Create: Mount Point/],
		['root', 'users', 'Add', '', /Add: User/],
		['root', 'backup', 'Add', '', /Create: Backup Job/],
		['root', 'ha', 'Add', '', /Add: Resource/],
		['root', 'firewall', 'Add', '', /Add: Rule/],
		['node/pve1', 'firewall', 'Add', '', /Add: Rule/],
	];
	for (const [id, tab, button, item, title] of dialogs) {
		await select(page, `remote|${id}`);
		await openTab(page, tab);
		reqs.length = 0;
		const content = page.locator('#content');
		await content.getByRole('button', { name: button, exact: true }).locator('visible=true').first().click();
		if (item) {
			await page.locator('.x-menu-item-text').locator('visible=true').getByText(item, { exact: true }).click();
		}
		const win = page.locator('.x-window').filter({ hasText: title });
		await expect(win, `${id} ${tab}`).toBeVisible();
		await settle(page, 500);
		expect(await page.evaluate(() => (window as any).MC.modal.at(-1)?.mcCluster), `${id} ${tab}`).toBe('remote');
		await win.locator('.x-tool-close').click();
		await expect(win).toBeHidden();
		expect(reqs.filter((r) => r.cluster === 'lab' && !BACKGROUND.test(r.path)), `${id} ${tab}`).toEqual([]);
	}
	expect(await fallbacks(page)).toEqual([]);
	expect(errors).toEqual([]);
});

test('a lost login while a dialog is open: log in again, the dialog keeps working', async ({ page }) => {
	// polling requests answered with 401 until the login window opens
	const errors = watchErrors(page, [/response: 401 GET \/c\/lab\/api2\/json\//, /status of 401/]);
	const reqs = watchRequests(page);
	await readyAs(page);
	await loginTo(page, 'remote');
	await select(page, 'lab|qemu/100');
	await page.getByRole('button', { name: 'Create VM' }).click();
	const wizard = page.locator('.x-window').filter({ hasText: 'Create: Virtual Machine' });
	await expect(wizard).toBeVisible();

	const csrf = (await (await page.request.get('/hub/api/session')).json()).data.csrf;
	expect((await page.request.delete('/hub/api/clusters/lab/credentials', { headers: { 'X-PVEMC-CSRF': csrf } })).ok()).toBeTruthy();
	await expect(pveLoginWindow(page)).toContainText('Lab', { timeout: 15_000 });
	await pveLogin(page);
	await expect(wizard).toBeVisible();

	// the wizard's node list loads from lab again
	reqs.length = 0;
	await page.evaluate(() => {
		const w = (window as any).Ext.ComponentQuery.query('pveQemuCreateWizard')[0];
		w.down('pveNodeSelector').getStore().load();
	});
	await expect.poll(() => reqs.filter((r) => r.cluster === 'lab' && r.path.endsWith('/nodes')).length).toBeGreaterThan(0);
	expect(reqs.filter((r) => r.cluster === 'remote' && !BACKGROUND.test(r.path))).toEqual([]);
	await wizard.locator('.x-tool-close').click();
	expect(await fallbacks(page)).toEqual([]);
	expect(errors).toEqual([]);
});
