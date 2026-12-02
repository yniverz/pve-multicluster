// SPDX-License-Identifier: AGPL-3.0-or-later
import { expect, test, type Page } from '@playwright/test';
import { BACKGROUND, fallbacks, pveLogin, pveLoginWindow, readyAs, select, settle, treeReady, watchErrors, watchRequests } from './helpers';

// The parts that show every datacenter at once (Phase 3): the merged task list and cluster log
// with a Datacenter column, the header search across datacenters, and the user menu of the
// active datacenter.


async function loginTo(page: Page, cluster: string) {
	const info = await page.request.get(`/hub/api/clusters/${cluster}/login-info`);
	if (!info.ok()) {
		await select(page, `${cluster}|root`);
		await expect(pveLoginWindow(page)).toBeVisible();
		await pveLogin(page);
	}
	await treeReady(page, cluster);
}

/** The datacenters of the rows of a bottom panel grid (xtype), once both have entries. */
async function gridClusters(page: Page, xtype: string): Promise<string[]> {
	let clusters: string[] = [];
	await expect
		.poll(async () => {
			clusters = await page.evaluate((x) => {
				const s = (window as any).Ext.ComponentQuery.query(x)[0].getStore();
				return [...new Set(s.getRange().map((r: any) => r.data.mcCluster))].sort() as string[];
			}, xtype);
			return clusters.length;
		})
		.toBe(2);
	return clusters;
}

test('tasks and cluster log of all datacenters, a task opens in its datacenter', async ({ page }) => {
	const errors = watchErrors(page);
	const reqs = watchRequests(page);
	await readyAs(page);
	await loginTo(page, 'remote');
	await select(page, 'lab|root');

	expect(await gridClusters(page, 'pveClusterTasks')).toEqual(['lab', 'remote']);
	const tasks = page.locator('.x-grid').filter({ has: page.locator('.x-column-header', { hasText: 'Datacenter' }) }).first();
	await expect(tasks.locator('.x-grid-cell', { hasText: /^Remote$/ }).first()).toBeVisible();

	// a task of the other datacenter opens there
	reqs.length = 0;
	const upid = await page.evaluate(() => {
		const g = (window as any).Ext.ComponentQuery.query('pveClusterTasks')[0];
		const rec = g.getStore().getRange().find((r: any) => r.data.mcCluster === 'remote' && r.data.endtime);
		g.getSelectionModel().select(rec);
		g.fireEvent('itemdblclick', g, rec);
		return rec.data.upid;
	});
	const viewer = page.locator('.x-window').filter({ hasText: 'Task viewer' });
	await expect(viewer).toBeVisible();
	await settle(page, 500);
	expect(await page.evaluate(() => (window as any).Ext.ComponentQuery.query('proxmoxTaskViewer')[0].mcCluster)).toBe('remote');
	const taskReqs = reqs.filter((r) => r.path.includes(encodeURIComponent(upid)) || r.path.includes(upid));
	expect(taskReqs.length).toBeGreaterThan(0);
	expect(taskReqs.every((r) => r.cluster === 'remote')).toBeTruthy();
	await viewer.locator('.x-tool-close').click();

	// cluster log
	await page.locator('.x-tab', { hasText: 'Cluster log' }).click();
	expect(await gridClusters(page, 'pveClusterLog')).toEqual(['lab', 'remote']);
	await page.locator('.x-tab', { hasText: 'Tasks' }).click();

	// the shutdown window's lookup of running tasks gets its own datacenter's list
	const lookups = await page.evaluate(() => {
		const MC = (window as any).MC;
		return ['lab', 'remote'].map((id) => MC.withCluster(id, () => (window as any).Ext.getStore('pve-cluster-tasks') === MC.tasks.mcSource(id)));
	});
	expect(lookups).toEqual([true, true]);

	expect(reqs.filter((r) => r.cluster === 'lab' && !BACKGROUND.test(r.path))).toEqual([]);
	expect(await fallbacks(page)).toEqual([]);
	expect(errors).toEqual([]);
});

test('header search finds objects in every datacenter and selects them there', async ({ page }) => {
	const errors = watchErrors(page);
	await readyAs(page);
	await loginTo(page, 'remote');
	await select(page, 'lab|root');

	const search = page.locator('input[placeholder="Search"]').first();
	await search.click();
	await search.fill('100');
	const results = page.locator('.x-grid.x-layer').filter({ has: page.locator('.x-column-header', { hasText: 'Datacenter' }) });
	await expect(results.locator('.x-grid-row', { hasText: 'Remote' }).first()).toBeVisible();
	await expect(results.locator('.x-grid-row', { hasText: 'Lab' }).first()).toBeVisible();

	// pick the other datacenter's VM 100
	await results.locator('.x-grid-row', { hasText: 'Remote' }).filter({ hasText: '100' }).first().click();
	await expect
		.poll(() =>
			page.evaluate(() => (window as any).Ext.ComponentQuery.query('pveResourceTree')[0].getSelection()[0]?.getId()),
		)
		.toBe('remote|qemu/100');
	expect(await page.evaluate(() => (window as any).MC.activeId)).toBe('remote');

	// Enter picks the selected result in its datacenter too
	await search.click();
	await search.fill('100');
	await expect(results.locator('.x-grid-row', { hasText: 'Lab' }).first()).toBeVisible();
	await page.evaluate(() => {
		const f = (window as any).Ext.ComponentQuery.query('pveGlobalSearchField')[0];
		const rec = f.grid.getStore().getRange().find((r: any) => r.data.mcCluster === 'lab');
		f.grid.getSelectionModel().select(rec);
	});
	await search.press('Enter');
	await expect
		.poll(() =>
			page.evaluate(() => (window as any).Ext.ComponentQuery.query('pveResourceTree')[0].getSelection()[0]?.getId()),
		)
		.toBe('lab|qemu/100');

	expect(await fallbacks(page)).toEqual([]);
	expect(errors).toEqual([]);
});

test('logging out of a datacenter removes its tasks; the user menu follows the active one', async ({ page }) => {
	const errors = watchErrors(page);
	const reqs = watchRequests(page);
	await readyAs(page);
	await loginTo(page, 'remote');
	await select(page, 'remote|root');
	expect(await gridClusters(page, 'pveClusterTasks')).toEqual(['lab', 'remote']);
	await expect(page.locator('#userinfo')).toContainText('root@pam');

	await page.locator('#userinfo').click();
	await page.getByRole('menuitem', { name: 'Logout' }).click();
	await expect(pveLoginWindow(page)).toContainText('Remote');
	await pveLoginWindow(page).locator('.x-tool-close').click();
	await expect
		.poll(() =>
			page.evaluate(() => {
				const s = (window as any).Ext.ComponentQuery.query('pveClusterTasks')[0].getStore();
				return [...new Set(s.getRange().map((r: any) => r.data.mcCluster))];
			}),
		)
		.toEqual(['lab']);
	// the header shows the user of the active datacenter: none while it is logged out
	await expect(page.locator('#userinfo')).not.toContainText('root@pam');
	await select(page, 'lab|root');
	await expect(page.locator('#userinfo')).toContainText('root@pam');

	// logging in again shows that datacenter's subscription state (stock checks it after a login)
	reqs.length = 0;
	await select(page, 'remote|root');
	await pveLogin(page);
	await treeReady(page, 'remote');
	await expect
		.poll(() => reqs.filter((r) => r.path.endsWith('/nodes/localhost/subscription')).map((r) => r.cluster))
		.toEqual(['remote']);

	expect(await fallbacks(page)).toEqual([]);
	expect(errors).toEqual([]);
});
