// SPDX-License-Identifier: AGPL-3.0-or-later
import { expect, test, type Page } from '@playwright/test';
import { hubSignIn, pveLogin, pveLoginWindow, settle, treeReady, watchErrors, watchRequests } from './helpers';

// Every tree object type and every tab of its content panel renders, with every request going
// through the hub to the datacenter, and a clean console.

async function select(page: Page, id: string) {
	await page.evaluate((nodeId) => {
		const tree = (window as any).Ext.ComponentQuery.query('pveResourceTree')[0];
		if (!tree.selectById(nodeId)) throw new Error(`no tree node ${nodeId}`);
	}, id);
	await settle(page, 300);
}

async function tabs(page: Page): Promise<string[]> {
	return page.evaluate(() => {
		const Ext = (window as any).Ext;
		const panel = Ext.ComponentQuery.query('#content pvePanelConfig')[0] ?? Ext.ComponentQuery.query('#content panel[savedItems]')[0];
		return panel ? Object.keys(panel.savedItems) : [];
	});
}

async function openTab(page: Page, id: string) {
	await page.evaluate((cardId) => {
		const Ext = (window as any).Ext;
		const panel = Ext.ComponentQuery.query('#content panel[savedItems]')[0];
		panel.selectById(cardId);
	}, id);
	await settle(page, 300);
}

async function treeIds(page: Page): Promise<Record<string, string>> {
	// one ID per object type (the first of each), from the resource store
	return page.evaluate(() => {
		const out: Record<string, string> = {};
		(window as any).PVE.data.ResourceStore.each((r: any) => {
			const t = r.data.type === 'qemu' && r.data.template ? 'template' : r.data.type;
			const key = t === 'network' ? `network-${r.data['network-type']}` : t;
			if (!out[key]) out[key] = r.data.id;
		});
		return out;
	});
}

test('every object type and tab renders', async ({ page }) => {
	test.setTimeout(600_000);
	const errors = watchErrors(page);
	const reqs = watchRequests(page);
	await hubSignIn(page);
	if (await pveLoginWindow(page).isVisible()) {
		await pveLogin(page);
	}
	await treeReady(page);
	const ids = { root: 'root', ...(await treeIds(page)) };
	expect(Object.keys(ids)).toEqual(expect.arrayContaining(['root', 'node', 'qemu', 'lxc', 'storage', 'pool']));
	const visited: string[] = [];
	for (const [type, id] of Object.entries(ids)) {
		await select(page, id);
		for (const tab of await tabs(page)) {
			await openTab(page, tab);
			visited.push(`${type}:${tab}`);
			expect(errors, `after ${type} ${id} tab ${tab}`).toEqual([]);
		}
	}
	console.log(`visited ${visited.length} tabs`);
	expect(reqs.filter((r) => r.cluster === '')).toEqual([]);
	expect(reqs.every((r) => r.cluster === 'lab')).toBeTruthy();
	expect(errors).toEqual([]);
});
