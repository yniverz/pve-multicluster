// SPDX-License-Identifier: AGPL-3.0-or-later
import { expect, test, type Page } from '@playwright/test';
import { BACKGROUND, fallbacks, settle, treeReady, watchErrors, watchRequests } from '../tests/helpers';

// REAL_CLUSTER: the hub's ID of the real cluster; other datacenters of the hub may only poll
// in the background while it is walked
const cluster = process.env.REAL_CLUSTER ?? '';
const collect = process.env.REAL_COLLECT === '1';
const collected: string[] = [];

async function select(page: Page, id: string) {
	await page.evaluate((nodeId) => {
		(window as any).Ext.ComponentQuery.query('pveResourceTree')[0].selectById(nodeId);
	}, id);
	await settle(page, 800);
}

test('every object type and tab of a real cluster renders (read-only)', async ({ page }) => {
	expect(cluster, 'REAL_CLUSTER').not.toBe('');
	const errors = watchErrors(page, [/webgl/i]);
	const reqs = watchRequests(page);
	const r = await page.request.post('/hub/api/login', { data: { username: process.env.REAL_HUB_USER, password: process.env.REAL_HUB_PASS } });
	expect(r.ok()).toBeTruthy();
	await page.goto('/');
	await treeReady(page, cluster);
	await select(page, `${cluster}|root`);
	await page.waitForFunction(() => (window as any).PVE?.data?.ResourceStore?.getCount() > 0);
	const ids: Record<string, string> = await page.evaluate(() => {
		const out: Record<string, string> = { root: 'root' };
		(window as any).PVE.data.ResourceStore.each((r: any) => {
			const t = r.data.type === 'qemu' && r.data.template ? 'template' : r.data.type;
			const key = t === 'network' ? `network-${r.data['network-type']}` : t;
			if (!out[key]) out[key] = r.data.id;
		});
		return out;
	});
	// name the step that starts a console session (termproxy / vncproxy / vncshell)
	let step = 'start';
	const consoles: string[] = [];
	page.on('request', (rq) => {
		if (/\/(termproxy|vncproxy|vncshell|spiceproxy)$/.test(new URL(rq.url()).pathname)) consoles.push(`${step}: ${rq.method()} ${new URL(rq.url()).pathname}`);
	});
	let visited = 0;
	for (const [type, id] of Object.entries(ids)) {
		step = `select ${type} ${id}`;
		await select(page, `${cluster}|${id}`);
		const tabs: string[] = await page.evaluate(() => Object.keys((window as any).Ext.getCmp('content').getLayout().getActiveItem().savedItems ?? {}));
		for (const tab of tabs) {
			// consoles open sessions on the cluster; the shell can run commands: not in a read-only walk
			if (/console|jsconsole|consolejs/.test(tab)) continue;
			step = `${type} ${id} tab ${tab}`;
			await page.evaluate((cardId) => (window as any).Ext.getCmp('content').getLayout().getActiveItem().selectById(cardId), tab);
			await settle(page, 800);
			visited++;
			if (collect) {
				// REAL_COLLECT=1: list every tab with errors (version spread) instead of stopping
				if (errors.length) collected.push(`${type} ${id} tab ${tab}: ${errors.splice(0).join(' / ')}`);
			} else {
				expect(errors, `after ${type} ${id} tab ${tab}`).toEqual([]);
			}
		}
	}
	console.log(`visited ${visited} tabs`);
	if (collect) {
		console.log(collected.length ? `tabs with errors:\n${collected.join('\n')}` : 'no tab with errors');
		expect(collected).toEqual([]);
	}
	expect(consoles, 'console sessions started by a read-only walk').toEqual([]);
	expect(reqs.filter((x) => x.cluster !== cluster && !BACKGROUND.test(x.path))).toEqual([]);
	expect(reqs.filter((x) => x.method !== 'GET' && x.method !== 'WS')).toEqual([]);
	expect(await fallbacks(page)).toEqual([]);
});
