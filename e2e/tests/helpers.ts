// SPDX-License-Identifier: AGPL-3.0-or-later
import { expect, request, type Page, type Request } from '@playwright/test';

export const ADMIN = { username: 'admin', password: 'e2e admin password' };

// The mock clusters (cmd/pve-mock); test users root@pam/mockpass, alice@pve/alicepass (TOTP 123456).
// Two datacenters of the same scenario (same node names and VMIDs); "lab" sorts first and is the
// active one when nothing else is selected.
export const CLUSTERS = [
	{ id: 'lab', name: 'Lab', url: 'https://127.0.0.1:18106' },
	{ id: 'remote', name: 'Remote', url: 'https://127.0.0.1:18107' },
];
export const MOCK = {
	root: { user: 'root@pam', pass: 'mockpass' },
	alice: { user: 'alice@pve', pass: 'alicepass', totp: '123456' },
};

/** Collects console errors, uncaught exceptions and failed requests; assert it is empty at the end. */
export function watchErrors(page: Page, allow: RegExp[] = []): string[] {
	const errors: string[] = [];
	const ok = (s: string) => allow.some((re) => re.test(s));
	page.on('pageerror', (e) => !ok(e.message) && errors.push(`pageerror: ${e.message}\n${e.stack ?? ''}`));
	page.on('console', (m) => m.type() === 'error' && !ok(m.text()) && errors.push(`console: ${m.text()}`));
	// name the URL of a failed request (the console message has none)
	page.on('response', (r) => {
		if (r.status() >= 400) {
			const line = `response: ${r.status()} ${r.request().method()} ${new URL(r.url()).pathname}`;
			if (!ok(line)) errors.push(line);
		}
	});
	return errors;
}

/** Records every request to the PVE API; each must go through /c/<cluster>/ (hard rule 7). */
export function watchRequests(page: Page): { cluster: string; method: string; path: string }[] {
	const seen: { cluster: string; method: string; path: string }[] = [];
	page.on('request', (r: Request) => {
		const u = new URL(r.url());
		const m = /^\/c\/([a-z0-9-]+)\/(api2\/.*|\?.*|)$/.exec(u.pathname);
		if (m) {
			seen.push({ cluster: m[1], method: r.method(), path: u.pathname });
		} else if (u.pathname.startsWith('/api2/')) {
			seen.push({ cluster: '', method: r.method(), path: u.pathname });
		}
	});
	// WebSockets (consoles) are no request events
	page.on('websocket', (ws) => {
		const u = new URL(ws.url());
		const m = /^\/c\/([a-z0-9-]+)\/api2\//.exec(u.pathname);
		seen.push({ cluster: m ? m[1] : '', method: 'WS', path: u.pathname });
	});
	return seen;
}

/** Signs in to the hub through its API (the page's cookie jar), then opens the UI. */
export async function hubSignIn(page: Page) {
	const r = await page.request.post('/hub/api/login', { data: ADMIN });
	expect(r.ok()).toBeTruthy();
	await page.goto('/');
}

/** The stock PVE login window of a datacenter. */
export function pveLoginWindow(page: Page) {
	return page.locator('.x-window').filter({ hasText: 'PVE Multicluster Login' });
}

/** Logs in to a datacenter in the stock login window. */
export async function pveLogin(page: Page, user = MOCK.root.user, pass = MOCK.root.pass) {
	const win = pveLoginWindow(page);
	await expect(win).toBeVisible();
	// the stock realm picker remembers the last realm (maybe an OpenID one without a password)
	await expect
		.poll(() =>
			page.evaluate((realm) => {
				const box = (window as any).Ext.ComponentQuery.query('pmxRealmComboBox')[0];
				if (!box || !box.getStore().getById(realm)) return false;
				box.setValue(realm);
				return true;
			}, user.split('@')[1]),
		)
		.toBeTruthy();
	await win.locator('input[name=username]').fill(user);
	await win.locator('input[name=password]').fill(pass);
	await win.getByRole('button', { name: 'Login' }).click();
	await expect(win).toBeHidden();
}

/** Waits until the resource tree shows the datacenter's root, logged in (hub name of the cluster). */
export async function treeReady(page: Page, cluster = 'lab') {
	const name = CLUSTERS.find((c) => c.id === cluster)?.name ?? cluster;
	const root = page.locator('.x-tree-node-text', { hasText: `Datacenter (${name})` }).first();
	await expect(root).toBeVisible();
	await expect(root).not.toContainText('not logged in');
}

/** Requests a datacenter makes in the background whichever datacenter is shown: resource, task
 *  and log polling, and what follows its login data renewal (version, cluster options, realms). */
export const BACKGROUND = /\/api2\/(json|extjs)\/(cluster\/(resources|tasks|log|options)|nodes\/[^/]+\/version|access\/domains)$/;

/** The requests a mock cluster received (its request log), optionally after a sequence number. */
export async function mockRequests(cluster: string, since = 0): Promise<{ seq: number; method: string; path: string }[]> {
	const url = CLUSTERS.find((c) => c.id === cluster)!.url;
	const api = await request.newContext({ ignoreHTTPSErrors: true });
	const r = await api.get(`${url}/mock/requests?since=${since}`);
	const out = (await r.json()).data;
	await api.dispose();
	return out;
}

/** Simulates a node outage of a mock cluster (API connections dropped without an answer). */
export async function mockOutage(cluster: string, on: boolean) {
	const url = CLUSTERS.find((c) => c.id === cluster)!.url;
	const api = await request.newContext({ ignoreHTTPSErrors: true });
	const r = await api.post(`${url}/mock/outage?on=${on ? 1 : 0}`);
	expect(r.status()).toBe(204);
	await api.dispose();
}

/** The newest sequence number of a mock's request log. */
export async function mockSeq(cluster: string): Promise<number> {
	const url = CLUSTERS.find((c) => c.id === cluster)!.url;
	const api = await request.newContext({ ignoreHTTPSErrors: true });
	const seq = (await (await api.get(`${url}/mock/requests?since=999999999`)).json()).seq;
	await api.dispose();
	return seq;
}

/** Requests and components that went to the active datacenter only for want of a better
 *  attribution (rule 5 of the plan); every test requires none. */
export async function fallbacks(page: Page): Promise<unknown[]> {
	return page.evaluate(() => (window as any).MC.fallbacks);
}

/** Selects a tree node by its ID ("<cluster>|<id>", or a stock ID in the active datacenter). */
export async function select(page: Page, id: string) {
	await page.evaluate((nodeId) => {
		const tree = (window as any).Ext.ComponentQuery.query('pveResourceTree')[0];
		if (!tree.selectById(nodeId)) throw new Error(`no tree node ${nodeId}`);
	}, id);
	await settle(page, 300);
}

/** The tabs of the content panel. */
export async function tabs(page: Page): Promise<string[]> {
	return page.evaluate(() => {
		const Ext = (window as any).Ext;
		const panel = Ext.getCmp('content').getLayout().getActiveItem();
		return panel ? Object.keys(panel.savedItems) : [];
	});
}

export async function openTab(page: Page, id: string) {
	await page.evaluate((cardId) => {
		const Ext = (window as any).Ext;
		const panel = Ext.getCmp('content').getLayout().getActiveItem();
		panel.selectById(cardId);
	}, id);
	await settle(page, 300);
}

/** One ID per object type (the first of each) from the active datacenter's resource store. */
export async function treeIds(page: Page): Promise<Record<string, string>> {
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

/** Lets pending requests settle (Ext stores load in the background). */
export async function settle(page: Page, ms = 400) {
	await page.waitForLoadState('networkidle').catch(() => {});
	await page.waitForTimeout(ms);
}

/**
 * Signs in to the hub and makes sure the datacenter is logged in as `user` (another test may have
 * left a different PVE login behind: logins belong to the hub user, not the browser).
 */
export async function readyAs(page: Page, user = MOCK.root.user, pass = MOCK.root.pass, cluster = 'lab') {
	const r = await page.request.post('/hub/api/login', { data: ADMIN });
	expect(r.ok()).toBeTruthy();
	const csrf = (await (await page.request.get('/hub/api/session')).json()).data.csrf;
	const info = await page.request.get(`/hub/api/clusters/${cluster}/login-info`);
	if (info.ok() && (await info.json()).data.username !== user) {
		await page.request.delete(`/hub/api/clusters/${cluster}/credentials`, { headers: { 'X-PVEMC-CSRF': csrf } });
	}
	await page.goto('/');
	if (!info.ok() || (await info.json()).data.username !== user) {
		await pveLogin(page, user, pass);
	}
	await treeReady(page, cluster);
}
