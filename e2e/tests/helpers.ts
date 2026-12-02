// SPDX-License-Identifier: AGPL-3.0-or-later
import { expect, type Page, type Request } from '@playwright/test';

export const ADMIN = { username: 'admin', password: 'e2e admin password' };

// The mock clusters (cmd/pve-mock); test users root@pam/mockpass, alice@pve/alicepass (TOTP 123456).
export const CLUSTERS = [{ id: 'lab', name: 'Lab', url: 'https://127.0.0.1:18106' }];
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

/** Waits until the resource tree shows the datacenter roots with their cluster names. */
export async function treeReady(page: Page, name = 'lab') {
	await expect(page.locator('.x-tree-node-text', { hasText: `Datacenter (${name})` }).first()).toBeVisible();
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
