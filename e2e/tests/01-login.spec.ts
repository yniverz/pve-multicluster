// SPDX-License-Identifier: AGPL-3.0-or-later
import { expect, test } from '@playwright/test';
import { ADMIN, MOCK, pveLogin, pveLoginWindow, treeReady, watchErrors, watchRequests } from './helpers';

test('hub sign-in, then the stock PVE login of the datacenter', async ({ page }) => {
	// the browser logs the refused hub login (401) of the wrong password
	const errors = watchErrors(page, [/status of 401 \(Unauthorized\)/, /^response: 401 POST \/hub\/api\/login$/]);
	const reqs = watchRequests(page);
	await page.goto('/');
	const hub = page.locator('.x-window').filter({ hasText: 'PVE MultiCluster Login' });
	await expect(hub).toBeVisible();
	await expect(hub.getByLabel('Realm')).toHaveCount(0); // the hub's own window, not the PVE one
	await hub.locator('input[name=username]').fill(ADMIN.username);
	await hub.locator('input[name=password]').fill('wrong password');
	await hub.getByRole('button', { name: 'Login' }).click();
	await expect(page.locator('.x-message-box')).toContainText('Login failed');
	await page.locator('.x-message-box').getByRole('button', { name: 'OK' }).click();
	await hub.locator('input[name=password]').fill(ADMIN.password);
	await hub.getByRole('button', { name: 'Login' }).click();

	// the stock login window of the datacenter, with its realms loaded through the hub
	const pve = pveLoginWindow(page);
	await expect(pve).toContainText('Lab');
	await expect(pve.getByLabel('Realm')).toBeVisible();
	await pveLogin(page);
	await treeReady(page);
	await expect(page.locator('#userinfo')).toContainText('root@pam');
	await expect(page.locator('.mc-product')).toHaveText('PVE MultiCluster');
	await expect(page.locator('#versioninfo')).toHaveText(/^PVE 9\.\d+\.\d+/);
	await expect(page.locator('img[src*="proxmox_logo"]')).toHaveCount(0);

	expect(reqs.filter((r) => r.cluster === '')).toEqual([]);
	expect(reqs.length).toBeGreaterThan(5);
	expect(errors).toEqual([]);
});

test('logout of the datacenter, TFA login, sign out of the hub', async ({ page }) => {
	const errors = watchErrors(page);
	await page.request.post('/hub/api/login', { data: ADMIN });
	await page.goto('/');
	const pve = pveLoginWindow(page);
	if (await pve.isVisible()) {
		await pveLogin(page);
	}
	await treeReady(page);

	// "Logout" logs out of this datacenter only
	await page.locator('#userinfo').click();
	await page.getByRole('menuitem', { name: 'Logout' }).click();
	await expect(pve).toBeVisible();
	const creds = await (await page.request.get('/hub/api/clusters')).json();
	expect(creds.data[0].credential.mode).toBeNull();

	// second factor in the stock TFA window
	await pve.locator('input[name=username]').fill(MOCK.alice.user);
	await pve.locator('input[name=password]').fill(MOCK.alice.pass);
	await pve.getByRole('button', { name: 'Login' }).click();
	const tfa = page.locator('.x-window').filter({ hasText: 'Second login factor required' });
	await expect(tfa).toBeVisible();
	await tfa.locator('input').filter({ visible: true }).first().fill(MOCK.alice.totp);
	await tfa.getByRole('button', { name: 'Confirm Second Factor' }).click();
	await treeReady(page);
	await expect(page.locator('#userinfo')).toContainText('alice@pve');

	// sign out of the hub: back to the hub's login window, no automatic sign-in
	await page.locator('#userinfo').click();
	await page.getByRole('menuitem', { name: 'Sign out of hub' }).click();
	const hub = page.locator('.x-window').filter({ hasText: 'PVE MultiCluster Login' });
	await expect(hub).toBeVisible();
	await expect(hub.getByLabel('Realm')).toHaveCount(0);
	expect((await (await page.request.get('/hub/api/session')).json()).data).toBeNull();
	expect(errors).toEqual([]);
});
