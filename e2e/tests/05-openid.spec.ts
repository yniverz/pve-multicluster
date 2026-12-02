// SPDX-License-Identifier: AGPL-3.0-or-later
import { expect, test } from '@playwright/test';
import { pveLoginWindow, readyAs, treeReady, watchErrors } from './helpers';

// The mock plays the OpenID provider on its own (self-signed) address.
test.use({ ignoreHTTPSErrors: true });

test('OpenID realm login through the stock login window', async ({ page }) => {
	await readyAs(page);
	const csrf = (await (await page.request.get('/hub/api/session')).json()).data.csrf;
	const h = { 'X-PVEMC-CSRF': csrf };
	// an OpenID realm with auto-created users, through the proxied API as root
	let r = await page.request.post('/c/lab/api2/json/access/domains', {
		headers: h,
		form: { realm: 'e2esso', type: 'openid', 'issuer-url': 'https://127.0.0.1:18106/mock-openid', 'client-id': 'pve', autocreate: '1' },
	});
	expect(r.status(), await r.text()).toBe(200);
	try {
		const errors = watchErrors(page);
		await page.locator('#userinfo').click();
		await page.getByRole('menuitem', { name: 'Logout' }).click();
		const win = pveLoginWindow(page);
		await expect(win).toBeVisible();
		await win.getByRole('combobox', { name: 'Realm:' }).click();
		await page.getByRole('option', { name: /e2esso/ }).click();
		await win.getByRole('button', { name: 'Login (OpenID redirect)' }).click();
		// at the provider (the mock), then back through the hub's callback
		await expect(page).toHaveURL(/\/mock-openid\/authorize/);
		await page.getByRole('link', { name: 'Sign in as newuser' }).click();
		await expect(page).toHaveURL(/^http:\/\/localhost:18180\/(#.*)?$/);
		await treeReady(page);
		await expect(page.locator('#userinfo')).toContainText('newuser@e2esso');
		expect(errors).toEqual([]);
	} finally {
		await readyAs(page);
		h['X-PVEMC-CSRF'] = (await (await page.request.get('/hub/api/session')).json()).data.csrf;
		r = await page.request.delete('/c/lab/api2/json/access/domains/e2esso', { headers: h });
		expect(r.status()).toBe(200);
		await page.request.delete('/c/lab/api2/json/access/users/newuser@e2esso', { headers: h });
	}
});
