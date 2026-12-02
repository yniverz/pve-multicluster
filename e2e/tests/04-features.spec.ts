// SPDX-License-Identifier: AGPL-3.0-or-later
import { expect, test, type Page } from '@playwright/test';
import { readyAs, settle, watchErrors, watchRequests } from './helpers';

async function select(page: Page, id: string, tab?: string) {
	await page.evaluate((nodeId) => {
		(window as any).Ext.ComponentQuery.query('pveResourceTree')[0].selectById(nodeId);
	}, id);
	await settle(page, 300);
	if (tab) {
		await page.evaluate((cardId) => {
			(window as any).Ext.getCmp('content').getLayout().getActiveItem().selectById(cardId);
		}, tab);
		await settle(page, 300);
	}
}

test('ISO upload streams through the hub (raw XMLHttpRequest)', async ({ page }) => {
	const errors = watchErrors(page);
	const reqs = watchRequests(page);
	await readyAs(page);
	await select(page, 'storage/pve1/local', 'contentIso');
	await page.locator('#content').getByRole('button', { name: /Upload$/ }).click();
	const win = page.locator('.x-window').filter({ hasText: 'Upload' }).last();
	await expect(win).toBeVisible();
	await win.locator('input[type=file]').setInputFiles({ name: 'e2e-upload.iso', mimeType: 'application/octet-stream', buffer: Buffer.alloc(256 * 1024, 7) });
	await win.getByRole('button', { name: 'Upload', exact: true }).click();
	const task = page.locator('.x-window').filter({ hasText: 'Task viewer' });
	await expect(task).toBeVisible({ timeout: 20_000 });
	await expect(task).toContainText(/TASK OK|OK/, { timeout: 20_000 });
	await task.locator('.x-tool-close').click();
	expect(reqs.some((r) => r.method === 'POST' && r.path === '/c/lab/api2/json/nodes/pve1/storage/local/upload')).toBeTruthy();
	// the file is listed
	await settle(page, 500);
	await expect(page.locator('#content')).toContainText('e2e-upload.iso');
	expect(reqs.filter((r) => r.cluster === '')).toEqual([]);
	expect(errors).toEqual([]);
});

test('task viewer and task log download', async ({ page, context }) => {
	const errors = watchErrors(page);
	await readyAs(page);
	// the first task of the bottom panel
	await page.locator('.x-grid-row', { has: page.locator('.x-grid-cell') }).filter({ hasText: 'root@pam' }).last().dblclick();
	const task = page.locator('.x-window').filter({ hasText: 'Task viewer' });
	await expect(task).toBeVisible();
	// the stock download is a link with target _blank: watch the request it makes
	const [resp] = await Promise.all([
		context.waitForEvent('response', (r) => r.url().includes('download=1')),
		task.getByRole('button', { name: /Download$/ }).click(),
	]);
	const u = new URL(resp.url());
	expect(u.pathname).toMatch(/^\/c\/lab\/api2\/json\/nodes\/[^/]+\/tasks\/[^/]+\/log$/);
	expect(resp.status()).toBe(200);
	for (const p of context.pages()) {
		if (p !== page) await p.close();
	}
	await task.locator('.x-tool-close').click();
	expect(errors).toEqual([]);
});

test('documentation opens from the hub', async ({ page }) => {
	const errors = watchErrors(page);
	await readyAs(page);
	const [docs] = await Promise.all([page.waitForEvent('popup'), page.getByRole('button', { name: /Documentation$/ }).click()]);
	await docs.waitForLoadState();
	expect(new URL(docs.url()).pathname).toMatch(/^\/pve-docs\//);
	await expect(docs.locator('body')).toContainText('Proxmox VE');
	await docs.close();
	expect(errors).toEqual([]);
});

test('language and theme as stock (cookies, reload)', async ({ page, context }) => {
	const errors = watchErrors(page);
	await readyAs(page);
	// the stock language window sets the cookie and reloads
	await page.locator('#userinfo').click();
	await page.getByRole('menuitem', { name: 'Language' }).click();
	const win = page.locator('.x-window').filter({ hasText: 'Language' });
	await win.getByRole('combobox', { name: 'Language:' }).click();
	await page.getByRole('option', { name: /Deutsch/ }).click();
	await Promise.all([page.waitForEvent('load'), win.getByRole('button', { name: 'Apply' }).click()]);
	await expect(page.locator('.x-tree-node-text', { hasText: 'Rechenzentrum (lab)' })).toBeVisible();
	await expect(page.locator('html')).toHaveAttribute('lang', 'de');
	// dark theme
	await context.addCookies([
		{ name: 'PVEThemeCookie', value: 'proxmox-dark', url: page.url() },
		{ name: 'PVELangCookie', value: 'en', url: page.url() },
	]);
	await page.reload();
	await expect(page.locator('link[href*="theme-proxmox-dark.css"]')).toHaveCount(1);
	await expect(page.locator('link[href*="theme-proxmox-dark.css"]')).not.toHaveAttribute('media', /.+/);
	await expect(page.locator('.x-tree-node-text', { hasText: 'Datacenter (lab)' })).toBeVisible();
	await context.clearCookies({ name: 'PVEThemeCookie' });
	expect(errors).toEqual([]);
});
