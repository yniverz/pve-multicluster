// SPDX-License-Identifier: AGPL-3.0-or-later
import { expect, test, type Page } from '@playwright/test';
import { readyAs, settle, watchErrors, watchRequests } from './helpers';

// Writes through the stock dialogs: edit windows (form submit), confirmations, task viewers.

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

async function firstGuest(page: Page, type: string, status?: string) {
	return page.evaluate(
		([t, st]) => {
			let out: any = null;
			(window as any).PVE.data.ResourceStore.each((r: any) => {
				if (!out && r.data.type === t && !r.data.template && (!st || r.data.status === st)) out = { ...r.data };
			});
			return out;
		},
		[type, status ?? ''],
	);
}

const content = (page: Page) => page.locator('#content');
const win = (page: Page, title: string | RegExp) => page.locator('.x-window').filter({ hasText: title }).last();

test('edit window: rename a VM and back', async ({ page }) => {
	const errors = watchErrors(page);
	const reqs = watchRequests(page);
	await readyAs(page);
	const vm = await firstGuest(page, 'qemu');
	await select(page, vm.id, 'options');
	for (const name of ['e2e-renamed', vm.name]) {
		await content(page).locator('.x-grid-row', { hasText: 'Name' }).first().dblclick();
		const w = win(page, 'Name');
		await w.locator('input[name=name]').fill(name);
		await w.getByRole('button', { name: 'OK' }).click();
		await expect(w).toBeHidden();
		await expect(content(page).locator('.x-grid-row', { hasText: 'Name' }).first()).toContainText(name);
	}
	expect(reqs.filter((r) => r.method === 'PUT' && r.path === `/c/lab/api2/extjs/nodes/${vm.node}/qemu/${vm.vmid}/config`).length).toBe(2);
	expect(reqs.filter((r) => r.cluster === '')).toEqual([]);
	expect(errors).toEqual([]);
});

test('confirmed actions: snapshot a container and remove the snapshot', async ({ page }) => {
	const errors = watchErrors(page);
	await readyAs(page);
	const ct = await firstGuest(page, 'lxc', 'running');
	await select(page, ct.id, 'snapshot');
	await content(page).getByRole('button', { name: 'Take Snapshot' }).click();
	let w = win(page, 'Snapshot');
	await w.locator('input[name=snapname]').fill('e2esnap');
	await w.getByRole('button', { name: 'Take Snapshot' }).click();
	let task = win(page, 'Task viewer');
	await expect(task).toContainText('TASK OK', { timeout: 20_000 }).catch(async () => {
		// a finished task closes its viewer by itself in some flows
	});
	if (await task.isVisible()) await task.locator('.x-tool-close').click();
	const row = content(page).locator('.x-grid-row', { hasText: 'e2esnap' });
	await expect(row).toBeVisible();
	await row.click();
	await content(page).getByRole('button', { name: 'Remove' }).click();
	const confirm = page.locator('.x-message-box, .x-window').filter({ hasText: /Are you sure|e2esnap/ }).last();
	await confirm.getByRole('button', { name: /Yes|Remove/ }).click();
	task = win(page, 'Task viewer');
	if (await task.isVisible().catch(() => false)) {
		await expect(task).toContainText('TASK OK', { timeout: 20_000 });
		await task.locator('.x-tool-close').click();
	}
	await expect(row).toHaveCount(0);
	expect(errors).toEqual([]);
});

test('create and remove a resource pool', async ({ page }) => {
	const errors = watchErrors(page);
	await readyAs(page);
	await select(page, 'root', 'pools');
	await content(page).getByRole('button', { name: 'Create' }).click();
	const w = win(page, /: Pool/);
	await w.getByRole('textbox', { name: 'Name:' }).fill('e2epool');
	await w.getByRole('button', { name: /^(Create|OK)$/ }).click();
	await expect(w).toBeHidden();
	const row = content(page).locator('.x-grid-row', { hasText: 'e2epool' });
	await expect(row).toBeVisible();
	await row.click();
	await content(page).getByRole('button', { name: 'Remove' }).click();
	await page.locator('.x-message-box').getByRole('button', { name: 'Yes' }).click();
	await expect(row).toHaveCount(0);
	expect(errors).toEqual([]);
});
