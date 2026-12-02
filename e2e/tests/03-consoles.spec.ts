// SPDX-License-Identifier: AGPL-3.0-or-later
import { expect, test, type Frame, type Page } from '@playwright/test';
import { readyAs, settle, watchErrors, watchRequests } from './helpers';

// The stock consoles through the hub: the embedded console (iframe) and the popups load the stock
// noVNC / xterm.js pages at /c/<cluster>/?console=…, and their WebSockets reach the node.

async function ready(page: Page) {
	await readyAs(page);
}

async function select(page: Page, id: string, tab?: string) {
	await page.evaluate((nodeId) => {
		(window as any).Ext.ComponentQuery.query('pveResourceTree')[0].selectById(nodeId);
	}, id);
	// let the first tab load: the stock CT summary's request fails on a panel that is already
	// gone (a race a person cannot click fast enough to hit)
	await settle(page, 300);
	if (tab) {
		await page.evaluate((cardId) => {
			(window as any).Ext.getCmp('content').getLayout().getActiveItem().selectById(cardId);
		}, tab);
		await settle(page, 300);
	}
}

// The first running guest of a type, from the resource store.
async function running(page: Page, type: 'qemu' | 'lxc'): Promise<{ id: string; vmid: number; node: string }> {
	return page.evaluate((t) => {
		let out: any = null;
		(window as any).PVE.data.ResourceStore.each((r: any) => {
			if (!out && r.data.type === t && r.data.status === 'running' && !r.data.template) {
				out = { id: r.data.id, vmid: r.data.vmid, node: r.data.node };
			}
		});
		return out;
	}, type);
}

async function terminalText(frame: Frame): Promise<string> {
	return frame.evaluate(() => {
		const t = (window as any).term;
		if (!t) return '';
		const b = t.buffer.active;
		let s = '';
		for (let i = 0; i < b.length; i++) s += b.getLine(i).translateToString(true) + '\n';
		return s;
	});
}

function consoleFrame(page: Page, kind: 'xtermjs' | 'novnc'): Promise<Frame> {
	return expect
		.poll(() => page.frames().find((f) => f.url().includes(`${kind}=1`)) ?? null, { timeout: 15_000 })
		.not.toBeNull()
		.then(() => page.frames().find((f) => f.url().includes(`${kind}=1`))!);
}

test('embedded xterm.js console of a container', async ({ page }) => {
	const errors = watchErrors(page, [/webgl/i]);
	const reqs = watchRequests(page);
	await ready(page);
	const ct = await running(page, 'lxc');
	await select(page, ct.id, 'consolejs');
	const frame = await consoleFrame(page, 'xtermjs');
	expect(new URL(frame.url()).pathname).toBe('/c/lab/');
	await expect.poll(() => terminalText(frame), { timeout: 15_000 }).toMatch(/[#$] $/m);
	await frame.locator('.xterm-screen').click();
	await page.keyboard.type('echo through-the-hub\n');
	await expect.poll(() => terminalText(frame)).toContain('\nthrough-the-hub');
	// the console's own API calls and its WebSocket went through the hub
	expect(reqs.some((r) => r.path.endsWith(`/lxc/${ct.vmid}/termproxy`) && r.cluster === 'lab')).toBeTruthy();
	expect(reqs.some((r) => r.path.endsWith(`/lxc/${ct.vmid}/vncwebsocket`) && r.cluster === 'lab')).toBeTruthy();
	expect(reqs.filter((r) => r.cluster === '')).toEqual([]);
	expect(errors).toEqual([]);
});

test('embedded noVNC console of a VM', async ({ page }) => {
	const errors = watchErrors(page);
	const reqs = watchRequests(page);
	await ready(page);
	const vm = await running(page, 'qemu');
	await select(page, vm.id, 'console');
	const frame = await consoleFrame(page, 'novnc');
	expect(new URL(frame.url()).pathname).toBe('/c/lab/');
	await expect
		.poll(() => frame.evaluate(() => document.documentElement.classList.contains('noVNC_connected')), { timeout: 20_000 })
		.toBeTruthy();
	await expect(frame.locator('#noVNC_container canvas')).toBeVisible();
	expect(reqs.some((r) => r.path.endsWith(`/qemu/${vm.vmid}/vncproxy`) && r.cluster === 'lab')).toBeTruthy();
	expect(reqs.some((r) => r.path.endsWith(`/qemu/${vm.vmid}/vncwebsocket`) && r.cluster === 'lab')).toBeTruthy();
	expect(errors).toEqual([]);
});

test('console popup and node shell', async ({ page }) => {
	const errors = watchErrors(page, [/webgl/i]);
	await ready(page);
	const ct = await running(page, 'lxc');
	await select(page, ct.id);
	// the guest toolbar's "Console" opens the default console in a popup
	const [popup] = await Promise.all([
		page.waitForEvent('popup'),
		page.locator('#content').getByRole('button', { name: /^\S* ?Console$/ }).first().click(),
	]);
	const popupErrors = watchErrors(popup, [/webgl/i]);
	await popup.waitForLoadState();
	const u = new URL(popup.url());
	expect(u.pathname).toBe('/c/lab/');
	expect(u.searchParams.get('console')).toBe('lxc');
	expect(u.searchParams.get('vmid')).toBe(String(ct.vmid));
	await expect.poll(() => terminalText(popup.mainFrame()), { timeout: 15_000 }).toMatch(/[#$] $/m);
	await popup.close();

	// the node shell (xterm.js for root@pam with a ticket)
	await select(page, `node/${ct.node}`, 'jsconsole');
	const frame = await consoleFrame(page, 'xtermjs');
	expect(new URL(frame.url()).searchParams.get('console')).toBe('shell');
	await expect.poll(() => terminalText(frame), { timeout: 15_000 }).toMatch(/[#$] $/m);
	expect(popupErrors).toEqual([]);
	expect(errors).toEqual([]);
});
