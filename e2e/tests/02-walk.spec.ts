// SPDX-License-Identifier: AGPL-3.0-or-later
import { expect, test } from '@playwright/test';
import { fallbacks, openTab, readyAs, select, tabs, treeIds, watchErrors, watchRequests } from './helpers';

// Every tree object type and every tab of its content panel renders, with every request going
// through the hub to the datacenter, and a clean console.

test('every object type and tab renders', async ({ page }) => {
	test.setTimeout(600_000);
	const errors = watchErrors(page);
	const reqs = watchRequests(page);
	await readyAs(page);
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
	expect(await fallbacks(page)).toEqual([]);
	expect(errors).toEqual([]);
});
