// SPDX-License-Identifier: AGPL-3.0-or-later
import { request } from '@playwright/test';
import { readFileSync } from 'node:fs';
import { HUB } from './playwright.config';
import { ADMIN, CLUSTERS } from './tests/helpers';

// Creates the first hub admin with the setup token from the hub's log and registers the mock
// clusters (pinned to their certificates).
export default async function globalSetup() {
	const log = readFileSync('../data/e2e/hub.log', 'utf8');
	const m = [...log.matchAll(/setup_token=(\S+)/g)].at(-1);
	if (!m) throw new Error('setup token not found in the hub log');
	const api = await request.newContext({ baseURL: HUB });
	let r = await api.post('/hub/api/setup', { data: { token: m[1], username: ADMIN.username, password: ADMIN.password } });
	if (!r.ok()) throw new Error(`setup: ${r.status()} ${await r.text()}`);
	const csrf = (await (await api.get('/hub/api/session')).json()).data.csrf;
	for (const c of CLUSTERS) {
		r = await api.post('/hub/api/clusters/probe', { data: { url: c.url }, headers: { 'X-PVEMC-CSRF': csrf } });
		const fp = (await r.json()).data.fingerprint;
		r = await api.post('/hub/api/clusters', {
			data: { id: c.id, name: c.name, nodes: [{ url: c.url, fingerprint: fp }] },
			headers: { 'X-PVEMC-CSRF': csrf },
		});
		if (!r.ok()) throw new Error(`cluster ${c.id}: ${r.status()} ${await r.text()}`);
	}
	await api.dispose();
}
