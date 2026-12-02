// SPDX-License-Identifier: AGPL-3.0-or-later
import { defineConfig, devices } from '@playwright/test';

// The real hub against fresh mock PVE clusters; a fresh data dir per run (data/e2e). The global
// setup creates the hub admin (setup token from the hub log) and registers the clusters.
export const HUB = 'http://localhost:18180';

export default defineConfig({
	testDir: 'tests',
	fullyParallel: false,
	workers: 1,
	retries: 0,
	timeout: 60_000,
	globalSetup: './global-setup.ts',
	use: { baseURL: HUB, trace: 'retain-on-failure', ...devices['Desktop Chrome'], viewport: { width: 1600, height: 1000 } },
	webServer: [
		{
			command:
				'mkdir -p ../data/e2e && rm -f ../data/e2e/lab-cert.pem && go run ../cmd/pve-mock --listen 127.0.0.1:18106 --scenario cluster --cert-file ../data/e2e/lab-cert.pem',
			url: 'https://127.0.0.1:18106/api2/json/access/domains',
			ignoreHTTPSErrors: true,
			reuseExistingServer: false,
			timeout: 120_000,
		},
		{
			// a second datacenter of the same scenario: same node names and VMIDs, so a request
			// to the wrong cluster shows in the mocks' request logs
			command:
				'mkdir -p ../data/e2e && rm -f ../data/e2e/remote-cert.pem && go run ../cmd/pve-mock --listen 127.0.0.1:18107 --scenario cluster --cluster-name remote --cert-file ../data/e2e/remote-cert.pem',
			url: 'https://127.0.0.1:18107/api2/json/access/domains',
			ignoreHTTPSErrors: true,
			reuseExistingServer: false,
			timeout: 120_000,
		},
		{
			command:
				'mkdir -p ../data/e2e && rm -rf ../data/e2e/hub && go run ../cmd/pve-multicluster --insecure-dev --listen 127.0.0.1:18180 --data ../data/e2e/hub --upstream-dir ../upstream/.cache/dist' +
				` --public-url ${HUB} 2>&1 | tee ../data/e2e/hub.log`,
			url: `${HUB}/healthz`,
			reuseExistingServer: false,
			timeout: 120_000,
		},
	],
});
