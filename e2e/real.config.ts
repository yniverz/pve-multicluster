// SPDX-License-Identifier: AGPL-3.0-or-later
import { defineConfig, devices } from '@playwright/test';

// Read-only checks against a hub you run yourself with a real cluster connected (nothing is
// started here, nothing is changed on the cluster). Set:
//   REAL_HUB (e.g. http://localhost:18081), REAL_CLUSTER (cluster ID), REAL_HUB_USER, REAL_HUB_PASS
// The hub user must already be logged in to the cluster.
export default defineConfig({
	testDir: 'real',
	workers: 1,
	timeout: 900_000,
	use: { baseURL: process.env.REAL_HUB, ...devices['Desktop Chrome'], viewport: { width: 1600, height: 1000 } },
});
