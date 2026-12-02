// SPDX-License-Identifier: AGPL-3.0-or-later
// Unit tests of web/mc/lib.js: node --test web/test/
'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const L = require('../mc/lib.js');

const O = 'https://hub.example';

test('validClusterId', () => {
    for (const ok of ['lab', 'a', 'home-2', 'x'.repeat(32)]) {
        assert.equal(L.validClusterId(ok), true, ok);
    }
    for (const bad of ['', 'Lab', '-x', 'x'.repeat(33), 'a/b', 'a b', undefined, null, 3]) {
        assert.equal(L.validClusterId(bad), false, String(bad));
    }
});

test('apiPath recognises stock API URLs only', () => {
    assert.equal(L.apiPath('/api2/json/nodes', O), '/api2/json/nodes');
    assert.equal(L.apiPath('/api2/extjs/access/ticket', O), '/api2/extjs/access/ticket');
    assert.equal(L.apiPath('api2/json/cluster/backup-info/not-backed-up', O), '/api2/json/cluster/backup-info/not-backed-up');
    assert.equal(L.apiPath(`${O}/api2/json/nodes/x/tasks?download=1`, O), '/api2/json/nodes/x/tasks?download=1');
    for (const no of ['/c/lab/api2/json/nodes', '/hub/api/session', '/pve2/js/x.js', 'https://other.example/api2/json/x', '/api2', 'xapi2/json', null, undefined]) {
        assert.equal(L.apiPath(no, O), null, String(no));
    }
});

test('rewriteApiUrl prefixes the cluster', () => {
    assert.equal(L.rewriteApiUrl('/api2/json/cluster/resources', 'lab', O), '/c/lab/api2/json/cluster/resources');
    assert.equal(L.rewriteApiUrl('api2/json/cluster/backup-info/not-backed-up', 'lab', O), '/c/lab/api2/json/cluster/backup-info/not-backed-up');
    assert.equal(L.rewriteApiUrl('/api2/extjs/nodes/pve1/qemu/100/config?_dc=1', 'home-2', O), '/c/home-2/api2/extjs/nodes/pve1/qemu/100/config?_dc=1');
    assert.equal(L.rewriteApiUrl(`${O}/api2/json/nodes/pve1/tasks/UPID%3Ax/log?download=1`, 'lab', O),
        `${O}/c/lab/api2/json/nodes/pve1/tasks/UPID%3Ax/log?download=1`);
    // not API URLs: unchanged, cluster or not
    assert.equal(L.rewriteApiUrl('/c/lab/api2/json/version', 'home', O), '/c/lab/api2/json/version');
    assert.equal(L.rewriteApiUrl('/pve-docs/index.html', null, O), '/pve-docs/index.html');
});

test('rewriteApiUrl refuses an API URL without a cluster (hard rule 7)', () => {
    for (const id of [null, undefined, '', 'Bad/../x']) {
        assert.throws(() => L.rewriteApiUrl('/api2/json/version', id, O), /no datacenter for request \/api2\/json\/version/);
    }
});

test('clusterOfUrl', () => {
    assert.equal(L.clusterOfUrl('/c/lab/api2/json/x', O), 'lab');
    assert.equal(L.clusterOfUrl(`${O}/c/home-2/?console=kvm`, O), 'home-2');
    assert.equal(L.clusterOfUrl('/api2/json/x', O), null);
    assert.equal(L.clusterOfUrl('/c/Bad/x', O), null);
    assert.equal(L.clusterOfUrl(undefined, O), null);
});

test('consoleUrl', () => {
    assert.equal(L.consoleUrl('?console=kvm&novnc=1&vmid=100&node=pve1', 'lab'), '/c/lab/?console=kvm&novnc=1&vmid=100&node=pve1');
    assert.equal(L.consoleUrl('/?console=shell&xtermjs=1&node=pve1', 'lab'), '/c/lab/?console=shell&xtermjs=1&node=pve1');
    assert.equal(L.consoleUrl('?xtermjs=1&console=lxc', 'lab'), '/c/lab/?xtermjs=1&console=lxc');
    // other URLs are left alone
    for (const u of ['https://www.proxmox.com', '/pve-docs/x.html', '?consoles=1', 'about:blank']) {
        assert.equal(L.consoleUrl(u, 'lab'), u);
    }
    assert.throws(() => L.consoleUrl('?console=kvm', null), /no datacenter for console/);
});

test('isTicketRenewal tells renewal from login', () => {
    const T = 'PVE:hub-held';
    assert.equal(L.isTicketRenewal('/api2/json/access/ticket', 'POST', { username: 'root@pam', password: T }, T), true);
    assert.equal(L.isTicketRenewal('/api2/extjs/access/ticket', 'post', { username: 'root@pam', password: T }, T), true);
    assert.equal(L.isTicketRenewal('/api2/json/access/ticket', 'POST', { username: 'root@pam', password: 'secret' }, T), false);
    assert.equal(L.isTicketRenewal('/api2/json/access/ticket', 'POST', { username: 'x', password: T, 'tfa-challenge': 'c' }, T), false);
    assert.equal(L.isTicketRenewal('/api2/json/access/ticket', 'GET', { password: T }, T), false);
    assert.equal(L.isTicketRenewal('/api2/json/access/tickets', 'POST', { password: T }, T), false);
    assert.equal(L.isTicketRenewal('/api2/json/access/ticket', 'POST', 'password=x', T), false);
});

test('treeId and splitTreeId', () => {
    assert.equal(L.treeId('lab', 'qemu/100'), 'lab|qemu/100');
    assert.deepEqual(L.splitTreeId('lab|qemu/100'), ['lab', 'qemu/100']);
    assert.deepEqual(L.splitTreeId('home-2|root'), ['home-2', 'root']);
    // tag view IDs and pool paths keep everything after the first separator
    assert.deepEqual(L.splitTreeId('lab|qemu/100-web'), ['lab', 'qemu/100-web']);
    // stock IDs (old saved state) have no cluster
    assert.deepEqual(L.splitTreeId('qemu/100'), [null, 'qemu/100']);
    assert.deepEqual(L.splitTreeId('root'), [null, 'root']);
    assert.deepEqual(L.splitTreeId('Bad|x'), [null, 'Bad|x']);
    assert.deepEqual(L.splitTreeId('|x'), [null, '|x']);
    assert.deepEqual(L.splitTreeId(undefined), [null, undefined]);
});
