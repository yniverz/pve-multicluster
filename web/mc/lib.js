// SPDX-License-Identifier: AGPL-3.0-or-later
// Pure helpers of the override layer (no Ext JS, no DOM): loaded in the browser as window.MCLib,
// and by the unit tests (web/test/*.test.js) as a CommonJS module.
(function (root) {
    'use strict';

    const CLUSTER_ID = /^[a-z0-9][a-z0-9-]{0,31}$/;

    // A cluster ID as the hub accepts it.
    function validClusterId(id) {
        return typeof id === 'string' && CLUSTER_ID.test(id);
    }

    // apiPath returns the /api2/… path (with query) of a URL the stock UI uses for the PVE API,
    // or null when it is not one: '/api2/json/…', 'api2/json/…' (relative to the index page at
    // /, used by one stock store), or an absolute URL of the page's own origin. Cluster-prefixed
    // URLs (/c/<id>/api2/…) are not API URLs any more.
    function apiPath(url, origin) {
        if (typeof url !== 'string') {
            return null;
        }
        if (url.startsWith('/api2/')) {
            return url;
        }
        if (url.startsWith('api2/')) {
            return '/' + url;
        }
        if (origin && url.startsWith(origin + '/api2/')) {
            return url.slice(origin.length);
        }
        return null;
    }

    // rewriteApiUrl turns a stock API URL into the hub's URL for that cluster:
    // /api2/<fmt>/… → /c/<cluster>/api2/<fmt>/…. Other URLs come back unchanged. It throws when
    // the URL is an API URL and the cluster is unknown: a request without a cluster is refused,
    // never guessed (hard rule 7).
    function rewriteApiUrl(url, clusterId, origin) {
        let path = apiPath(url, origin);
        if (path === null) {
            return url;
        }
        if (!validClusterId(clusterId)) {
            throw new Error(`no datacenter for request ${path.split('?')[0]}`);
        }
        let out = `/c/${clusterId}${path}`;
        return url.startsWith('/') || url.startsWith('api2/') ? out : origin + out;
    }

    // clusterOfUrl returns the cluster of a hub URL (/c/<id>/…, absolute or relative), or null.
    function clusterOfUrl(url, origin) {
        if (typeof url !== 'string') {
            return null;
        }
        let path = url;
        if (origin && url.startsWith(origin + '/')) {
            path = url.slice(origin.length);
        }
        let m = /^\/c\/([a-z0-9][a-z0-9-]{0,31})\//.exec(path);
        return m ? m[1] : null;
    }

    // consoleUrl turns the stock console URL ('?console=…' or '/?console=…', relative to the
    // page) into the cluster's console page /c/<cluster>/?console=…; other URLs are unchanged.
    function consoleUrl(url, clusterId) {
        if (typeof url !== 'string') {
            return url;
        }
        let query = null;
        if (url.startsWith('?')) {
            query = url;
        } else if (url.startsWith('/?')) {
            query = url.slice(1);
        }
        if (query === null || !/(^\?|&)console=/.test(query)) {
            return url;
        }
        if (!validClusterId(clusterId)) {
            throw new Error('no datacenter for console');
        }
        return `/c/${clusterId}/${query}`;
    }

    // isTicketRenewal tells the stock UI's ticket renewal (POST /access/ticket with the ticket as
    // password) apart from a login: the hub renews tickets itself, so the override layer turns it
    // into a read of the hub's login info.
    function isTicketRenewal(path, method, params, placeholder) {
        if (typeof path !== 'string' || !/^\/api2\/(json|extjs)\/access\/ticket(\?|$)/.test(path)) {
            return false;
        }
        if (String(method || '').toUpperCase() !== 'POST' || !params || typeof params !== 'object') {
            return false;
        }
        return params.password === placeholder && !('tfa-challenge' in params);
    }

    // Tree record IDs across clusters: "<cluster>|<stock id>". splitTreeId returns
    // [cluster, id]; a stock ID without a (valid) cluster gives [null, id].
    const TREE_SEP = '|';
    function treeId(clusterId, id) {
        return clusterId + TREE_SEP + id;
    }
    function splitTreeId(value) {
        if (typeof value !== 'string') {
            return [null, value];
        }
        let i = value.indexOf(TREE_SEP);
        if (i > 0 && validClusterId(value.slice(0, i))) {
            return [value.slice(0, i), value.slice(i + 1)];
        }
        return [null, value];
    }

    const MCLib = {
        treeId,
        splitTreeId,
        validClusterId,
        apiPath,
        rewriteApiUrl,
        clusterOfUrl,
        consoleUrl,
        isTicketRenewal,
    };

    if (typeof module !== 'undefined' && module.exports) {
        module.exports = MCLib;
    } else {
        root.MCLib = MCLib;
    }
})(this);
