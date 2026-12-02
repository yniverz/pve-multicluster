// SPDX-License-Identifier: AGPL-3.0-or-later
// Loaded first in the stock noVNC / xterm.js console pages, which the hub serves at
// /c/<cluster>/?console=…. Those pages call the API with absolute /api2/… URLs (raw XHR and a
// WebSocket built from location); this rewrites them to /c/<cluster>/api2/… and adds the hub's
// CSRF header next to the CSRFPreventionToken header the page sends (the hub fills in its own
// token there; PVE's token never reaches the browser).
(function () {
    'use strict';
    let m = /^\/c\/([a-z0-9][a-z0-9-]{0,31})\//.exec(window.location.pathname);
    if (!m) {
        throw new Error('console page outside /c/<cluster>/');
    }
    let prefix = '/c/' + m[1];

    let rewrite = function (url) {
        if (typeof url !== 'string' && !(url instanceof URL)) {
            return url;
        }
        let u = new URL(String(url), window.location.href);
        if (u.host === window.location.host && u.pathname.startsWith('/api2/')) {
            u.pathname = prefix + u.pathname;
            return u.href;
        }
        return url;
    };

    let open = XMLHttpRequest.prototype.open;
    XMLHttpRequest.prototype.open = function (method, url, ...rest) {
        return open.call(this, method, rewrite(url), ...rest);
    };
    let setHeader = XMLHttpRequest.prototype.setRequestHeader;
    XMLHttpRequest.prototype.setRequestHeader = function (name, value) {
        if (String(name).toLowerCase() === 'csrfpreventiontoken') {
            return setHeader.call(this, 'X-PVEMC-CSRF', value);
        }
        return setHeader.call(this, name, value);
    };

    let NativeWebSocket = window.WebSocket;
    let WrappedWebSocket = function (url, protocols) {
        let u = new URL(String(url), window.location.href);
        if (u.host === window.location.host && u.pathname.startsWith('/api2/')) {
            u.pathname = prefix + u.pathname;
            url = u.href;
        }
        return protocols === undefined ? new NativeWebSocket(url) : new NativeWebSocket(url, protocols);
    };
    WrappedWebSocket.prototype = NativeWebSocket.prototype;
    for (const k of ['CONNECTING', 'OPEN', 'CLOSING', 'CLOSED']) {
        WrappedWebSocket[k] = NativeWebSocket[k];
    }
    window.WebSocket = WrappedWebSocket;
})();
