// SPDX-License-Identifier: AGPL-3.0-or-later
// Request attribution and URL rewriting (overrides O1–O4, O7 in docs/upstream-notes.md): every
// PVE API request of the stock UI goes to /c/<cluster>/api2/… of exactly one cluster.
(function () {

    const MC = window.MC;
    const L = window.MCLib;
    const origin = window.location.origin;

    // The cluster of a request (plan, request attribution): explicit (options.mcCluster), the
    // component it reports to (waitMsgTarget), the context (proxy, component, handler, modal
    // window), else the active datacenter, noted as a fallback.
    MC.clusterOfRequest = function (options) {
        if (options && options.mcCluster) {
            return MC.resolve(options.mcCluster);
        }
        let target = options && options.waitMsgTarget;
        if (target && target.isComponent) {
            let id = MC.clusterOfComponent(target, true);
            if (id) {
                return id;
            }
        }
        let id = MC.contextId();
        if (id && id !== MC.UNKNOWN) {
            return MC.resolve(id);
        }
        // rule 5 of the plan: the active datacenter only while no window of another one is
        // open; otherwise the request is refused (hard rule 7)
        let foreign = Ext.ComponentQuery.query('window{isVisible()}').some(
            (w) => w.mcCluster && w.mcCluster !== MC.ACTIVE && w.mcCluster !== MC.UNKNOWN && w.mcCluster !== MC.activeId,
        );
        if (foreign) {
            MC.noteFallback('refused', options && options.url);
            throw new Error(`PVE MultiCluster: request without a datacenter refused (${options && options.url})`);
        }
        MC.noteFallback('request', options && options.url);
        return MC.activeId;
    };

    MC.installRequestLayer = function () {
        // O1: the lowest common layer of Ext.Ajax, store proxies and form submits.
        Ext.define(null, {
            override: 'Ext.data.Connection',

            request: function (options) {
                options = options || {};
                let url = typeof options.url === 'string' ? options.url : null;
                let path = L.apiPath(url, origin);
                if (path !== null && !options.$mcDone) {
                    let id = MC.clusterOfRequest(options);
                    options.mcCluster = id;
                    options.$mcDone = true;
                    // the stock ticket renewal becomes a read of the hub's login info (the hub
                    // renews the ticket itself and keeps caps and user current)
                    let params = Ext.isFunction(options.params) ? null : options.params;
                    if (L.isTicketRenewal(path, options.method, params, MC.TICKET)) {
                        options.url = `/hub/api/clusters/${encodeURIComponent(id)}/login-info`;
                        options.method = 'GET';
                        delete options.params;
                        options.$mcHub = true;
                    }
                    for (const k of ['success', 'failure', 'callback']) {
                        options[k] = MC.bindCluster(id, options[k]);
                    }
                }
                if (options.$mcHub || options.mcCluster || L.clusterOfUrl(url, origin)) {
                    options.headers = Ext.apply({}, options.headers);
                    delete options.headers.CSRFPreventionToken;
                    delete options.headers.Authorization;
                    if (MC.hub.csrf) {
                        options.headers['X-PVEMC-CSRF'] = MC.hub.csrf;
                    }
                }
                return this.callParent([options]);
            },

            // template method of setOptions: the final URL (functions resolved, before params)
            setupUrl: function (options, url) {
                url = this.callParent([options, url]);
                if (options.$mcHub) {
                    return url;
                }
                if (L.apiPath(url, origin) !== null) {
                    let id = options.mcCluster || MC.clusterOfRequest(options);
                    options.mcCluster = id;
                    url = L.rewriteApiUrl(url, id, origin);
                }
                return url;
            },
        });

        // O7: the widget toolkit adds PVE's CSRF header and a stored API token to every Ext.Ajax
        // request; neither exists here (the request override removes them again in any case).
        Ext.Ajax.on('beforerequest', function (conn, options) {
            if (options.headers) {
                delete options.headers.CSRFPreventionToken;
            }
        });

        // O2: raw XMLHttpRequest users (ISO/template upload): the context cluster at open().
        let xhrOpen = XMLHttpRequest.prototype.open;
        let xhrSend = XMLHttpRequest.prototype.send;
        let xhrHeader = XMLHttpRequest.prototype.setRequestHeader;
        XMLHttpRequest.prototype.open = function (method, url, ...rest) {
            if (typeof url === 'string' && L.apiPath(url, origin) !== null) {
                url = L.rewriteApiUrl(url, MC.clusterOfRequest(null), origin);
            }
            this.$mcHub = typeof url === 'string' && (url.startsWith('/c/') || url.startsWith('/hub/'));
            this.$mcCsrf = false;
            return xhrOpen.call(this, method, url, ...rest);
        };
        XMLHttpRequest.prototype.setRequestHeader = function (name, value) {
            let lower = String(name).toLowerCase();
            if (lower === 'x-pvemc-csrf') {
                this.$mcCsrf = true;
            }
            if (lower === 'csrfpreventiontoken' && this.$mcHub) {
                return undefined; // PVE's token is the hub's business
            }
            return xhrHeader.call(this, name, value);
        };
        XMLHttpRequest.prototype.send = function (body) {
            if (this.$mcHub && !this.$mcCsrf && MC.hub.csrf) {
                xhrHeader.call(this, 'X-PVEMC-CSRF', MC.hub.csrf);
                this.$mcCsrf = true;
            }
            return xhrSend.call(this, body);
        };

        // O3: downloads through a link (task logs, file restore).
        let download = Proxmox.Utils.downloadAsFile;
        Proxmox.Utils.downloadAsFile = function (source, fileName) {
            return download.call(this, L.rewriteApiUrl(source, MC.currentId(), origin), fileName);
        };

        // O4: console popups and the embedded console open /c/<cluster>/?console=….
        let withConsoleWindow = function (orig) {
            return function (...args) {
                let id = MC.currentId();
                let open = window.open;
                window.open = function (url, ...rest) {
                    return open.call(window, L.consoleUrl(url, id), ...rest);
                };
                try {
                    return orig.apply(this, args);
                } finally {
                    window.open = open;
                }
            };
        };
        PVE.Utils.openVNCViewer = withConsoleWindow(PVE.Utils.openVNCViewer);
        Proxmox.Utils.openXtermJsViewer = withConsoleWindow(Proxmox.Utils.openXtermJsViewer);
        Ext.define(null, {
            override: 'Ext.ux.IFrame',
            load: function (src) {
                return this.callParent([L.consoleUrl(src, MC.clusterOfComponent(this))]);
            },
        });
    };

    // The cluster of a component (stamped at construction, else its owner's); with orNull no
    // fallback to the context.
    MC.clusterOfComponent = function (comp, orNull) {
        for (let c = comp; c; c = c.getRefOwner ? c.getRefOwner() : null) {
            if (c.mcCluster) {
                return MC.resolve(c.mcCluster);
            }
        }
        return orNull ? null : MC.currentId();
    };
})();
