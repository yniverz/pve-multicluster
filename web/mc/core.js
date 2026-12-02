// SPDX-License-Identifier: AGPL-3.0-or-later
// The cluster registry and the cluster context (docs/upstream-notes.md, design consequences 3
// and 4). Every datacenter (cluster) has its own state; the stock code reads per-cluster globals
// (Proxmox.UserName, PVE.ClusterName, …), which become getters returning the value of the
// *context cluster*: the cluster of the code that runs right now (dispatch context), else the
// active cluster (the one whose tree node is selected).
(function () {

    const MC = (window.MC = window.MC || {});

    // The ticket placeholder: authOK() answers it while a cluster is logged in, and the hub puts
    // it into its login answers. It is no secret; PVE's ticket stays on the hub.
    MC.TICKET = 'PVE:hub-held';

    // Hub session state (filled from GET /hub/api/session).
    MC.hub = { csrf: null, user: null };

    // Per-cluster state.
    class ClusterState {
        constructor(view) {
            this.id = view.id;
            this.update(view);
            this.loggedIn = false; // the hub holds a PVE login for this hub user
            this.loggedOut = false; // stock Proxmox.LoggedOut: between first and second factor
            this.userName = '';
            this.nodeName = '';
            this.clusterName = undefined;
            this.cap = null;
            this.versionInfo = undefined;
        }

        update(view) {
            this.name = view.name;
            this.view = view;
        }

        // every category of PVE's capability summary (compute_api_permission, 9.3), empty
        emptyCap() {
            return { vms: {}, storage: {}, access: {}, nodes: {}, dc: {}, sdn: {}, mapping: {} };
        }
    }
    MC.ClusterState = ClusterState;

    MC.clusters = new Map(); // id → ClusterState, in hub order
    MC.activeId = null;
    MC.ctxStack = [];

    MC.get = (id) => MC.clusters.get(id);

    // The cluster of the code running now.
    MC.currentId = function () {
        let n = MC.ctxStack.length;
        return n ? MC.ctxStack[n - 1] : MC.activeId;
    };
    MC.current = () => MC.clusters.get(MC.currentId());

    // Run fn in the context of a cluster (synchronously; the context is restored afterwards).
    MC.withCluster = function (id, fn, scope, args) {
        if (!id) {
            return fn.apply(scope, args || []);
        }
        MC.ctxStack.push(id);
        try {
            return fn.apply(scope, args || []);
        } finally {
            MC.ctxStack.pop();
        }
    };

    // Wrap a callback so it runs in the cluster's context. Strings (Ext method names) are
    // resolved by Ext.callback against the scope the caller passes.
    MC.bindCluster = function (id, fn) {
        if (!fn || !id || fn.$mcCluster) {
            return fn;
        }
        let wrapped = function (...args) {
            let scope = this;
            return MC.withCluster(id, () => Ext.callback(fn, scope, args));
        };
        wrapped.$mcCluster = id;
        return wrapped;
    };

    MC.setActive = function (id) {
        if (!MC.clusters.has(id)) {
            throw new Error(`unknown datacenter ${id}`);
        }
        MC.activeId = id;
    };

    // Per-cluster globals: getters/setters on the stock namespaces. Values written while no
    // cluster is in context (page start) are dropped: there is nothing they could belong to.
    function contextProperty(obj, name, field, fallback) {
        Object.defineProperty(obj, name, {
            configurable: true,
            enumerable: true,
            get: function () {
                let c = MC.current();
                return c ? c[field] : fallback;
            },
            set: function (v) {
                let c = MC.current();
                if (c) {
                    c[field] = v;
                }
            },
        });
    }

    MC.installGlobals = function () {
        contextProperty(Proxmox, 'UserName', 'userName', '');
        contextProperty(Proxmox, 'LoggedOut', 'loggedOut', false);
        contextProperty(Proxmox, 'NodeName', 'nodeName', '');
        contextProperty(PVE, 'ClusterName', 'clusterName', undefined);
        contextProperty(PVE, 'VersionInfo', 'versionInfo', undefined);
        // never a PVE CSRF token in the browser: the hub adds it (hard rule 6)
        Object.defineProperty(Proxmox, 'CSRFPreventionToken', {
            configurable: true,
            get: () => null,
            set: () => {},
        });
    };

    // GuiCap lives in the state provider (localStorage in stock); here it is per cluster and
    // never stored in the browser.
    MC.installCapState = function () {
        Ext.define(null, {
            override: 'PVE.StateProvider',
            get: function (name, defaultValue) {
                if (name === 'GuiCap') {
                    // every category the stock code reads is present, even when a login (an API
                    // token) brought no capability summary
                    let c = MC.current();
                    return Object.assign(ClusterState.prototype.emptyCap(), c && c.cap);
                }
                return this.callParent(arguments);
            },
            set: function (name, value, fireEvents) {
                if (name === 'GuiCap') {
                    let c = MC.current();
                    if (c) {
                        c.cap = value;
                        this.fireEvent('statechange', this, name, this.get('GuiCap'));
                    }
                    return;
                }
                this.callParent(arguments);
            },
            clear: function (name) {
                if (name === 'GuiCap') {
                    let c = MC.current();
                    if (c) {
                        c.cap = null;
                    }
                    return;
                }
                this.callParent(arguments);
            },
        });
    };

    // Debug output, only with ?debug=1 (the stock debug switch).
    MC.debug = /[?&]debug(=1|&|$)/.test(window.location.search);
})();
