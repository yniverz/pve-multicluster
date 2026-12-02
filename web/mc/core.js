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

        // This cluster's PVE.data.ResourceStore: an instance of the stock singleton's class with
        // its own proxy, polling this cluster's /cluster/resources (created on first use).
        resourceStore() {
            if (!this.$resourceStore) {
                this.$resourceStore = MC.withCluster(this.id, () => MC.newResourceStore(this.id));
            }
            return this.$resourceStore;
        }

        // This cluster's PVE.UIOptions (cluster options, tag settings).
        uiOptions() {
            if (!this.$uiOptions) {
                this.$uiOptions = MC.newUIOptions(this.id);
            }
            return this.$uiOptions;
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

    // The dynamic cluster of global components (workspace, header, user menu): whatever
    // datacenter is active when their code runs.
    MC.ACTIVE = '@active';
    // Components created outside any context (headers and titles at render time): the active
    // datacenter until they are added to a container, whose cluster they take (context.js).
    MC.UNKNOWN = '@unknown';

    // Visible modal windows (latest last). While a modal window of a cluster is open, code
    // without a context (await continuations, timers) belongs to it: the tree cannot change
    // selection under a modal window.
    MC.modal = [];

    MC.get = (id) => MC.clusters.get(id);

    MC.resolve = (id) => (id === MC.ACTIVE || id === MC.UNKNOWN ? MC.activeId : id);

    // The context of the code running now, without the active-cluster fallback: the dispatch
    // context (raw, may be MC.ACTIVE), else the cluster of the topmost modal window, else null.
    MC.contextId = function () {
        let n = MC.ctxStack.length;
        if (n) {
            return MC.ctxStack[n - 1];
        }
        for (let i = MC.modal.length - 1; i >= 0; i--) {
            let id = MC.modal[i].mcCluster;
            if (id && id !== MC.ACTIVE && id !== MC.UNKNOWN) {
                return id;
            }
        }
        return null;
    };

    // The cluster of the code running now: the context, else the active cluster (rule 5).
    MC.currentId = function () {
        let id = MC.contextId();
        return id ? MC.resolve(id) : MC.activeId;
    };
    MC.current = () => MC.clusters.get(MC.currentId());

    // Attribution fallbacks (rule 5): requests and components that got the active cluster only
    // because nothing else said which cluster they belong to. Tests require none; with ?debug=1
    // each one is logged.
    MC.fallbacks = [];
    MC.noteFallback = function (what, detail) {
        if (MC.clusters.size < 2) {
            return; // one datacenter: nothing to confuse
        }
        if (MC.fallbacks.length < 500) {
            MC.fallbacks.push({ what, detail, cluster: MC.activeId });
        }
        if (MC.debug) {
            console.debug(`MC fallback (${what}) to ${MC.activeId}:`, detail);
        }
    };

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

    // Listeners called when the active datacenter changes: fn(newId, oldId).
    MC.activeListeners = [];

    MC.setActive = function (id) {
        if (!MC.clusters.has(id)) {
            throw new Error(`unknown datacenter ${id}`);
        }
        let old = MC.activeId;
        MC.activeId = id;
        if (old !== id) {
            for (const fn of MC.activeListeners) {
                try {
                    fn(id, old);
                } catch (err) {
                    console.error(err);
                }
            }
        }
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
        contextProperty(PVE, 'curSelectedNode', 'selectedNode', undefined);
        // the consent text of the context datacenter (hub cluster setting), base64 as stock's
        // datacenter.cfg consent-text; the stock login window shows it
        Object.defineProperty(Proxmox, 'ConsentText', {
            configurable: true,
            enumerable: true,
            get: () => {
                let c = MC.current();
                let text = c && c.view && c.view.consentText;
                return text ? Proxmox.Utils.utf8ToBase64(text) : '';
            },
            set: () => {},
        });
        // the singletons become per-cluster instances; without a cluster (page start) the stock
        // instances answer
        MC.stock = { resourceStore: PVE.data.ResourceStore, uiOptions: PVE.UIOptions };
        Object.defineProperty(PVE.data, 'ResourceStore', {
            configurable: true,
            enumerable: true,
            get: () => {
                let c = MC.current();
                return c ? c.resourceStore() : MC.stock.resourceStore;
            },
            set: () => {},
        });
        Object.defineProperty(PVE, 'UIOptions', {
            configurable: true,
            enumerable: true,
            get: () => {
                let c = MC.current();
                return c ? c.uiOptions() : MC.stock.uiOptions;
            },
            set: () => {},
        });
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
                        // listeners (Create VM/CT, …) show the active datacenter's caps
                        if (c.id === MC.activeId) {
                            this.fireEvent('statechange', this, name, this.get('GuiCap'));
                        }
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

    // A resource store of one cluster. The stock constructor (re)defines the PVEResources and
    // PVETree models; they exist already and stay as they are.
    MC.newResourceStore = function (id) {
        let cls = MC.stock.resourceStore.self;
        let define = Ext.define;
        Ext.define = function (name) {
            if (name === 'PVEResources' || name === 'PVETree') {
                return Ext.ClassManager.get(name);
            }
            return define.apply(this, arguments);
        };
        let store;
        try {
            store = new cls({ proxy: { type: 'proxmox', url: '/api2/json/cluster/resources' } });
        } finally {
            Ext.define = define;
        }
        store.mcCluster = id;
        store.getProxy().mcCluster = id; // its own proxy (explicit: proxies get no stamp)
        return store;
    };

    // UI options of one cluster: an instance of the stock singleton's class with its own state
    // (the class keeps its defaults on the prototype). The tag style applies per datacenter.
    MC.newUIOptions = function (id) {
        let o = new MC.stock.uiOptions.self();
        o.mcCluster = id;
        o.options = { 'allowed-tags': [] };
        o.tagList = [];
        o.tagOverrides = {};
        o.serverTimeOffset = 0;
        o.tagStyle = undefined;
        o.updateTagSettings = function (style) {
            o.tagStyle = style;
            o.updateTagOverrides(o.parseTagOverrides(style?.['color-map'] ?? ''));
            Ext.ComponentQuery.query('vmselector').forEach((component) => {
                if (MC.resolve(component.mcCluster) === id) {
                    component.setUserCls(o.tagStyleClass(style, true));
                }
            });
        };
        o.updateTagOverrides = function (colors) {
            let sp = Ext.state.Manager.getProvider();
            let browserColors = o.parseTagOverrides(sp.get('colors', ''));
            o.tagOverrides = Ext.apply({}, browserColors, colors);
        };
        return o;
    };

    // Debug output, only with ?debug=1 (the stock debug switch).
    MC.debug = /[?&]debug(=1|&|$)/.test(window.location.search);
})();
