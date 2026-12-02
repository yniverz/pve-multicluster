// SPDX-License-Identifier: AGPL-3.0-or-later
// The cluster context of components, stores and callbacks (overrides O20, O22, O23 in
// docs/upstream-notes.md). Every component, store and proxy records the cluster it was created
// in (`mcCluster`); its events, handlers and deferred calls run in that cluster's context, so the
// per-cluster globals and the request layer see the right cluster without changes to stock code.
(function () {

    const MC = window.MC;

    // Run fn with the cluster pushed on the context stack (callParent must stay in the method
    // itself, so the overrides below push and pop around it).
    const push = (id) => MC.ctxStack.push(id);
    const pop = () => MC.ctxStack.pop();

    // The cluster a new component belongs to: explicit, its tree node's, its owner's (pickers,
    // tools), the context's; with no context MC.UNKNOWN (the active datacenter until the component
    // is added to a container, whose cluster it then takes: headers and titles are created
    // lazily at render time).
    const OWNER_KEYS = ['ownerCt', 'ownerCmp', 'pickerField', 'toolOwner', 'floatParent'];
    MC.clusterForNew = function (config) {
        if (config) {
            if (config.mcCluster) {
                return config.mcCluster;
            }
            let sel = config.pveSelNode;
            let id = sel && sel.data && sel.data.mcCluster;
            if (id) {
                return id;
            }
            for (const key of OWNER_KEYS) {
                let owner = config[key];
                if (owner && owner.mcCluster && owner.mcCluster !== MC.UNKNOWN) {
                    return owner.mcCluster;
                }
            }
        }
        return MC.contextId() || MC.UNKNOWN;
    };

    // A component without a cluster takes its container's, and passes it on to its parts (child
    // items, docked items, stores) that have none either.
    MC.adoptCluster = function (comp, id) {
        if (!id || id === MC.UNKNOWN) {
            return;
        }
        let visit = function (c) {
            if (!c || c.mcCluster !== MC.UNKNOWN) {
                return;
            }
            c.mcCluster = id;
            let store = c.getStore && c.store && c.getStore();
            if (store && store.mcCluster === MC.UNKNOWN) {
                store.mcCluster = id;
            }
            for (const child of c.getRefItems ? c.getRefItems(true) : []) {
                visit(child);
            }
        };
        visit(comp);
    };

    // The cluster of an object that may carry one (component, store, proxy, record).
    MC.clusterOf = function (obj) {
        if (!obj || typeof obj !== 'object') {
            return null;
        }
        if (obj.mcCluster) {
            return obj.mcCluster;
        }
        if (obj.isModel && obj.data && obj.data.mcCluster) {
            return obj.data.mcCluster;
        }
        return null;
    };

    // Events fire in the cluster of the object that fires them. A new function per class: Ext
    // keeps the overridden method (callParent's target) on the function object.
    let fireInCluster = function () {
        return {
            fireEventArgs: function (eventName, args) {
                let id = this.mcCluster;
                if (!id) {
                    return this.callParent(arguments);
                }
                push(id);
                try {
                    return this.callParent(arguments);
                } finally {
                    pop();
                }
            },
        };
    };

    MC.installContext = function () {
        // O20: components record their cluster at construction; their child items, stores and
        // proxies are created inside the constructor and inherit it.
        Ext.define(null, {
            override: 'Ext.Component',
            constructor: function (config) {
                let id = MC.clusterForNew(config);
                // a window opened from a global component (task list, header) belongs to the
                // datacenter active now, not to whichever is active later
                if ((id === MC.ACTIVE || id === MC.UNKNOWN) && this.isWindow && MC.activeId && !MC.buildingWorkspace) {
                    if (id === MC.UNKNOWN && MC.workspace) {
                        MC.noteFallback('window', config && (config.xtype || config.title));
                    }
                    id = MC.activeId;
                }
                this.mcCluster = id;
                push(id);
                try {
                    return this.callParent(arguments);
                } finally {
                    pop();
                }
            },
        });

        // a component added to a container without a cluster of its own takes the container's
        Ext.define(null, {
            override: 'Ext.Component',
            onAdded: function (container) {
                if (this.mcCluster === MC.UNKNOWN && container) {
                    MC.adoptCluster(this, container.mcCluster);
                }
                return this.callParent(arguments);
            },
        });

        // O23: stores record the cluster they were created in. Proxies do not: a model's proxy
        // is created on first use and shared by every store of that model, so a request takes
        // the cluster of the store it loads (or the context), unless the proxy has an explicit
        // cluster (the per-cluster resource stores).
        Ext.define(null, {
            override: 'Ext.data.AbstractStore',
            constructor: function () {
                let id = MC.contextId();
                if (id) {
                    this.mcCluster = id;
                }
                return this.callParent(arguments);
            },
        });
        // requests of a proxy: its own cluster, else that of the store it loads
        Ext.define(null, {
            override: 'Ext.data.proxy.Ajax',
            sendRequest: function (request) {
                let id = this.mcCluster;
                if (!id) {
                    let op = request.getOperation && request.getOperation();
                    id = MC.clusterOf(op && op.getInternalScope && op.getInternalScope());
                }
                if (!id) {
                    return this.callParent(arguments);
                }
                push(id);
                try {
                    return this.callParent(arguments);
                } finally {
                    pop();
                }
            },
        });

        // O22: events of components, stores, proxies and other observables run in their cluster.
        // The mixin's methods are copied into some classes, so those get the override too.
        for (const cls of ['Ext.mixin.Observable', 'Ext.Component', 'Ext.data.AbstractStore', 'Ext.data.proxy.Proxy']) {
            Ext.define(null, Ext.apply({ override: cls }, fireInCluster()));
        }

        // Handlers called through Ext.callback (buttons, menu items, tools, triggers, action
        // columns) run in the cluster of the component that calls them.
        let callback = Ext.callback;
        Ext.callback = function (fn, scope, args, delay, caller, defaultScope) {
            let id = MC.clusterOf(caller) || MC.clusterOf(scope);
            if (!id) {
                return callback.apply(this, arguments);
            }
            push(id);
            try {
                return callback.apply(this, arguments);
            } finally {
                pop();
            }
        };

        // Deferred calls (Ext.defer, Ext.util.DelayedTask, store polling) keep the context they
        // were scheduled in.
        let defer = Ext.Function.defer;
        let deferInContext = function (fn, millis, scope, args, appendArgs) {
            let id = MC.contextId();
            if (id && typeof fn === 'function') {
                let orig = fn;
                fn = function () {
                    push(id);
                    try {
                        return orig.apply(this, arguments);
                    } finally {
                        pop();
                    }
                };
            }
            return defer.call(this, fn, millis, scope, args, appendArgs);
        };
        Ext.Function.defer = deferInContext;
        Ext.defer = deferInContext;

        // Modal windows: code without a context while one is open belongs to its cluster.
        Ext.define(null, {
            override: 'Ext.window.Window',
            afterShow: function () {
                if (this.modal && !MC.modal.includes(this)) {
                    MC.modal.push(this);
                }
                return this.callParent(arguments);
            },
            onHide: function () {
                MC.modal = MC.modal.filter((w) => w !== this);
                return this.callParent(arguments);
            },
            doDestroy: function () {
                MC.modal = MC.modal.filter((w) => w !== this);
                return this.callParent(arguments);
            },
        });
    };
})();
