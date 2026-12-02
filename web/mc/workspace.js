// SPDX-License-Identifier: AGPL-3.0-or-later
// The workspace with several datacenters (overrides O25, O27, O28 in docs/upstream-notes.md):
// login, logout and session expiry per cluster, the stock periodic tasks (ticket renewal, version)
// run for every cluster, and the header shows the active datacenter.
(function () {

    const MC = window.MC;

    const RENEW_INTERVAL = 15 * 60 * 1000; // stock PVE.Workspace ticket renewal
    const VERSION_INTERVAL = 2 * 60 * 1000; // stock PVE.StdWorkspace version task

    // Answers that say the hub no longer holds a login for the cluster.
    const LOGIN_GONE = new Set(['pve_login_required', 'pve_auth_failed']);

    MC.installWorkspace = function () {
        Ext.define(null, {
            override: 'PVE.Workspace',

            initComponent: function () {
                let me = this;
                // the stock handler counts 401s globally and logs out of everything; here a
                // cluster's lost login logs out of that cluster (mcCheckLogin)
                Object.defineProperty(me, 'response401count', { get: () => 0, set: () => {}, configurable: true });

                // the stock ticket renewal runs for every logged-in cluster in its context (the
                // request layer turns it into a read of the hub's login info)
                let start = Ext.TaskManager.start;
                Ext.TaskManager.start = function (task) {
                    if (task && task.interval === RENEW_INTERVAL && typeof task.run === 'function') {
                        let run = task.run;
                        task.run = function () {
                            for (const c of MC.clusters.values()) {
                                MC.withCluster(c.id, run, this, arguments);
                            }
                        };
                    }
                    return start.apply(this, arguments);
                };
                try {
                    me.callParent(arguments);
                } finally {
                    Ext.TaskManager.start = start;
                }

                let check = (conn, response, options) => me.mcCheckLogin(response, options);
                Ext.Ajax.on('requestcomplete', check);
                Ext.Ajax.on('requestexception', check);
            },

            // The login of a cluster is gone (expired, revoked, PVE refused it): log out of that
            // cluster only, without asking the hub to forget a login it no longer has.
            mcCheckLogin: function (response, options) {
                let code = response && response.getResponseHeader && response.getResponseHeader('X-PVEMC-Error');
                this.mcCheckReachable(code, response, options);
                if (!LOGIN_GONE.has(code) || PVE.Utils.silenceAuthFailures) {
                    return;
                }
                let c = MC.get(options && options.mcCluster);
                if (!c || !c.loggedIn) {
                    return;
                }
                c.loggedIn = false;
                if (c.id === MC.activeId) {
                    MC.withCluster(c.id, () => this.showLogin());
                } else {
                    // a datacenter in the background: its root says "not logged in", its login
                    // window opens when it is selected
                    this.mcLoggedOut(c.id);
                }
            },

            // No node of the cluster answers (hub: pve_unreachable): the root says so until a
            // request to the cluster succeeds again.
            mcCheckReachable: function (code, response, options) {
                let c = MC.get(options && options.mcCluster);
                if (!c) {
                    return;
                }
                let unreachable = code === 'pve_unreachable';
                if (!unreachable && (code || !response || response.status >= 400 || !response.status)) {
                    return; // another error says nothing about reachability
                }
                this.mcSetReachable(c, !unreachable);
            },

            // While a cluster is unreachable its polling pauses (authOK() is false) and the hub
            // is asked every 15 s whether a node answers again (always HTTP 200, no failed
            // requests in the console).
            mcSetReachable: function (c, reachable) {
                let me = this;
                if (!!c.unreachable === !reachable) {
                    return;
                }
                c.unreachable = !reachable;
                let tree = me.down('pveResourceTree');
                if (tree && tree.mcUpdateRoot) {
                    tree.mcUpdateRoot(c.id);
                }
                if (c.unreachable && !c.probe) {
                    c.probe = setInterval(() => {
                        MC.hubCall('GET', `/hub/api/clusters/${encodeURIComponent(c.id)}/reachable`)
                            .then((r) => r && r.reachable && me.mcSetReachable(c, true))
                            .catch(() => {});
                    }, 15000);
                } else if (!c.unreachable && c.probe) {
                    clearInterval(c.probe);
                    c.probe = null;
                }
            },

            // The context cluster is logged out: login data, subtree and content go.
            mcLoggedOut: function (cid) {
                let me = this;
                MC.ctxStack.push(cid);
                try {
                    Proxmox.Utils.authClear();
                    Ext.state.Manager.clear('GuiCap');
                    Proxmox.UserName = null;
                    PVE.ClusterName = undefined;
                    let tree = me.down('pveResourceTree');
                    if (tree) {
                        tree.clearTree(cid);
                    }
                    if (MC.resolve(me.mcContentCluster) === cid) {
                        me.setContent(null);
                    }
                    // its tasks and log entries leave the merged bottom panel
                    for (const merged of [MC.tasks, MC.clusterLog]) {
                        if (merged) {
                            merged.mcDrop(cid);
                        }
                    }
                } finally {
                    MC.ctxStack.pop();
                }
            },

            // stock, plus the tree root of the cluster shows the new state
            updateLoginData: function (loginData) {
                this.callParent(arguments);
                let tree = this.down('pveResourceTree');
                if (tree && tree.mcUpdateRoot) {
                    tree.mcUpdateRoot(MC.currentId());
                }
            },

            // Logging out (or a lost login) of the context cluster: its subtree empties, its
            // content goes, and its login window opens (stock does this for the one cluster).
            showLogin: function () {
                let me = this;
                let cid = MC.currentId();
                let c = MC.get(cid);
                if (!c) {
                    return;
                }
                me.mcLoggedOut(cid);
                MC.ctxStack.push(cid);
                try {
                    if (!c.loginWindow) {
                        c.loginWindow = Ext.create('PVE.window.LoginWindow', {
                            mcCluster: cid,
                            handler: MC.bindCluster(cid, function (data) {
                                c.loginWindow = null;
                                me.updateLoginData(data);
                                let deeplink = null;
                                try {
                                    deeplink = sessionStorage.getItem('openid-deeplink');
                                    if (deeplink) {
                                        sessionStorage.removeItem('openid-deeplink');
                                    }
                                } catch {
                                    // private mode
                                }
                                if (deeplink) {
                                    Ext.History.add(deeplink);
                                }
                                Proxmox.Utils.checked_command(Ext.emptyFn); // display subscription status
                            }),
                            listeners: {
                                destroy: () => {
                                    c.loginWindow = null;
                                },
                            },
                        });
                    }
                    me.onLogin(null);
                    c.loginWindow.show();
                } finally {
                    MC.ctxStack.pop();
                }
            },
        });

        Ext.define(null, {
            override: 'PVE.StdWorkspace',

            initComponent: function () {
                let me = this;
                me.callParent(arguments);
                MC.activeListeners.push(() => me.mcActiveChanged());
            },

            // The header (user, version, Create VM/CT) follows the active datacenter.
            mcActiveChanged: function () {
                let me = this;
                me.updateUserInfo();
                me.updateVersionInfo();
                MC.updateUserMenu(me);
                let sp = Ext.state.Manager.getProvider();
                MC.withCluster(MC.ACTIVE, () => sp.fireEvent('statechange', sp, 'GuiCap', sp.get('GuiCap')));
            },

            // A datacenter you are not logged in to shows its login window instead of content.
            setContent: function (comp) {
                let me = this;
                let cid = comp ? MC.resolve(MC.clusterForNew(comp)) : null;
                let c = cid && MC.get(cid);
                if (c && !c.loggedIn) {
                    me.callParent([null]);
                    me.mcContentCluster = null;
                    MC.withCluster(cid, () => me.showLogin());
                    return;
                }
                me.mcContentCluster = cid;
                me.callParent([comp]);
            },

            onLogin: function (loginData) {
                let me = this;
                if (loginData) {
                    // the stock version task, but for every logged-in cluster (stock starts it once)
                    me.versionTask ??= Ext.TaskManager.start({
                        run: () => MC.clusters.forEach((c) => me.mcLoadVersion(c.id)),
                        interval: VERSION_INTERVAL,
                        fireOnStart: false,
                    });
                }
                me.callParent(arguments);
                if (loginData) {
                    me.mcLoadVersion(MC.currentId());
                    // stock set the user menu for this login's realm; it shows the active one's
                    if (MC.currentId() !== MC.activeId) {
                        MC.updateUserMenu(me);
                    }
                }
            },

            mcLoadVersion: function (cid) {
                let me = this;
                MC.withCluster(cid, () => {
                    if (!Proxmox.Utils.authOK()) {
                        return;
                    }
                    Proxmox.Utils.API2Request({
                        url: `/nodes/${Proxmox.NodeName}/version`,
                        method: 'GET',
                        autoErrorAlert: false,
                        success: (response) => me.updateVersionInfo(response.result.data),
                    });
                });
            },

            // the user of the active datacenter
            updateUserInfo: function () {
                MC.ctxStack.push(MC.ACTIVE);
                try {
                    return this.callParent(arguments);
                } finally {
                    MC.ctxStack.pop();
                }
            },
        });
    };
})();
