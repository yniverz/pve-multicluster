// SPDX-License-Identifier: AGPL-3.0-or-later
// PVE logins per cluster (overrides O5, O6 in docs/upstream-notes.md). The hub holds every PVE
// ticket; the browser only knows per cluster whether it is logged in, the user, caps and the
// cluster name. The stock login window and TFA window run unchanged: their requests go to the
// cluster in context, where the hub answers PVE's login paths itself.
(function () {

    const MC = window.MC;

    // Ask the hub about a cluster's login (user, caps, cluster name, node name).
    MC.loadLoginInfo = async function (c) {
        let info = await MC.hubCall('GET', `/hub/api/clusters/${encodeURIComponent(c.id)}/login-info`);
        MC.applyLoginInfo(c, info);
        return info;
    };

    MC.applyLoginInfo = function (c, info) {
        c.loggedIn = true;
        c.loggedOut = false;
        c.userName = info.username;
        c.cap = info.cap;
        c.clusterName = info.clustername || undefined;
        // without Sys.Audit the node's name is not readable; "localhost" names the node that
        // answers, which is what the stock UI's node name means
        c.nodeName = info.nodename || 'localhost';
    };

    MC.installAuth = function () {
        let U = Proxmox.Utils;

        // O5: "logged in?" is per cluster, never a cookie.
        U.authOK = function () {
            let c = MC.current();
            if (!c || c.loggedOut) {
                return c && c.loggedOut ? undefined : false;
            }
            // an unreachable cluster pauses the stock polling until it answers again
            return c.loggedIn && c.userName && !c.unreachable ? MC.TICKET : false;
        };

        // Requests of a datacenter that is not the active one are background work (polling,
        // renewal, version): their errors show on the tree root, not as dialogs.
        let api2Request = U.API2Request;
        U.API2Request = function (reqOpts) {
            let id = MC.currentId();
            if (reqOpts && id && id !== MC.activeId && reqOpts.autoErrorAlert === undefined) {
                reqOpts = Ext.apply({}, { autoErrorAlert: false }, reqOpts);
            }
            return api2Request.call(this, reqOpts);
        };

        U.setAuthData = function (data) {
            let c = MC.current();
            if (!c) {
                throw new Error('login data without a datacenter');
            }
            c.userName = data.username;
            c.loggedOut = !!data.LoggedOut;
            if (data.ticket && !data.LoggedOut) {
                c.loggedIn = true;
            }
            if (data.ticket && !data.LoggedOut) {
                c.nodeName = data.nodename || c.nodeName || 'localhost';
            }
        };

        U.authClear = function () {
            let c = MC.current();
            if (!c || c.loggedOut) {
                return;
            }
            let wasLoggedIn = c.loggedIn;
            c.loggedIn = false;
            if (wasLoggedIn) {
                // logging out of this datacenter: the hub forgets its ticket
                MC.hubCall('DELETE', `/hub/api/clusters/${encodeURIComponent(c.id)}/credentials`).catch((err) =>
                    console.warn(`logout of ${c.id}: ${err.message}`),
                );
            }
        };

        U.getStoredAuth = () => ({});

        // The login window: same window, the datacenter in its title (D2: no Proxmox branding).
        Ext.define(null, {
            override: 'PVE.window.LoginWindow',
            initComponent: function () {
                let c = MC.current();
                this.mcCluster = c && c.id;
                // with several datacenters, logging in to one is optional
                this.closable = MC.clusters.size > 1;
                this.title = Ext.String.format(gettext('{0} Login'), 'PVE Multicluster');
                if (c) {
                    this.title += ` - ${Ext.htmlEncode(c.name)}`;
                }
                this.callParent();
            },
        });

        // A request without a hub session (expired, signed out elsewhere) shows the hub login.
        // Every hub error names its code; a cluster's lost login (pve_login_required, …) is
        // handled per cluster by the workspace.
        Ext.Ajax.on('requestexception', function (conn, response) {
            let code = response && response.getResponseHeader?.('X-PVEMC-Error');
            if (response && response.status === 401 && (!code || code === 'unauthorized')) {
                MC.hubSessionLost();
            }
        });
    };

    let lost = false;
    MC.hubSessionLost = function () {
        if (lost) {
            return;
        }
        lost = true;
        PVE.Utils.silenceAuthFailures = true;
        MC.showHubLogin({ reloadAfter: true });
    };
})();
