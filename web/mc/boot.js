// SPDX-License-Identifier: AGPL-3.0-or-later
// Start-up: install the overrides, sign in to the hub, load the datacenters, then start the
// stock workspace (what the stock index page does with Ext.create('PVE.StdWorkspace')).
(function () {

    const MC = window.MC;

    Ext.History.fieldid = 'x-history-field';

    MC.installGlobals();
    MC.installCapState();
    MC.installContext();
    MC.installRequestLayer();
    MC.installAuth();
    MC.installBranding();
    MC.defineTree();
    MC.installWorkspace();
    MC.installGlobalParts();
    MC.installAdmin();
    MC.defineHubWindows();

    // The user menu gets "Sign out of hub" below the stock "Logout" (which logs out of the
    // datacenter only).
    Ext.define(null, {
        override: 'PVE.StdWorkspace',
        initComponent: function () {
            this.callParent(arguments);
            let user = this.query('#userinfo')[0];
            let menu = user && user.getMenu();
            if (menu) {
                menu.add({
                    itemId: 'mcSignOut',
                    iconCls: 'fa fa-fw fa-power-off',
                    text: gettext('Sign out of hub'),
                    handler: () => MC.signOutOfHub(),
                });
            }
        },
    });

    // OpenID realm logins come back as /?openid=<code>&cluster=<id> (the hub finished the
    // login); the stock window's deep link is restored like after a stock OpenID login.
    let openIDReturn = function () {
        let url = new URL(window.location.href);
        let code = url.searchParams.get('openid');
        if (!code) {
            return null;
        }
        let cluster = url.searchParams.get('cluster');
        url.searchParams.delete('openid');
        url.searchParams.delete('cluster');
        window.history.replaceState(null, '', url.pathname + url.search + url.hash);
        let deeplink = null;
        try {
            deeplink = sessionStorage.getItem('openid-deeplink');
            sessionStorage.removeItem('openid-deeplink');
        } catch {
            // private mode
        }
        return { code, cluster, deeplink };
    };

    MC.start = async function () {
        let openid = openIDReturn();
        let session = await MC.loadSession();
        if (!session) {
            await MC.showHubLogin();
            session = await MC.loadSession();
        }
        for (const view of session.clusters) {
            MC.clusters.set(view.id, new MC.ClusterState(view));
        }
        if (MC.clusters.size === 0) {
            Ext.Msg.show({
                title: MC.PRODUCT,
                message: gettext('No datacenter is connected to this hub yet.'),
                icon: Ext.Msg.INFO,
                buttons: [],
                closable: false,
            });
            return;
        }
        MC.setActive(MC.clusters.keys().next().value);
        await Promise.all(
            [...MC.clusters.values()]
                .filter((c) => c.view.credential && c.view.credential.mode)
                .map((c) =>
                    MC.loadLoginInfo(c).catch((err) => {
                        if (err.code === 'pve_unreachable') {
                            c.unreachableAtStart = true;
                        } else if (err.code !== 'pve_login_required') {
                            console.warn(`login state of ${c.id}: ${err.message}`);
                        }
                    }),
                ),
        );
        if (openid && openid.code !== 'ok') {
            Ext.Msg.alert(gettext('Error'), gettext('OpenID login failed, please try again'));
        } else if (openid && openid.deeplink) {
            Ext.History.add(openid.deeplink);
        }
        // the workspace and its header belong to whichever datacenter is active
        MC.buildingWorkspace = true;
        try {
            MC.workspace = MC.withCluster(MC.ACTIVE, () => Ext.create('PVE.StdWorkspace'));
        } finally {
            MC.buildingWorkspace = false;
        }
        for (const c of MC.clusters.values()) {
            if (c.unreachableAtStart) {
                MC.workspace.mcSetReachable(c, false);
            }
        }
    };

    Ext.onReady(() => {
        MC.start().catch((err) => {
            console.error(err);
            Ext.Msg.alert(gettext('Error'), Ext.htmlEncode(err.message || String(err)));
        });
    });
})();
