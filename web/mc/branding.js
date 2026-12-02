// SPDX-License-Identifier: AGPL-3.0-or-later
// Branding (D2, override O10): the header says "PVE MultiCluster" where the stock UI shows the
// Proxmox logo, and the active datacenter's PVE version where it shows its own version. No
// Proxmox logo is used anywhere.
(function () {

    const MC = window.MC;

    MC.PRODUCT = 'PVE MultiCluster';

    // The header's logo: the mark (also the favicon) and "PVE MultiCluster" with an orange M and C.
    MC.wordmarkHtml = () =>
        '<img class="mc-logo" src="/mc/favicon.svg" alt="">' +
        '<span class="mc-wordmark">PVE <span class="mc-o">M</span>ulti<span class="mc-o">C</span>luster</span>';

    MC.installBranding = function () {
        Ext.define(null, {
            override: 'PVE.Workspace',
            title: MC.PRODUCT,
        });

        Ext.define(null, {
            override: 'PVE.StdWorkspace',

            initComponent: function () {
                this.callParent(arguments);
                // the header's logo (not rendered yet) becomes the product name
                let logo = this.down('proxmoxLogoSvg');
                if (logo) {
                    let header = logo.ownerCt;
                    let pos = header.items.indexOf(logo);
                    header.remove(logo, true);
                    header.insert(pos, {
                        xtype: 'component',
                        itemId: 'mcProduct',
                        cls: 'mc-product',
                        html: MC.wordmarkHtml(),
                    });
                }
                // no version until a datacenter reported one (stock: "Virtual Environment")
                let version = this.query('#versioninfo')[0];
                if (version) {
                    version.html = '';
                }
            },

            // "PVE <version>" of the active datacenter; the stock "new UI version, reload"
            // notice does not apply (the bundled UI does not change with a cluster's upgrade)
            updateVersionInfo: function (versionInfo) {
                let ui = this.query('#versioninfo')[0];
                if (!ui) {
                    return;
                }
                if (versionInfo) {
                    PVE.VersionInfo ??= versionInfo; // of the context cluster
                }
                let active = MC.get(MC.activeId);
                let v = active && active.versionInfo;
                ui.update(v ? `PVE ${Ext.htmlEncode(v.version)}` : '');
                ui.updateLayout();
            },
        });
    };
})();
