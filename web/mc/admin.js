// SPDX-License-Identifier: AGPL-3.0-or-later
// Hub administration in the stock style (Phase 4): datacenters, hub users, settings and the audit
// log in one window, opened from the user menu (admins); the own hub password for every user with
// one. Edit windows are the stock Proxmox.window.Edit, submitting to the hub API instead of PVE.
(function () {

    const MC = window.MC;

    let alertError = function (err) {
        Ext.Msg.alert(gettext('Error'), Ext.htmlEncode(err && err.message ? err.message : String(err)));
    };

    let yesNo = (v) => (v ? Proxmox.Utils.yesText : Proxmox.Utils.noText);

    MC.installAdmin = function () {
        // A stock edit window whose submit goes to the hub API (JSON, hub CSRF). Subclasses set
        // hubMethod/hubUrl and may turn the form values into the body (hubBody).
        Ext.define('MC.window.HubEdit', {
            extend: 'Proxmox.window.Edit',

            url: '/hub', // unused (no load); Proxmox.window.Edit requires one
            hubMethod: 'POST',
            hubUrl: undefined,
            hubBody: (values) => values,
            onHubDone: Ext.emptyFn,

            submit: function () {
                let me = this;
                let form = me.formPanel.getForm();
                let body = me.hubBody(me.getValues());
                if (body === null) {
                    return; // the subclass reported a problem
                }
                me.mask(gettext('Please wait...'));
                MC.hubCall(me.hubMethod, me.hubUrl, body)
                    .then((data) => {
                        me.unmask();
                        me.onHubDone(data);
                        me.close();
                    })
                    .catch((err) => {
                        me.unmask();
                        if (err.fields && Object.keys(err.fields).length) {
                            form.markInvalid(err.fields);
                        }
                        alertError(err);
                    });
            },
        });

        // --- Datacenters ---

        Ext.define('MC.window.DatacenterEdit', {
            extend: 'MC.window.HubEdit',

            subject: gettext('Datacenter'),
            width: 620,
            onlineHelp: undefined,

            initComponent: function () {
                let me = this;
                let view = me.view; // undefined when adding
                me.isCreate = !view;
                me.isAdd = !view;
                me.hubMethod = view ? 'PUT' : 'POST';
                me.hubUrl = view ? `/hub/api/clusters/${encodeURIComponent(view.id)}` : '/hub/api/clusters';

                let probe = function (btn) {
                    let win = btn.up('window');
                    let urls = splitLines(win.down('[name=nodes]').getValue());
                    if (!urls.length) {
                        return;
                    }
                    win.mask(gettext('Please wait...'));
                    Promise.all(urls.map((url) => MC.hubCall('POST', '/hub/api/clusters/probe', { url })))
                        .then((infos) => {
                            win.unmask();
                            win.down('[name=fingerprints]').setValue(infos.map((i) => i.fingerprint).join('\n'));
                            let trusted = infos.every((i) => i.trustedBySystem);
                            win.down('#probeInfo').setValue(
                                infos
                                    .map(
                                        (i, n) =>
                                            `${Ext.htmlEncode(urls[n])}: ${Ext.htmlEncode(i.subject)}` +
                                            (i.trustedBySystem ? ` (${gettext('trusted by the system')})` : ''),
                                    )
                                    .join('<br>') +
                                    '<br>' +
                                    (trusted
                                        ? gettext('The certificates are trusted by the system; the fingerprints may be left empty.')
                                        : gettext('Compare the fingerprints with each node (Node → System → Certificates) before you continue.')),
                            );
                        })
                        .catch((err) => {
                            win.unmask();
                            alertError(err);
                        });
                };

                me.items = {
                    xtype: 'inputpanel',
                    column1: [
                        {
                            xtype: view ? 'displayfield' : 'textfield',
                            name: 'id',
                            fieldLabel: 'ID',
                            value: view ? view.id : '',
                            allowBlank: false,
                            regex: /^[a-z0-9][a-z0-9-]{0,31}$/,
                            regexText: gettext('1-32 characters of a-z, 0-9 and -'),
                            submitValue: true,
                        },
                    ],
                    column2: [
                        {
                            xtype: 'textfield',
                            name: 'name',
                            fieldLabel: gettext('Name'),
                            value: view ? view.name : '',
                            allowBlank: false,
                        },
                    ],
                    columnB: [
                        {
                            xtype: 'textarea',
                            name: 'nodes',
                            fieldLabel: gettext('Nodes'),
                            emptyText: 'https://192.0.2.10:8006',
                            value: view ? view.nodes.join('\n') : '',
                            allowBlank: false,
                            height: 80,
                        },
                        {
                            xtype: 'button',
                            text: gettext('Get fingerprints'),
                            margin: '0 0 5 105',
                            handler: probe,
                        },
                        {
                            xtype: 'textarea',
                            name: 'fingerprints',
                            fieldLabel: gettext('Fingerprints'),
                            emptyText: gettext('SHA-256, one per node in the same order; empty: trusted by the system'),
                            value: view ? view.nodes.map((n) => view.fingerprints[n] || '').join('\n') : '',
                            height: 80,
                        },
                        {
                            xtype: 'displayfield',
                            itemId: 'probeInfo',
                            fieldLabel: ' ',
                            labelSeparator: '',
                            value: view
                                ? gettext('A changed node address drops every user\'s login to this datacenter.')
                                : '',
                        },
                        {
                            xtype: 'textarea',
                            name: 'consentText',
                            fieldLabel: gettext('Consent Text'),
                            emptyText: gettext('Shown before the login to this datacenter (Markdown)'),
                            value: view ? view.consentText || '' : '',
                            height: 60,
                        },
                    ],
                };
                me.callParent();
            },

            hubBody: function (values) {
                let me = this;
                let urls = splitLines(values.nodes);
                let fps = (values.fingerprints || '').split('\n').map((l) => l.trim());
                return {
                    id: me.view ? me.view.id : values.id,
                    name: values.name,
                    nodes: urls.map((url, i) => ({ url, fingerprint: fps[i] || '' })),
                    consentText: values.consentText || '',
                };
            },
        });

        let splitLines = (text) =>
            String(text || '')
                .split('\n')
                .map((l) => l.trim())
                .filter((l) => l);

        Ext.define('MC.admin.Datacenters', {
            extend: 'Ext.grid.Panel',
            alias: 'widget.mcAdminDatacenters',

            title: gettext('Datacenters'),
            iconCls: 'fa fa-server',

            initComponent: function () {
                let me = this;
                me.store = Ext.create('Ext.data.Store', {
                    fields: ['id', 'name', 'nodes', 'fingerprints', 'version', 'credential', 'consentText'],
                    proxy: { type: 'memory' },
                });
                let sel = () => me.getSelection()[0];
                let edit = () => {
                    let rec = sel();
                    if (rec) {
                        Ext.create('MC.window.DatacenterEdit', {
                            autoShow: true,
                            view: rec.data,
                            onHubDone: () => me.reload(true),
                        });
                    }
                };
                let move = (delta) => {
                    let rec = sel();
                    if (!rec) {
                        return;
                    }
                    let ids = me.store.getRange().map((r) => r.data.id);
                    let i = ids.indexOf(rec.data.id);
                    let j = i + delta;
                    if (j < 0 || j >= ids.length) {
                        return;
                    }
                    [ids[i], ids[j]] = [ids[j], ids[i]];
                    MC.hubCall('PUT', '/hub/api/cluster-order', { ids })
                        .then(() => me.reload(true, rec.data.id))
                        .catch(alertError);
                };
                Ext.apply(me, {
                    tbar: [
                        {
                            text: gettext('Add'),
                            handler: () =>
                                Ext.create('MC.window.DatacenterEdit', {
                                    autoShow: true,
                                    onHubDone: () => me.reload(true),
                                }),
                        },
                        { text: gettext('Edit'), itemId: 'edit', disabled: true, handler: edit },
                        {
                            text: gettext('Remove'),
                            itemId: 'remove',
                            disabled: true,
                            handler: () => {
                                let rec = sel();
                                Ext.Msg.confirm(
                                    gettext('Confirm'),
                                    Ext.String.format(
                                        gettext('Remove datacenter {0}? Every user\'s login to it is dropped.'),
                                        `'${Ext.htmlEncode(rec.data.name)}'`,
                                    ),
                                    (btn) => {
                                        if (btn === 'yes') {
                                            MC.hubCall('DELETE', `/hub/api/clusters/${encodeURIComponent(rec.data.id)}`)
                                                .then(() => me.reload(true))
                                                .catch(alertError);
                                        }
                                    },
                                );
                            },
                        },
                        '-',
                        { text: gettext('Up'), itemId: 'up', iconCls: 'fa fa-fw fa-arrow-up', disabled: true, handler: () => move(-1) },
                        { text: gettext('Down'), itemId: 'down', iconCls: 'fa fa-fw fa-arrow-down', disabled: true, handler: () => move(1) },
                    ],
                    columns: [
                        { header: gettext('Name'), dataIndex: 'name', flex: 1, renderer: Ext.htmlEncode },
                        { header: 'ID', dataIndex: 'id', width: 120, renderer: Ext.htmlEncode },
                        {
                            header: gettext('Nodes'),
                            dataIndex: 'nodes',
                            flex: 2,
                            renderer: (v, md, rec) =>
                                (v || [])
                                    .map((n) => Ext.htmlEncode(n) + (rec.data.fingerprints[n] ? ' <i class="fa fa-lock" data-qtip="' + gettext('Pinned fingerprint') + '"></i>' : ''))
                                    .join(', '),
                        },
                        {
                            header: gettext('Version'),
                            dataIndex: 'version',
                            width: 90,
                            renderer: (v) => (v ? Ext.htmlEncode(v.version) : ''),
                        },
                        {
                            header: gettext('Your login'),
                            dataIndex: 'credential',
                            width: 160,
                            renderer: (v) => (v && v.mode ? Ext.htmlEncode(v.pveUser || v.mode) : '-'),
                        },
                    ],
                    listeners: {
                        itemdblclick: edit,
                        selectionchange: (sm, selected) => {
                            let none = !selected.length;
                            for (const id of ['edit', 'remove', 'up', 'down']) {
                                me.down(`#${id}`).setDisabled(none);
                            }
                        },
                    },
                });
                me.callParent();
                me.reload(false);
            },

            reload: function (changed, select) {
                let me = this;
                if (changed) {
                    me.up('window').mcChanged = true;
                }
                MC.hubCall('GET', '/hub/api/clusters')
                    .then((views) => {
                        me.store.loadData(views || []);
                        let rec = select && me.store.getById(select);
                        if (rec) {
                            me.setSelection(rec);
                        }
                    })
                    .catch(alertError);
            },
        });

        // --- Hub users ---

        Ext.define('MC.window.HubUserEdit', {
            extend: 'MC.window.HubEdit',

            subject: gettext('User'),
            width: 450,

            initComponent: function () {
                let me = this;
                let user = me.user; // undefined when adding
                me.isCreate = !user;
                me.isAdd = !user;
                me.hubMethod = user ? 'PUT' : 'POST';
                me.hubUrl = user ? `/hub/api/users/${user.id}` : '/hub/api/users';
                me.items = {
                    xtype: 'inputpanel',
                    items: [
                        {
                            xtype: user ? 'displayfield' : 'textfield',
                            name: 'username',
                            fieldLabel: gettext('User name'),
                            value: user ? user.username : '',
                            allowBlank: false,
                        },
                        {
                            xtype: 'textfield',
                            inputType: 'password',
                            name: 'password',
                            fieldLabel: user ? gettext('New password') : gettext('Password'),
                            emptyText: user ? gettext('unchanged') : '',
                            allowBlank: !!user,
                            minLength: 10,
                        },
                        {
                            xtype: 'textfield',
                            inputType: 'password',
                            name: 'confirm',
                            fieldLabel: gettext('Confirm password'),
                            allowBlank: !!user,
                            submitValue: false,
                            validator: function (v) {
                                return v === this.up('form').down('[name=password]').getValue()
                                    ? true
                                    : gettext('Passwords do not match');
                            },
                        },
                        {
                            xtype: 'proxmoxcheckbox',
                            name: 'admin',
                            fieldLabel: gettext('Hub admin'),
                            value: user ? user.admin : false,
                            uncheckedValue: 0,
                        },
                    ],
                };
                me.callParent();
            },

            hubBody: function (values) {
                let me = this;
                let body = { admin: !!values.admin && values.admin !== '0' };
                if (values.password) {
                    body.password = values.password;
                }
                if (!me.user) {
                    body.username = values.username;
                }
                return body;
            },
        });

        Ext.define('MC.admin.Users', {
            extend: 'Ext.grid.Panel',
            alias: 'widget.mcAdminUsers',

            title: gettext('Users'),
            iconCls: 'fa fa-user',

            initComponent: function () {
                let me = this;
                me.store = Ext.create('Ext.data.Store', {
                    fields: ['id', 'username', 'admin', 'password', 'oidc', 'breakGlass', 'createdAt'],
                    proxy: { type: 'memory' },
                });
                let sel = () => me.getSelection()[0];
                let edit = () => {
                    let rec = sel();
                    if (rec) {
                        Ext.create('MC.window.HubUserEdit', { autoShow: true, user: rec.data, onHubDone: () => me.reload() });
                    }
                };
                Ext.apply(me, {
                    tbar: [
                        {
                            text: gettext('Add'),
                            handler: () => Ext.create('MC.window.HubUserEdit', { autoShow: true, onHubDone: () => me.reload() }),
                        },
                        { text: gettext('Edit'), itemId: 'edit', disabled: true, handler: edit },
                        {
                            text: gettext('Remove'),
                            itemId: 'remove',
                            disabled: true,
                            handler: () => {
                                let rec = sel();
                                let self = MC.hub.user && rec.data.id === MC.hub.user.id;
                                let msg = Ext.String.format(gettext('Remove hub user {0}?'), `'${Ext.htmlEncode(rec.data.username)}'`);
                                if (self) {
                                    msg += ' ' + gettext('This is you: you will be signed out.');
                                }
                                Ext.Msg.confirm(gettext('Confirm'), msg, (btn) => {
                                    if (btn === 'yes') {
                                        MC.hubCall('DELETE', `/hub/api/users/${rec.data.id}`)
                                            .then(() => (self ? window.location.reload() : me.reload()))
                                            .catch(alertError);
                                    }
                                });
                            },
                        },
                    ],
                    columns: [
                        { header: gettext('User name'), dataIndex: 'username', flex: 1, renderer: Ext.htmlEncode },
                        { header: gettext('Hub admin'), dataIndex: 'admin', width: 90, renderer: yesNo },
                        { header: gettext('Password'), dataIndex: 'password', width: 90, renderer: yesNo },
                        { header: gettext('Single sign-on'), dataIndex: 'oidc', width: 110, renderer: yesNo },
                        {
                            header: gettext('Break-glass'),
                            dataIndex: 'breakGlass',
                            width: 100,
                            renderer: (v) => (v ? Proxmox.Utils.yesText : ''),
                        },
                        {
                            header: gettext('Created'),
                            dataIndex: 'createdAt',
                            width: 150,
                            renderer: (v) => (v ? Ext.Date.format(new Date(v), 'Y-m-d H:i') : ''),
                        },
                    ],
                    listeners: {
                        itemdblclick: edit,
                        activate: () => me.reload(),
                        selectionchange: (sm, selected) => {
                            me.down('#edit').setDisabled(!selected.length);
                            me.down('#remove').setDisabled(!selected.length);
                        },
                    },
                });
                me.callParent();
                me.reload();
            },

            reload: function () {
                let me = this;
                MC.hubCall('GET', '/hub/api/users')
                    .then((users) => me.store.loadData(users || []))
                    .catch(alertError);
            },
        });

        // --- Settings ---

        Ext.define('MC.admin.Settings', {
            extend: 'Ext.panel.Panel',
            alias: 'widget.mcAdminSettings',

            title: gettext('Settings'),
            iconCls: 'fa fa-gear',
            scrollable: true,
            bodyPadding: 10,

            initComponent: function () {
                let me = this;
                me.items = [
                    {
                        xtype: 'form',
                        itemId: 'form',
                        border: false,
                        items: [
                            {
                                xtype: 'textarea',
                                name: 'consentText',
                                fieldLabel: gettext('Consent Text'),
                                emptyText: gettext('Shown before the hub login (Markdown)'),
                                labelWidth: 160,
                                width: '100%',
                                height: 100,
                            },
                        ],
                        buttons: [
                            {
                                text: gettext('Save'),
                                handler: () => {
                                    let v = me.down('[name=consentText]').getValue();
                                    MC.hubCall('PUT', '/hub/api/settings', { consentText: v })
                                        .then(() => Ext.toast({ html: gettext('Saved'), align: 't' }))
                                        .catch(alertError);
                                },
                            },
                        ],
                    },
                    {
                        xtype: 'grid',
                        itemId: 'startup',
                        title: gettext('Startup configuration (environment variables or flags of the hub; read-only)'),
                        margin: '10 0 0 0',
                        disableSelection: true,
                        store: { fields: ['key', 'value'], proxy: { type: 'memory' } },
                        columns: [
                            { header: gettext('Setting'), dataIndex: 'key', width: 220 },
                            { header: gettext('Value'), dataIndex: 'value', flex: 1, renderer: Ext.htmlEncode },
                        ],
                    },
                ];
                me.callParent();
                MC.hubCall('GET', '/hub/api/settings')
                    .then((s) => {
                        me.down('[name=consentText]').setValue(s.consentText || '');
                        me.down('#startup').getStore().loadData(MC.startupRows(s.startup || {}));
                    })
                    .catch(alertError);
            },
        });

        // --- Audit log ---

        Ext.define('MC.admin.Audit', {
            extend: 'Ext.grid.Panel',
            alias: 'widget.mcAdminAudit',

            title: gettext('Audit log'),
            iconCls: 'fa fa-list',

            initComponent: function () {
                let me = this;
                me.store = Ext.create('Ext.data.Store', {
                    fields: ['id', 'at', 'username', 'action', 'cluster', 'pveUser', 'method', 'path', 'status', 'detail', 'client'],
                    proxy: { type: 'memory' },
                });
                Ext.apply(me, {
                    tbar: [
                        {
                            xtype: 'textfield',
                            itemId: 'q',
                            emptyText: gettext('Search'),
                            width: 200,
                            listeners: { change: { fn: () => me.reload(), buffer: 400 } },
                        },
                        {
                            xtype: 'combobox',
                            itemId: 'cluster',
                            emptyText: gettext('All datacenters'),
                            width: 180,
                            editable: false,
                            // names are admin input: the stock list template does not encode
                            store: [['', gettext('All datacenters')]].concat(
                                [...MC.clusters.values()].map((c) => [c.id, Ext.htmlEncode(c.name)]),
                            ),
                            listeners: { change: () => me.reload() },
                        },
                        {
                            xtype: 'checkbox',
                            itemId: 'failed',
                            boxLabel: gettext('Failed only'),
                            listeners: { change: () => me.reload() },
                        },
                        '->',
                        { text: gettext('Reload'), handler: () => me.reload() },
                        { text: gettext('Older'), itemId: 'older', handler: () => me.reload(true) },
                    ],
                    columns: [
                        {
                            header: gettext('Time'),
                            dataIndex: 'at',
                            width: 140,
                            renderer: (v) => Ext.Date.format(new Date(v), 'M d H:i:s'),
                        },
                        { header: gettext('User name'), dataIndex: 'username', width: 110, renderer: Ext.htmlEncode },
                        { header: gettext('Action'), dataIndex: 'action', width: 120, renderer: Ext.htmlEncode },
                        { header: gettext('Datacenter'), dataIndex: 'cluster', width: 100, renderer: (v) => (v ? MC.renderCluster(v) : '') },
                        { header: 'PVE ' + gettext('User'), dataIndex: 'pveUser', width: 120, renderer: Ext.htmlEncode },
                        {
                            header: gettext('Request'),
                            dataIndex: 'path',
                            flex: 2,
                            renderer: (v, md, rec) => (v ? Ext.htmlEncode(`${rec.data.method} ${v}`) : ''),
                        },
                        { header: gettext('Status'), dataIndex: 'status', width: 70, renderer: (v) => v || '' },
                        { header: gettext('Detail'), dataIndex: 'detail', flex: 1, renderer: Ext.htmlEncode },
                        { header: gettext('Client'), dataIndex: 'client', width: 110, renderer: Ext.htmlEncode },
                    ],
                    viewConfig: {
                        getRowClass: (rec) => (rec.data.status >= 400 || /failed/.test(rec.data.action) ? 'proxmox-invalid-row' : ''),
                    },
                    listeners: {
                        activate: () => me.reload(),
                    },
                });
                me.callParent();
                me.reload();
            },

            // the newest entries for the filter; older: the page before the oldest shown
            reload: function (older) {
                let me = this;
                let params = new URLSearchParams({ limit: '200' });
                let q = me.down('#q').getValue();
                let cluster = me.down('#cluster').getValue();
                if (q) {
                    params.set('q', q);
                }
                if (cluster) {
                    params.set('cluster', cluster);
                }
                if (me.down('#failed').getValue()) {
                    params.set('failed', '1');
                }
                if (older) {
                    let last = me.store.last();
                    if (!last) {
                        return;
                    }
                    params.set('before', String(last.data.id));
                }
                MC.hubCall('GET', `/hub/api/audit?${params}`)
                    .then((list) => {
                        list = list || [];
                        if (older) {
                            me.store.add(list);
                        } else {
                            me.store.loadData(list);
                        }
                        me.down('#older').setDisabled(list.length < 200);
                    })
                    .catch(alertError);
            },
        });

        // --- The administration window ---

        Ext.define('MC.window.HubAdmin', {
            extend: 'Ext.window.Window',

            title: gettext('Hub Administration'),
            width: 1000,
            height: 600,
            modal: true,
            layout: 'fit',
            items: {
                xtype: 'tabpanel',
                items: [{ xtype: 'mcAdminDatacenters' }, { xtype: 'mcAdminUsers' }, { xtype: 'mcAdminSettings' }, { xtype: 'mcAdminAudit' }],
            },
            listeners: {
                // the datacenters in the tree change only with a reload
                close: function (win) {
                    if (!win.mcChanged) {
                        return;
                    }
                    Ext.Msg.confirm(
                        gettext('Datacenters changed'),
                        gettext('Reload the page to show the changed datacenters?'),
                        (btn) => btn === 'yes' && window.location.reload(),
                    );
                },
            },
        });

        // --- Own hub password ---

        Ext.define('MC.window.HubPassword', {
            extend: 'MC.window.HubEdit',

            title: gettext('Change Hub Password'),
            width: 420,
            hubMethod: 'PUT',
            hubUrl: '/hub/api/session/password',
            isCreate: true,
            submitText: gettext('OK'),

            items: {
                xtype: 'inputpanel',
                items: [
                    {
                        xtype: 'textfield',
                        inputType: 'password',
                        name: 'current',
                        fieldLabel: gettext('Your current password'),
                        allowBlank: false,
                    },
                    {
                        xtype: 'textfield',
                        inputType: 'password',
                        name: 'password',
                        fieldLabel: gettext('New password'),
                        allowBlank: false,
                        minLength: 10,
                    },
                    {
                        xtype: 'textfield',
                        inputType: 'password',
                        name: 'confirm',
                        fieldLabel: gettext('Confirm password'),
                        allowBlank: false,
                        submitValue: false,
                        validator: function (v) {
                            return v === this.up('form').down('[name=password]').getValue() ? true : gettext('Passwords do not match');
                        },
                    },
                ],
            },

            onHubDone: () => Ext.toast({ html: gettext('Password changed; other sessions were signed out.'), align: 't' }),
        });

        // About: version, licence, source code, bundled packages and their licences.
        Ext.define('MC.window.About', {
            extend: 'Ext.window.Window',
            title: Ext.String.format(gettext('About {0}'), MC.PRODUCT),
            width: 520,
            modal: true,
            bodyPadding: 10,
            scrollable: true,
            maxHeight: 500,
            initComponent: function () {
                let me = this;
                me.html = gettext('Loading...');
                me.callParent();
                MC.hubCall('GET', '/hub/api/about')
                    .then((a) => {
                        let rows = [
                            `<b>${Ext.htmlEncode(a.name)}</b> ${Ext.htmlEncode(a.version)}`,
                            MC.sourceLinkHtml(a),
                            gettext('Not affiliated with or endorsed by Proxmox Server Solutions GmbH. Proxmox VE is a trademark of Proxmox Server Solutions GmbH.'),
                            `<br><b>${gettext('Bundled packages')}</b>: ` +
                                (a.notices || [])
                                    .map((p) => `<a href="/mc/licenses/${encodeURIComponent(p)}" target="_blank" rel="noopener">${Ext.htmlEncode(p)}</a>`)
                                    .join(', '),
                        ];
                        me.update(rows.join('<br>'));
                    })
                    .catch(alertError);
            },
        });

        // The user menu: hub administration (admins) and the own hub password.
        Ext.define(null, {
            override: 'PVE.StdWorkspace',
            initComponent: function () {
                this.callParent(arguments);
                let user = this.query('#userinfo')[0];
                let menu = user && user.getMenu();
                let hub = MC.hub.user || {};
                if (!menu) {
                    return;
                }
                let pos = menu.items.indexOfKey('mcSignOut');
                let items = [];
                if (hub.admin) {
                    items.push({
                        itemId: 'mcHubAdmin',
                        iconCls: 'fa fa-fw fa-sitemap',
                        text: gettext('Hub Administration'),
                        handler: () => Ext.create('MC.window.HubAdmin', { autoShow: true }),
                    });
                }
                if (hub.password) {
                    items.push({
                        itemId: 'mcHubPassword',
                        iconCls: 'fa fa-fw fa-key',
                        text: gettext('Hub Password'),
                        handler: () => Ext.create('MC.window.HubPassword', { autoShow: true }),
                    });
                }
                items.push({
                    itemId: 'mcAbout',
                    iconCls: 'fa fa-fw fa-info-circle',
                    text: gettext('About'),
                    handler: () => Ext.create('MC.window.About', { autoShow: true }),
                });
                menu.insert(pos < 0 ? menu.items.length : pos, items);
            },
        });
    };

    // "Source code" link (AGPL-3.0 section 13) of the about answer.
    MC.sourceLinkHtml = function (a) {
        let url = a && a.sourceURL;
        if (!url || !/^https?:\/\//.test(url)) {
            return '';
        }
        return `<a href="${Ext.htmlEncode(url)}" target="_blank" rel="noopener noreferrer">${gettext('Source code')}</a> (${Ext.htmlEncode(a.license)})`;
    };

    // The startup configuration as rows (no secrets: the hub does not report them).
    MC.startupRows = function (s) {
        let list = (v) => (v && v.length ? v.join(', ') : '-');
        let rows = [
            { key: gettext('Public URL'), value: s.publicURL || gettext('the browser\'s origin') },
            { key: gettext('Trusted proxies'), value: list(s.trustedProxies) },
            { key: gettext('Password sign-in'), value: s.passwordLoginOff ? gettext('break-glass admin only') : gettext('enabled') },
            { key: gettext('Break-glass admin'), value: s.breakGlassUser || gettext('the admin created at setup') },
        ];
        let o = s.oidc;
        rows.push({ key: 'OpenID Connect', value: o ? `${o.name || ''} ${o.issuer} (${gettext('client')} ${o.clientID})` : gettext('off') });
        if (o) {
            rows.push({ key: 'OpenID Connect: ' + gettext('groups'), value: `admin: ${list(o.adminGroups)}; ${gettext('allowed')}: ${list(o.allowedGroups)}; ${gettext('create users')}: ${yesNo(o.autoCreate)}` });
        }
        let p = s.proxyAuth;
        rows.push({ key: gettext('Reverse proxy sign-in'), value: p ? `${p.name || ''} (${gettext('header')} ${p.userHeader})` : gettext('off') });
        if (p) {
            rows.push({ key: gettext('Reverse proxy sign-in') + ': ' + gettext('groups'), value: `admin: ${list(p.adminGroups)}; ${gettext('allowed')}: ${list(p.allowedGroups)}; ${gettext('create users')}: ${yesNo(p.autoCreate)}` });
        }
        return rows;
    };
})();
