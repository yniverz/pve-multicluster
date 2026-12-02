// SPDX-License-Identifier: AGPL-3.0-or-later
// The parts of the workspace that show every datacenter at once (D5, Phase 3): the bottom task
// list and cluster log merge the entries of all clusters (with a Datacenter column), and the header
// search finds objects in every datacenter. Each entry keeps its cluster: opening a task, a search
// result or a context menu acts in that entry's datacenter.
(function () {

    const MC = window.MC;

    // the hub name of a cluster, for the Datacenter columns
    MC.renderCluster = function (id) {
        let c = MC.get(id);
        return Ext.htmlEncode(c ? c.name : id || '');
    };

    // A store merging the entries of one stock API list (/cluster/tasks, /cluster/log) of every
    // cluster: one stock UpdateStore per cluster polls its own cluster (in that cluster's context,
    // so it pauses while the cluster is not logged in); the merged store holds copies with
    // `mcCluster` and the record ID `<cluster>|<stock id>` (stock IDs repeat across clusters).
    // It feeds a stock DiffStore like the single UpdateStore did.
    MC.mergedListStore = function (cfg) {
        let merged = Ext.create('Ext.data.Store', { model: cfg.model, proxy: { type: 'memory' } });
        let parts = new Map();
        let rebuild = function () {
            let all = [];
            for (const part of parts.values()) {
                all.push(...part.data);
            }
            merged.loadData(all);
            merged.fireEvent('load', merged, merged.getRange(), true);
        };
        for (const c of MC.clusters.values()) {
            let store = MC.withCluster(c.id, () =>
                Ext.create('Proxmox.data.UpdateStore', {
                    model: cfg.sourceModel,
                    proxy: { type: 'proxmox', url: cfg.url },
                }),
            );
            let part = { store, data: [] };
            store.on('load', function (s, records, success) {
                if (!success) {
                    return;
                }
                part.data = s.getRange().map((r) =>
                    Ext.apply({}, { mcCluster: c.id, mcId: MC.treeId(c.id, r.getId()) }, r.data),
                );
                rebuild();
            });
            parts.set(c.id, part);
        }
        Ext.apply(merged, {
            mcStart: () => parts.forEach((part, id) => MC.withCluster(id, () => part.store.startUpdate())),
            mcStop: () => parts.forEach((part) => part.store.stopUpdate()),
            // a cluster logged out: its entries go
            mcDrop: function (id) {
                let part = parts.get(id);
                if (part && part.data.length) {
                    part.data = [];
                    rebuild();
                }
            },
            mcSource: (id) => parts.get(id) && parts.get(id).store,
            destroy: function () {
                parts.forEach((part) => part.store.destroy());
                return Ext.data.Store.prototype.destroy.apply(this, arguments);
            },
        });
        return merged;
    };

    // The Datacenter column of the merged lists.
    let clusterColumn = () => ({
        header: gettext('Datacenter'),
        dataIndex: 'mcCluster',
        width: 120,
        renderer: MC.renderCluster,
    });

    MC.installGlobalParts = function () {
        Ext.define('MC.model.Task', {
            extend: 'proxmox-tasks',
            idProperty: 'mcId',
            fields: [{ name: 'mcId', type: 'string' }, { name: 'mcCluster', type: 'string' }],
        });
        Ext.define('MC.model.ClusterLog', {
            extend: 'proxmox-cluster-log',
            idProperty: 'mcId',
            fields: [{ name: 'mcId', type: 'string' }, { name: 'mcCluster', type: 'string' }],
        });

        // The stock shutdown window looks up the task list by its store ID to offer overruling a
        // running shutdown task: it gets the task list of its own cluster.
        let lookup = Ext.data.StoreManager.lookup;
        Ext.data.StoreManager.lookup = function (store) {
            if (store === 'pve-cluster-tasks' && MC.tasks) {
                return MC.tasks.mcSource(MC.currentId()) || null;
            }
            return lookup.apply(this, arguments);
        };

        // Bottom panel, Tasks: stock pm:dc/Tasks.js (9.3.1) with the merged store, a Datacenter
        // column, and tasks opening in their cluster.
        Ext.define(null, {
            override: 'PVE.dc.Tasks',
            initComponent: function () {
                let me = this;

                let taskstore = MC.mergedListStore({
                    model: 'MC.model.Task',
                    sourceModel: 'proxmox-tasks',
                    url: '/api2/json/cluster/tasks',
                });
                MC.tasks = taskstore;
                let store = Ext.create('Proxmox.data.DiffStore', {
                    rstore: taskstore,
                    sortAfterUpdate: true,
                    appendAtStart: true,
                    sorters: [
                        {
                            property: 'pid',
                            direction: 'DESC',
                        },
                        {
                            property: 'starttime',
                            direction: 'DESC',
                        },
                        {
                            property: 'mcId', // a total order across clusters
                            direction: 'DESC',
                        },
                    ],
                });

                let open_task = function (rec) {
                    let id = rec.data.mcCluster;
                    MC.withCluster(id, () =>
                        Ext.create('Proxmox.window.TaskViewer', {
                            autoShow: true,
                            mcCluster: id,
                            upid: rec.data.upid,
                            endtime: rec.data.endtime,
                        }),
                    );
                };

                let run_task_viewer = function () {
                    var sm = me.getSelectionModel();
                    var rec = sm.getSelection()[0];
                    if (!rec) {
                        return;
                    }
                    open_task(rec);
                };

                Ext.apply(me, {
                    store: store,
                    stateful: false,
                    viewConfig: {
                        trackOver: false,
                        stripeRows: true, // does not work with getRowClass()
                        getRowClass: function (record, index) {
                            let taskState = record.get('status');
                            if (taskState) {
                                let parsed = Proxmox.Utils.parse_task_status(taskState);
                                if (parsed === 'warning') {
                                    return 'proxmox-warning-row';
                                } else if (parsed !== 'ok') {
                                    return 'proxmox-invalid-row';
                                }
                            }
                            return '';
                        },
                    },
                    sortableColumns: false,
                    columns: [
                        {
                            header: gettext('Start Time'),
                            dataIndex: 'starttime',
                            width: 150,
                            renderer: function (value) {
                                return Ext.Date.format(value, 'M d H:i:s');
                            },
                        },
                        {
                            header: gettext('End Time'),
                            dataIndex: 'endtime',
                            width: 150,
                            align: 'inherit',
                            renderer: function (value, metaData, record) {
                                metaData.tdStyle = 'text-align: left;';
                                if (record.data.pid) {
                                    if (
                                        record.data.type === 'vncproxy' ||
                                        record.data.type === 'vncshell' ||
                                        record.data.type === 'spiceproxy'
                                    ) {
                                        metaData.tdStyle = 'text-align: center;';
                                        return '<i class="fa fa-desktop"></i>';
                                    } else {
                                        metaData.tdCls = 'x-grid-row-loading';
                                    }
                                    return '';
                                }

                                return Ext.Date.format(value, 'M d H:i:s');
                            },
                        },
                        clusterColumn(),
                        {
                            header: gettext('Node'),
                            dataIndex: 'node',
                            width: 100,
                        },
                        {
                            header: gettext('User name'),
                            dataIndex: 'user',
                            renderer: Ext.String.htmlEncode,
                            width: 150,
                        },
                        {
                            header: gettext('Description'),
                            dataIndex: 'upid',
                            flex: 1,
                            renderer: Proxmox.Utils.render_upid,
                        },
                        {
                            header: gettext('Status'),
                            dataIndex: 'status',
                            width: 200,
                            renderer: function (value, metaData, record) {
                                if (record.data.pid) {
                                    if (record.data.type !== 'vncproxy') {
                                        metaData.tdCls = 'x-grid-row-loading';
                                    }
                                    return '';
                                }
                                return Proxmox.Utils.format_task_status(value);
                            },
                        },
                        {
                            xtype: 'actioncolumn',
                            width: 30,
                            align: 'center',
                            tooltip: gettext('Actions'),
                            items: [
                                {
                                    iconCls: 'fa fa-chevron-right',
                                    tooltip: gettext('View Task'),
                                    handler: function (_grid, _rowIndex, _colIndex, _item, _e, rec) {
                                        open_task(rec);
                                    },
                                },
                            ],
                        },
                    ],
                    listeners: {
                        itemdblclick: run_task_viewer,
                        show: () => taskstore.mcStart(),
                        destroy: () => taskstore.mcStop(),
                    },
                });

                me.callSuper();
            },
        });

        // Bottom panel, Cluster log: stock pm:dc/Log.js (9.3.1) with the merged store (newest
        // first across clusters) and a Datacenter column.
        Ext.define(null, {
            override: 'PVE.dc.Log',
            initComponent: function () {
                let me = this;

                let logstore = MC.mergedListStore({
                    model: 'MC.model.ClusterLog',
                    sourceModel: 'proxmox-cluster-log',
                    url: '/api2/json/cluster/log',
                });
                MC.clusterLog = logstore;
                let store = Ext.create('Proxmox.data.DiffStore', {
                    rstore: logstore,
                    appendAtStart: true,
                    sortAfterUpdate: true,
                    sorters: [
                        {
                            property: 'time',
                            direction: 'DESC',
                        },
                        {
                            property: 'mcId',
                            direction: 'DESC',
                        },
                    ],
                });

                Ext.apply(me, {
                    store: store,
                    stateful: false,

                    viewConfig: {
                        trackOver: false,
                        stripeRows: true,
                        getRowClass: function (record, index) {
                            let pri = record.get('pri');
                            if (pri && pri <= 3) {
                                return 'proxmox-invalid-row';
                            }
                            return undefined;
                        },
                    },
                    sortableColumns: false,
                    columns: [
                        {
                            header: gettext('Time'),
                            dataIndex: 'time',
                            width: 150,
                            renderer: function (value) {
                                return Ext.Date.format(value, 'M d H:i:s');
                            },
                        },
                        clusterColumn(),
                        {
                            header: gettext('Node'),
                            dataIndex: 'node',
                            width: 150,
                        },
                        {
                            header: gettext('Service'),
                            dataIndex: 'tag',
                            width: 100,
                        },
                        {
                            header: 'PID',
                            dataIndex: 'pid',
                            width: 100,
                        },
                        {
                            header: gettext('User name'),
                            dataIndex: 'user',
                            renderer: Ext.String.htmlEncode,
                            width: 150,
                        },
                        {
                            header: gettext('Severity'),
                            dataIndex: 'pri',
                            renderer: PVE.Utils.render_serverity,
                            width: 100,
                        },
                        {
                            header: gettext('Message'),
                            dataIndex: 'msg',
                            renderer: Ext.String.htmlEncode,
                            flex: 1,
                        },
                    ],
                    listeners: {
                        activate: () => logstore.mcStart(),
                        deactivate: () => logstore.mcStop(),
                        destroy: () => logstore.mcStop(),
                    },
                });

                me.callSuper();
            },
        });

        // Header search across all datacenters (stock pm:form/GlobalSearchField.js): the results
        // come from every logged-in cluster's resource store (polled anyway), with a Datacenter
        // column; picking a result selects it in its datacenter.
        Ext.define('MC.model.SearchResource', {
            extend: 'PVEResources',
            idProperty: 'mcId',
            fields: [{ name: 'mcId', type: 'string' }, { name: 'mcCluster', type: 'string' }],
            proxy: { type: 'memory' },
        });

        Ext.define(null, {
            override: 'PVE.form.GlobalSearchField',

            initComponent: function () {
                let me = this;
                let grid = Ext.apply({}, me.grid);
                grid.store = { model: 'MC.model.SearchResource', proxy: { type: 'memory' } };
                grid.columns = grid.columns.map((col) => {
                    if (col.dataIndex !== 'text') {
                        return col;
                    }
                    // tags in the style of the result's datacenter
                    let render = col.renderer;
                    return Ext.apply({}, {
                        renderer: function (value, mD, rec) {
                            return MC.withCluster(rec.data.mcCluster, () => render.apply(this, arguments));
                        },
                    }, col);
                });
                grid.columns.splice(1, 0, clusterColumn());
                grid.listeners = Ext.apply({}, {
                    itemcontextmenu: function (v, record, item, index, event) {
                        let g = this;
                        MC.withCluster(record.data.mcCluster, () => {
                            g.ctxMenu = PVE.Utils.createCmdMenu(v, record, item, index, event);
                        });
                    },
                }, grid.listeners);
                me.grid = grid;
                me.callParent(arguments);
            },

            loadValues: function (field) {
                let me = this;
                me.hasFocus = true;
                me.grid.textfield = me;
                let data = [];
                for (const c of MC.clusters.values()) {
                    if (!c.loggedIn || !c.$resourceStore) {
                        continue;
                    }
                    c.$resourceStore.each((r) => {
                        data.push(Ext.apply({}, { mcCluster: c.id, mcId: MC.treeId(c.id, r.getId()) }, r.data));
                    });
                }
                let store = me.grid.store;
                store.loadData(data);
                store.fireEvent('load', store, store.getRange(), true);
                me.grid.showBy(me, 'tl-bl');
            },

            // stock passes the stock ID (Enter key) or the record ID (click); both select the
            // result in its own datacenter
            selectAndHide: function (id) {
                let me = this;
                if (!MC.splitTreeId(id)[0]) {
                    let rec = me.grid.getSelection()[0];
                    if (rec && rec.data.id === id) {
                        id = rec.data.mcId;
                    }
                }
                return me.callParent([id]);
            },
        });
    };

    // the user menu's Password and TFA items follow the realm of the active datacenter's user
    // (stock decides them once per login)
    MC.updateUserMenu = function (workspace) {
        MC.withCluster(MC.ACTIVE, () => {
            if (!Proxmox.Utils.authOK()) {
                return;
            }
            let user = Proxmox.UserName;
            Proxmox.Utils.API2Request({
                url: '/access/domains',
                method: 'GET',
                autoErrorAlert: false,
                success: function (response) {
                    if (MC.get(MC.activeId)?.userName !== user) {
                        return; // the active datacenter changed meanwhile
                    }
                    let [_username, realm] = Proxmox.Utils.parse_userid(user);
                    response.result.data.forEach((domain) => {
                        if (domain.realm === realm) {
                            let schema = PVE.Utils.authSchema[domain.type];
                            if (schema) {
                                workspace.query('#tfaitem')[0].setHidden(!schema.tfa);
                                workspace.query('#passworditem')[0].setHidden(!schema.pwchange);
                            }
                        }
                    });
                },
            });
        });
    };
})();
