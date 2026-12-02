// SPDX-License-Identifier: AGPL-3.0-or-later
// The resource tree with one "Datacenter" root per cluster (override O24 in
// docs/upstream-notes.md). It replaces PVE.tree.ResourceTree's initComponent; the update logic
// is the stock updateTree (pm:tree/ResourceTree.js, 9.3.1) run per cluster against that cluster's
// resource store and below that cluster's root. Tree records keep the stock `id` (content panels
// read pveSelNode.data); their record ID is `<cluster>|<id>` (field mcTreeId), so `qemu/100` of
// two clusters stays distinct, and `mcCluster` names the cluster.
(function () {

    const MC = window.MC;

    const SEP = '|';
    MC.treeId = (cluster, id) => cluster + SEP + id;

    // "<cluster>|<id>" → [cluster, id]; a stock ID without a cluster → [null, id].
    MC.splitTreeId = function (value) {
        if (typeof value !== 'string') {
            return [null, value];
        }
        let i = value.indexOf(SEP);
        if (i > 0 && window.MCLib.validClusterId(value.slice(0, i))) {
            return [value.slice(0, i), value.slice(i + 1)];
        }
        return [null, value];
    };

    MC.defineTree = function () {
        Ext.define('MC.TreeNode', {
            extend: 'PVETree',
            idProperty: 'mcTreeId',
            fields: [
                { name: 'mcTreeId', type: 'string' },
                { name: 'mcCluster', type: 'string' },
                { name: 'mcState', type: 'string' }, // cluster roots: '', 'loggedout', 'unreachable'
            ],
        });

        // the root's text: "Datacenter (<name>)" with the name the hub knows the cluster by (PVE
        // cluster names need not be unique across clusters, and standalone nodes have none)
        let rootText = function (c) {
            let text = `${gettext('Datacenter')} (${Ext.htmlEncode(c.name)})`;
            if (c.unreachable) {
                text += ` <span class="mc-dc-state">${gettext('not reachable')}</span>`;
            } else if (!c.loggedIn) {
                text += ` <span class="mc-dc-state">${gettext('not logged in')}</span>`;
            }
            return text;
        };

        Ext.define(null, {
            override: 'PVE.tree.ResourceTree',

            // the tag style is per datacenter (a cell class per row), not one class on the tree
            userCls: '',

            columns: [
                {
                    xtype: 'treecolumn',
                    flex: 1,
                    dataIndex: 'text',
                    renderer: function (val, meta, rec) {
                        let id = rec.data.mcCluster;
                        let c = MC.get(id);
                        if (!c) {
                            return '';
                        }
                        return MC.withCluster(id, () => {
                            let info = rec.data;
                            meta.tdCls = (meta.tdCls || '') + ' ' + PVE.UIOptions.tagStyleClass(PVE.UIOptions.tagStyle);
                            if (info.id === 'root') {
                                return (info.renderedText = rootText(c));
                            }
                            let text = info.text;
                            let status = '';
                            if (info.type === 'storage') {
                                let usage = info.diskuse;
                                if (usage >= 0.0 && usage <= 1.0) {
                                    let barHeight = (usage * 100).toFixed(0);
                                    let remainingHeight = (100 - barHeight).toFixed(0);
                                    status = '<div class="usage-wrapper">';
                                    status += `<div class="usage-negative" style="height: ${remainingHeight}%"></div>`;
                                    status += `<div class="usage" style="height: ${barHeight}%"></div>`;
                                    status += '</div> ';
                                }
                            }
                            if (Ext.isNumeric(info.vmid) && info.vmid > 0) {
                                if (PVE.UIOptions.getTreeSortingValue('sort-field') !== 'vmid') {
                                    text = `${info.name} (${String(info.vmid)})`;
                                }
                            }
                            text = `<span>${status}${text}</span>`;
                            text += PVE.Utils.renderTags(info.tags, PVE.UIOptions.tagOverrides);
                            if (info.type === 'pool' && PVE.UIOptions.getTreeSortingValue('nest-pools')) {
                                text = info.pool.split('/').pop();
                            }
                            return (info.renderedText = text);
                        });
                    },
                },
            ],

            // stock, but the child is a tree record of the parent's cluster
            addChildSorted: function (node, info, insertPool = false) {
                let me = this;

                me.setIconCls(info);

                let nestPools = PVE.UIOptions.getTreeSortingValue('nest-pools');
                if (info.type === 'pool' && info.pool && !insertPool && nestPools) {
                    let parentPool = info.pool.split('/').slice(0, -1).join('/');
                    if (parentPool.length > 0) {
                        let parent = node.findChild('id', `/pool/${parentPool}`, true);
                        if (parent !== node) {
                            if (!parent) {
                                parent = me.addChildSorted(node, {
                                    type: 'pool',
                                    id: `/pool/${parentPool}`,
                                    pool: parentPool,
                                });
                            }
                            return me.addChildSorted(parent, info, true);
                        }
                    }
                }

                if (info.groupbyid) {
                    if (me.viewFilter.groupRenderer) {
                        info.text = me.viewFilter.groupRenderer(info);
                    } else if (info.type === 'type') {
                        let defaults = PVE.tree.ResourceTree.typeDefaults[info.groupbyid];
                        if (defaults && defaults.text) {
                            info.text = defaults.text;
                        }
                    } else {
                        info.text = info.groupbyid;
                    }
                }
                info.mcCluster = node.get('mcCluster');
                info.mcTreeId = MC.treeId(info.mcCluster, info.id);
                let child = Ext.create('MC.TreeNode', info);

                if (node.childNodes) {
                    let pos = me.findInsertIndex(node, child, 0, node.childNodes.length);
                    node.insertBefore(child, node.childNodes[pos]);
                } else {
                    node.insertBefore(child);
                }

                return child;
            },

            initComponent: function () {
                let me = this;
                me.saveSortingOptions();

                let sp = Ext.state.Manager.getProvider();

                if (!me.viewFilter) {
                    me.viewFilter = {};
                }

                // the hidden super-root holds one root per cluster, in hub order
                let store = Ext.create('Ext.data.TreeStore', {
                    model: 'MC.TreeNode',
                    root: { mcTreeId: 'mc|all', id: 'mc|all', expanded: true },
                });
                let superRoot = store.getRootNode();

                let stateid = 'rid';

                const changedFields = [
                    'vmid',
                    'name',
                    'type',
                    'running',
                    'template',
                    'status',
                    'qmpstatus',
                    'hastate',
                    'lock',
                    'tags',
                ];

                // special case ids from the tag view, since they change the id in the state
                let idMapFn = function (id) {
                    if (!id) {
                        return undefined;
                    }
                    if (id.startsWith('qemu') || id.startsWith('lxc')) {
                        let [realId, _tag] = id.split('-');
                        return realId;
                    }
                    return id;
                };

                let findNode = function (rootNode, id) {
                    if (!id) {
                        return undefined;
                    }
                    if (id === 'root') {
                        return rootNode;
                    }
                    let node = rootNode.findChild('id', id, true);
                    if (!node) {
                        node = rootNode.findChildBy((r) => idMapFn(r.data.id) === idMapFn(id), undefined, true);
                    }
                    return node;
                };

                // per cluster: its root node, its index of tree records and its update count
                let parts = new Map();
                let rootOf = (id) => parts.get(id) && parts.get(id).root;

                // the selection saved in the state, applied once its cluster's tree is filled
                let pendingState = sp.get(stateid);

                let updateTree = function (cid) {
                    let part = parts.get(cid);
                    if (!part) {
                        return;
                    }
                    let rstore = MC.get(cid).resourceStore();
                    let rootnode = part.root;

                    store.suspendEvents();

                    let anyChanged = false;
                    // remember selected node (and all parents) if it is in this cluster
                    let sm = me.getSelectionModel();
                    let lastsel = sm.getSelection()[0];
                    if (lastsel && lastsel.data.mcCluster !== cid) {
                        lastsel = undefined;
                    }
                    let parents = [];
                    let sorting_changed = me.saveSortingOptions();
                    for (let node = lastsel; node && node !== superRoot; node = node.parentNode) {
                        parents.push(node);
                    }

                    let groups = me.viewFilter.groups || [];
                    // explicitly check for node/template, as those are not always grouping attributes
                    let attrMoveChecks = me.viewFilter.attrMoveChecks ?? {};

                    // also check for name for when the tree is sorted by name
                    let moveCheckAttrs = groups.concat(['node', 'template', 'name']);
                    let filterFn = me.viewFilter.getFilterFn ? me.viewFilter.getFilterFn() : Ext.identityFn;

                    let reselect = false; // for disappeared nodes
                    let index = part.dataIndex;
                    // remove vanished or moved items and update changed items in-place
                    for (const [key, olditem] of Object.entries(index)) {
                        let oldid = olditem.data.id;
                        let id = idMapFn(olditem.data.id);
                        let item = rstore.data.get(id);

                        let changed = sorting_changed,
                            moved = sorting_changed;
                        if (item) {
                            for (const attr of moveCheckAttrs) {
                                if (attrMoveChecks[attr]) {
                                    if (attrMoveChecks[attr](olditem, item)) {
                                        moved = true;
                                        break;
                                    }
                                } else if (item.data[attr] !== olditem.data[attr]) {
                                    moved = true;
                                    break;
                                }
                            }

                            let diskUsage = item.data.diskuse;
                            let oldDiskUsage = olditem.data.diskuse;

                            if (diskUsage !== undefined && oldDiskUsage !== undefined) {
                                if (Math.abs(diskUsage - oldDiskUsage) >= 0.001) {
                                    changed = true;
                                }
                            } else if (diskUsage !== undefined || oldDiskUsage !== undefined) {
                                changed = true;
                            }

                            if (!changed) {
                                for (const field of changedFields) {
                                    if (item.data[field] !== olditem.data[field]) {
                                        changed = true;
                                        break;
                                    }
                                }
                            }
                        }

                        if (changed) {
                            olditem.beginEdit();
                            let info = olditem.data;
                            Ext.apply(info, item.data);
                            if (info.id !== oldid) {
                                info.id = oldid;
                            }
                            me.setIconCls(info);
                            olditem.commit();
                            anyChanged = true;
                        }
                        if ((!item || moved) && olditem.isLeaf()) {
                            delete index[key];
                            let parentNode = olditem.parentNode;
                            if (lastsel && olditem.data.id === lastsel.data.id) {
                                reselect = true;
                                sm.deselect(olditem);
                            }
                            store.remove(olditem);
                            parentNode.removeChild(olditem, true);
                            if (parentNode.childNodes.length < 1 && parentNode !== rootnode) {
                                let grandParent = parentNode.parentNode;
                                grandParent.removeChild(parentNode, true);
                            }

                            anyChanged = true;
                        }
                    }

                    let items = rstore.getData().items.flatMap(me.viewFilter.itemMap ?? Ext.identityFn);
                    items.forEach(function (item) {
                        let olditem = index[item.data.id];
                        if (olditem) {
                            return;
                        }
                        if (filterFn && !filterFn(item)) {
                            return;
                        }
                        let info = Ext.apply({ leaf: true }, item.data);

                        let child = me.groupChild(rootnode, info, groups, 0);
                        if (child) {
                            index[item.data.id] = child;
                        }
                        anyChanged = true;
                    });

                    store.resumeEvents();
                    if (anyChanged) {
                        store.fireEvent('refresh', store);
                    }

                    let foundChild = lastsel && findNode(rootnode, lastsel.data.id);

                    // select parent node if original selected node vanished
                    if (lastsel && !foundChild) {
                        lastsel = rootnode;
                        for (const node of parents) {
                            if (node === rootnode || rootnode.findChild('id', node.data.id, true)) {
                                lastsel = node;
                                break;
                            }
                        }
                        me.selectById(MC.treeId(cid, lastsel.data.id));
                    } else if (lastsel && reselect) {
                        me.selectById(MC.treeId(cid, lastsel.data.id));
                    }

                    if (!part.updateCount) {
                        rootnode.expand();
                        me.mcApplyPendingState(cid);
                    }

                    part.updateCount++;
                };

                // one root per cluster; its store's loads update its subtree
                let addCluster = function (c) {
                    let root = Ext.create('MC.TreeNode', {
                        mcTreeId: MC.treeId(c.id, 'root'),
                        id: 'root',
                        mcCluster: c.id,
                        text: gettext('Datacenter'),
                        iconCls: 'fa fa-server',
                        leaf: false,
                        expanded: false,
                    });
                    superRoot.appendChild(root);
                    let rstore = c.resourceStore();
                    let onLoad = () => updateTree(c.id);
                    rstore.on('load', onLoad);
                    parts.set(c.id, { root, dataIndex: {}, updateCount: 0, rstore, onLoad });
                    MC.withCluster(c.id, () => rstore.startUpdate());
                };

                sp.on('statechange', (_sp, key, value) => {
                    if (key === stateid) {
                        me.applyState(value);
                    }
                });

                Ext.apply(me, {
                    allowSelection: true,
                    store: store,
                    rootVisible: false,
                    viewConfig: {
                        animate: false, // note: animate cause problems with applyState
                    },
                    listeners: {
                        itemcontextmenu: PVE.Utils.createCmdMenu,
                        destroy: function () {
                            for (const part of parts.values()) {
                                part.rstore.un('load', part.onLoad);
                            }
                        },
                        beforecellmousedown: function (tree, td, cellIndex, record, tr, rowIndex, ev) {
                            let sm = me.getSelectionModel();
                            // disable selection when right clicking except if the record is already selected
                            me.allowSelection = ev.button !== 2 || sm.isSelected(record);
                        },
                        beforeselect: function (tree, record, index, eopts) {
                            let allow = me.allowSelection;
                            me.allowSelection = true;
                            return allow;
                        },
                        itemdblclick: PVE.Utils.openTreeConsole,
                        afterrender: function () {
                            if (me.tip) {
                                return;
                            }
                            let selectors = [
                                '.x-tree-node-text > span:not(.proxmox-tag-dark):not(.proxmox-tag-light)',
                                '.x-tree-icon',
                            ];
                            me.tip = Ext.create('Ext.tip.ToolTip', {
                                target: me.el,
                                delegate: selectors.join(', '),
                                trackMouse: true,
                                renderTo: Ext.getBody(),
                                listeners: {
                                    beforeshow: function (tip) {
                                        let rec = me.getView().getRecord(tip.triggerElement);
                                        let tipText = rec && rec.data.id !== 'root' && me.getToolTip(rec.data);
                                        if (tipText) {
                                            tip.update(tipText);
                                            return true;
                                        }
                                        return false;
                                    },
                                },
                            });
                        },
                    },
                    setViewFilter: function (view) {
                        me.viewFilter = view;
                        me.refreshTree();
                    },
                    // stock: clears the tree on logout; here the subtree of the context cluster
                    clearTree: function (cid) {
                        cid = cid || MC.currentId();
                        let part = parts.get(cid);
                        if (!part) {
                            return;
                        }
                        part.updateCount = 0;
                        part.root.collapse();
                        part.root.removeAll();
                        part.dataIndex = {};
                        // a selection in this cluster is dropped and comes back after the next
                        // login (stock: the saved state is applied on the first update)
                        let sel = me.getSelectionModel().getSelection()[0];
                        if (sel && sel.data.mcCluster === cid) {
                            pendingState = { value: MC.treeId(cid, sel.data.id) };
                            me.getSelectionModel().deselectAll();
                        }
                        me.mcUpdateRoot(cid);
                    },
                    refreshTree: function () {
                        for (const cid of parts.keys()) {
                            me.clearTree(cid);
                            updateTree(cid);
                        }
                    },
                    // the root of a cluster shows its login state
                    mcUpdateRoot: function (cid) {
                        let part = parts.get(cid);
                        let c = MC.get(cid);
                        if (!part || !c) {
                            return;
                        }
                        let state = c.unreachable ? 'unreachable' : c.loggedIn ? '' : 'loggedout';
                        part.root.set('mcState', state, { commit: true });
                    },
                    mcRootOf: rootOf,
                    selectExpand: function (node) {
                        let sm = me.getSelectionModel();
                        if (!sm.isSelected(node)) {
                            sm.select(node);
                            for (let iter = node; iter; iter = iter.parentNode) {
                                if (!iter.isExpanded()) {
                                    iter.expand();
                                }
                            }
                            me.getView().focusRow(node);
                        }
                    },
                    // a stock ID resolves in the context cluster; "<cluster>|<id>" in that cluster
                    selectById: function (nodeid) {
                        let [cid, id] = MC.splitTreeId(nodeid);
                        cid = cid || MC.currentId();
                        let root = rootOf(cid);
                        let node = root && findNode(root, id);
                        if (node) {
                            me.selectExpand(node);
                        }
                        return node;
                    },
                    applyState: function (state) {
                        if (state && state.value) {
                            me.selectById(me.mcStateTreeId(state.value));
                        } else {
                            me.getSelectionModel().deselectAll();
                        }
                    },
                    // a saved selection without a cluster (stock hash) belongs to the first cluster
                    mcStateTreeId: function (value) {
                        let [cid, id] = MC.splitTreeId(value);
                        return MC.treeId(cid && parts.has(cid) ? cid : MC.clusters.keys().next().value, id);
                    },
                    mcApplyPendingState: function (cid) {
                        if (!pendingState) {
                            return;
                        }
                        let value = (pendingState.value && me.mcStateTreeId(pendingState.value)) || '';
                        if (MC.splitTreeId(value)[0] !== cid) {
                            return;
                        }
                        let state = pendingState;
                        pendingState = null;
                        me.applyState(state);
                    },
                    // the saved selection's cluster, else the first (the workspace's first active one)
                    mcStateCluster: function () {
                        let value = pendingState && pendingState.value;
                        return value ? MC.splitTreeId(me.mcStateTreeId(value))[0] : null;
                    },
                });

                me.callSuper();

                // events about a tree record run in that record's cluster, others in the active
                // one; a selection makes its cluster the active one first (the tree itself belongs
                // to no cluster, so the component dispatch does not apply)
                me.mcCluster = undefined;
                // the record argument of an event (args may be an arguments object; selection
                // events pass an array of records)
                let recordOf = function (args) {
                    for (const a of Array.from(args || [])) {
                        if (a && a.isModel && a.data && a.data.mcCluster) {
                            return a;
                        }
                        if (Array.isArray(a) && a[0] && a[0].isModel && a[0].data && a[0].data.mcCluster) {
                            return a[0];
                        }
                    }
                    return null;
                };
                let fire = me.fireEventArgs;
                me.fireEventArgs = function (name, args) {
                    let rec = recordOf(args);
                    return MC.withCluster(rec ? rec.data.mcCluster : MC.ACTIVE, () => fire.apply(this, [name, args]));
                };
                let sm = me.getSelectionModel();
                let smFire = sm.fireEventArgs;
                sm.fireEventArgs = function (name, args) {
                    let rec = recordOf(args);
                    if (!rec) {
                        return smFire.apply(this, arguments);
                    }
                    let cid = rec.data.mcCluster;
                    if (name === 'select' || name === 'selectionchange') {
                        MC.setActive(cid);
                    }
                    return MC.withCluster(cid, () => smFire.apply(this, [name, args]));
                };

                sm.on('select', (_sm, n) => sp.set(stateid, { value: MC.treeId(n.data.mcCluster, n.data.id) }));

                for (const c of MC.clusters.values()) {
                    addCluster(c);
                    me.mcUpdateRoot(c.id);
                }
                // the datacenter of the saved selection is the active one at start
                let first = me.mcStateCluster();
                if (first && MC.clusters.has(first)) {
                    MC.setActive(first);
                }

                me.mon(Ext.GlobalEvents, 'loadedUiOptions', () => {
                    superRoot.cascadeBy({
                        before: function (node) {
                            if (node.data.groupbyid) {
                                MC.withCluster(node.data.mcCluster, () => {
                                    node.beginEdit();
                                    let info = node.data;
                                    me.setIconCls(info);
                                    if (me.viewFilter.groupRenderer) {
                                        info.text = me.viewFilter.groupRenderer(info);
                                    }
                                    node.commit();
                                });
                            }
                            return true;
                        },
                    });

                    // some nodes need rerendering here, e.g. for tag colors
                    me.store.fireEvent('refresh', me.store);
                });
            },
        });
    };
})();
