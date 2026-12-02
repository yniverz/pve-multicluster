// SPDX-License-Identifier: AGPL-3.0-or-later
// The hub's own API and its sign-in (override O11): a hub account comes first, in a window that
// looks like the stock login window; first-run setup creates the first admin with the setup
// token from the hub's log.
(function () {

    const MC = window.MC;

    // An error of the hub API ({error: {code, message, fields}}).
    class HubError extends Error {
        constructor(status, body) {
            let e = (body && body.error) || {};
            super(e.message || `${status}`);
            this.status = status;
            this.code = e.code || '';
            this.fields = e.fields || {};
        }
    }
    MC.HubError = HubError;

    // hubCall calls the hub API and returns the data member of the answer.
    MC.hubCall = async function (method, path, body) {
        let headers = { Accept: 'application/json' };
        if (method !== 'GET' && method !== 'HEAD') {
            if (MC.hub.csrf) {
                headers['X-PVEMC-CSRF'] = MC.hub.csrf;
            }
            if (body !== undefined) {
                headers['Content-Type'] = 'application/json';
            }
        }
        let resp = await fetch(path, {
            method,
            headers,
            credentials: 'same-origin',
            body: body === undefined ? undefined : JSON.stringify(body),
        });
        let json = null;
        try {
            json = await resp.json();
        } catch {
            // no JSON body
        }
        if (!resp.ok) {
            throw new HubError(resp.status, json);
        }
        return json ? json.data : null;
    };

    // The hub session: null when signed out.
    MC.loadSession = async function () {
        let s = await MC.hubCall('GET', '/hub/api/session');
        if (s) {
            MC.hub.csrf = s.csrf;
            MC.hub.user = s.user;
        }
        return s;
    };

    const SIGNED_OUT = 'pvemc-signed-out'; // this tab signed out: no automatic proxy sign-in

    MC.signOutOfHub = async function () {
        try {
            await MC.hubCall('POST', '/hub/api/logout');
        } finally {
            try {
                sessionStorage.setItem(SIGNED_OUT, '1');
            } catch {
                // private mode
            }
            window.location.replace('/');
        }
    };

    let alertError = function (err, handler) {
        if (!(err instanceof HubError)) {
            console.error(err);
        }
        let msg = Ext.htmlEncode(err.message || String(err));
        if (err.status) {
            msg += ` (${err.status})`;
        }
        Ext.Msg.alert(gettext('Error'), msg, handler);
    };

    // Messages for ?sso=<code> after a single sign-on round trip.
    const ssoMessages = {
        expired: gettext('The sign-in took too long or was started in another browser. Please try again.'),
        denied: gettext('The sign-in was cancelled at the identity provider.'),
        failed: gettext('The sign-in failed.'),
        not_linked: gettext('This account is not linked to a hub user.'),
        not_allowed: gettext('This account may not sign in to this hub.'),
        linked_elsewhere: gettext('This account is linked to another hub user.'),
    };

    // showHubLogin shows the hub sign-in (or the first-run setup) and resolves once signed in.
    // With reloadAfter the page reloads after signing in (the session ended while in use).
    MC.showHubLogin = function (opts = {}) {
        return new Promise((resolve) => {
            let done = function () {
                if (opts.reloadAfter) {
                    window.location.reload();
                    return;
                }
                try {
                    sessionStorage.removeItem(SIGNED_OUT);
                } catch {
                    // private mode
                }
                resolve();
            };
            (async () => {
                let setup = await MC.hubCall('GET', '/hub/api/setup');
                if (setup && setup.needed) {
                    Ext.create('MC.window.HubSetup', { autoShow: true, onDone: done });
                    return;
                }
                let options = await MC.hubCall('GET', '/hub/api/login/options');
                let signedOut = false;
                try {
                    signedOut = sessionStorage.getItem(SIGNED_OUT) === '1';
                } catch {
                    // private mode
                }
                if (options.proxy && options.proxy.status === 'ok' && !signedOut && !opts.reloadAfter) {
                    try {
                        await MC.hubCall('POST', '/hub/api/proxy/login');
                        done();
                        return;
                    } catch (err) {
                        console.warn(`proxy sign-in: ${err.message}`);
                    }
                }
                let show = () => Ext.create('MC.window.HubLogin', { autoShow: true, options, onDone: done });
                if (options.consent) {
                    let consent = Ext.create('Proxmox.window.ConsentModal', {
                        autoShow: true,
                        consent: Proxmox.Markdown.parse(options.consent),
                    });
                    consent.on('destroy', show);
                } else {
                    show();
                }
                let sso = new URLSearchParams(window.location.search).get('sso');
                if (sso) {
                    let url = new URL(window.location.href);
                    url.searchParams.delete('sso');
                    window.history.replaceState(null, '', url.pathname + url.search + url.hash);
                    Ext.Msg.alert(gettext('Error'), Ext.htmlEncode(ssoMessages[sso] || ssoMessages.failed));
                }
            })().catch((err) => alertError(err));
        });
    };

    MC.defineHubWindows = function () {
        Ext.define('MC.window.HubLogin', {
            extend: 'Ext.window.Window',

            width: 400,
            modal: true,
            border: false,
            draggable: true,
            closable: false,
            resizable: false,
            layout: 'auto',
            title: Ext.String.format(gettext('{0} Login'), 'PVE Multicluster'),
            defaultFocus: 'usernameField',
            defaultButton: 'loginButton',
            referenceHolder: true,

            initComponent: function () {
                let me = this;
                let o = me.options || {};
                let passwordOK = o.password !== false;
                me.items = [
                    {
                        xtype: 'form',
                        layout: 'form',
                        reference: 'loginForm',
                        hidden: !passwordOK && !!o.oidc,
                        fieldDefaults: { labelAlign: 'right', allowBlank: false },
                        items: [
                            {
                                xtype: 'textfield',
                                fieldLabel: gettext('User name'),
                                name: 'username',
                                itemId: 'usernameField',
                                inputAttrTpl: 'autocomplete=username',
                            },
                            {
                                xtype: 'textfield',
                                inputType: 'password',
                                fieldLabel: gettext('Password'),
                                name: 'password',
                                itemId: 'passwordField',
                                inputAttrTpl: 'autocomplete=current-password',
                            },
                        ],
                        buttons: [
                            {
                                text: gettext('Login'),
                                reference: 'loginButton',
                                itemId: 'loginButton',
                                handler: () => me.onLogin(),
                            },
                        ],
                    },
                ];
                let ssoButtons = [];
                if (o.oidc) {
                    ssoButtons.push({
                        text: Ext.String.format(gettext('Continue with {0}'), Ext.htmlEncode(o.oidc.name)),
                        handler: () => me.onOIDC(),
                    });
                }
                if (o.proxy && o.proxy.status === 'ok') {
                    ssoButtons.push({
                        text: Ext.String.format(gettext('Continue as {0}'), Ext.htmlEncode(o.proxy.user)),
                        handler: () => me.onProxy(),
                    });
                }
                if (!passwordOK && o.oidc) {
                    ssoButtons.push({
                        text: gettext('Sign in with a local admin account'),
                        handler: function () {
                            me.down('form').setHidden(false);
                            this.setHidden(true);
                        },
                    });
                }
                if (ssoButtons.length) {
                    me.items.push({
                        xtype: 'container',
                        layout: { type: 'vbox', align: 'stretch' },
                        padding: '10 10 10 10',
                        defaults: { xtype: 'button', margin: '0 0 5 0' },
                        items: ssoButtons,
                    });
                }
                // AGPL-3.0 section 13: everyone who uses the hub can get its source
                me.items.push({ xtype: 'component', itemId: 'mcSource', cls: 'mc-source-link', html: '' });
                me.callParent();
                MC.hubCall('GET', '/hub/api/about')
                    .then((a) => !me.destroyed && me.down('#mcSource').update(MC.sourceLinkHtml(a)))
                    .catch(() => {});
            },

            onLogin: async function () {
                let me = this;
                let form = me.down('form').getForm();
                if (!form.isValid()) {
                    return;
                }
                let v = form.getValues();
                me.el.mask(gettext('Please wait...'), 'x-mask-loading');
                try {
                    await MC.hubCall('POST', '/hub/api/login', { username: v.username, password: v.password });
                    me.close();
                    me.onDone();
                } catch (err) {
                    me.el.unmask();
                    let emsg = err.code === 'invalid_credentials'
                        ? gettext('Login failed. Please try again')
                        : Ext.String.format('{0}<br>{1}', gettext('Login failed:'), Ext.htmlEncode(err.message));
                    Ext.Msg.alert(gettext('Error'), emsg, () => me.down('#passwordField').focus(true, true));
                }
            },

            onOIDC: async function () {
                let me = this;
                me.el.mask(gettext('Please wait...'), 'x-mask-loading');
                try {
                    let next = window.location.pathname + window.location.search + window.location.hash;
                    let out = await MC.hubCall('POST', '/hub/api/oidc/start', { next });
                    window.location.assign(out.url);
                } catch (err) {
                    me.el.unmask();
                    alertError(err);
                }
            },

            onProxy: async function () {
                let me = this;
                me.el.mask(gettext('Please wait...'), 'x-mask-loading');
                try {
                    await MC.hubCall('POST', '/hub/api/proxy/login');
                    me.close();
                    me.onDone();
                } catch (err) {
                    me.el.unmask();
                    alertError(err);
                }
            },
        });

        Ext.define('MC.window.HubSetup', {
            extend: 'Ext.window.Window',

            width: 450,
            modal: true,
            border: false,
            closable: false,
            resizable: false,
            layout: 'auto',
            title: Ext.String.format(gettext('{0} Setup'), 'PVE Multicluster'),
            defaultFocus: 'tokenField',
            defaultButton: 'setupButton',
            referenceHolder: true,

            items: [
                {
                    xtype: 'form',
                    layout: 'form',
                    bodyPadding: 10,
                    fieldDefaults: { labelAlign: 'right', allowBlank: false, labelWidth: 140 },
                    items: [
                        {
                            xtype: 'displayfield',
                            hideLabel: true,
                            value: gettext('Create the first hub administrator. The one-time setup token is printed in the hub\'s log.'),
                        },
                        {
                            xtype: 'textfield',
                            fieldLabel: gettext('Setup token'),
                            name: 'token',
                            itemId: 'tokenField',
                            inputAttrTpl: 'autocomplete=off',
                        },
                        {
                            xtype: 'textfield',
                            fieldLabel: gettext('User name'),
                            name: 'username',
                            inputAttrTpl: 'autocomplete=username',
                        },
                        {
                            xtype: 'textfield',
                            inputType: 'password',
                            fieldLabel: gettext('Password'),
                            name: 'password',
                            minLength: 10,
                            inputAttrTpl: 'autocomplete=new-password',
                        },
                        {
                            xtype: 'textfield',
                            inputType: 'password',
                            fieldLabel: gettext('Confirm password'),
                            name: 'confirm',
                            submitValue: false,
                            inputAttrTpl: 'autocomplete=new-password',
                            validator: function (value) {
                                let pw = this.up('form').getForm().findField('password').getValue();
                                return value === pw ? true : gettext('Passwords do not match');
                            },
                        },
                    ],
                },
            ],
            buttons: [
                {
                    text: gettext('Create'),
                    itemId: 'setupButton',
                    reference: 'setupButton',
                    handler: function () {
                        this.up('window').onSetup();
                    },
                },
            ],

            onSetup: async function () {
                let me = this;
                let form = me.down('form').getForm();
                if (!form.isValid()) {
                    return;
                }
                let v = form.getValues();
                me.el.mask(gettext('Please wait...'), 'x-mask-loading');
                try {
                    await MC.hubCall('POST', '/hub/api/setup', { token: v.token, username: v.username, password: v.password });
                    me.close();
                    me.onDone();
                } catch (err) {
                    me.el.unmask();
                    for (const [name, why] of Object.entries(err.fields || {})) {
                        form.findField(name)?.markInvalid(why);
                    }
                    alertError(err);
                }
            },
        });
    };
})();
