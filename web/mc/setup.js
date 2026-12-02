// SPDX-License-Identifier: AGPL-3.0-or-later
// The globals the stock index page sets before proxmoxlib.js, with "no cluster yet" values.
// Per-cluster values (user, node, CSRF) are provided by /mc/multicluster.js.
(function () {
    'use strict';
    let data = document.documentElement.dataset;
    window.Proxmox = {
        Setup: { auth_cookie_name: 'PVEAuthCookie' },
        defaultLang: data.lang || 'en',
        NodeName: '',
        NodeArch: 'amd64',
        UserName: '',
        CSRFPreventionToken: null,
        ConsentText: '',
        UIVersion: data.uiversion || '',
    };
    window.MCBoot = { hubConsent: data.consent || '' };
})();
