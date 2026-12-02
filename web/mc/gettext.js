// SPDX-License-Identifier: AGPL-3.0-or-later
// Stand-ins for the translation functions when no language file is loaded (as the stock index).
function gettext(message) { return message; }
function ngettext(singular, plural, count) { return count === 1 ? singular : plural; }
function pgettext(context, message) { return message; }
function npgettext(context, singular, plural, count) { return count === 1 ? singular : plural; }
