'use strict';
var exec = require('cordova/exec');
var SERVICE = 'NativeSecretVault';

// Never keep a secret in module state. Native validation is authoritative.
function invoke(action, args) {
    return new Promise(function (resolve, reject) {
        try {
            exec(resolve, function (error) {
            // Only known, non-sensitive native error codes cross the bridge.
            var code = error && typeof error.code === 'string' ? error.code : 'BRIDGE_ERROR';
            var known = ['INVALID_ARGUMENT', 'NOT_FOUND', 'ALREADY_EXISTS', 'UNAVAILABLE',
                'KEY_MISSING', 'KEY_INVALID', 'INTEGRITY_ERROR', 'INCOMPLETE_STATE',
                'STORAGE_ERROR', 'UNSUPPORTED_PLATFORM'];
            if (known.indexOf(code) === -1) code = 'BRIDGE_ERROR';
            var e = new Error(code);
            e.code = code;
            reject(e);
            }, SERVICE, action, args);
        } catch (ignored) {
            var e = new Error("BRIDGE_ERROR");
            e.code = "BRIDGE_ERROR";
            reject(e);
        }
    });
}

module.exports = {
    // Generate a new 32-byte random secret, store it, then return its hex string.
    generate: function (alias) { return invoke('generate', [alias]); },
    // Create only. Never overwrites. Useful for authorised recovery into a new alias.
    set: function (alias, value) { return invoke('set', [alias, value]); },
    get: function (alias) { return invoke('get', [alias]); },
    // True only if the secret can actually be read; false only if absent.
    exists: function (alias) { return invoke('exists', [alias]); }
};
