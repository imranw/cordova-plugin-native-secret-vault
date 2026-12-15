'use strict';
var exec = require('cordova/exec');
var SERVICE = 'NativeSecretVault';
var WATCHDOG_MS = 60000;

function failure(code) {
    var error = new Error(code);
    error.code = code;
    return error;
}

// Never keep a secret in module state. Native validation is authoritative.
function invoke(action, args) {
    return new Promise(function (resolve, reject) {
        var settled = false;
        var timer = setTimeout(function () {
            if (settled) return;
            settled = true;
            // A timeout is not cancellation. The native operation may still complete.
            reject(failure('TIMEOUT'));
        }, WATCHDOG_MS);
        function finish(callback, value) {
            if (settled) return;
            settled = true;
            clearTimeout(timer);
            callback(value);
        }
        try {
            exec(function (value) { finish(resolve, value); }, function (error) {
                // Only known, non-sensitive native error codes cross the bridge.
                var code = error && typeof error.code === 'string' ? error.code : 'BRIDGE_ERROR';
                var known = ['INVALID_ARGUMENT', 'NOT_FOUND', 'ALREADY_EXISTS', 'UNAVAILABLE',
                    'KEY_MISSING', 'KEY_INVALID', 'INTEGRITY_ERROR', 'INCOMPLETE_STATE',
                    'STORAGE_ERROR', 'UNSUPPORTED_PLATFORM'];
                if (known.indexOf(code) === -1) code = 'BRIDGE_ERROR';
                finish(reject, failure(code));
            }, SERVICE, action, args);
        } catch (ignored) {
            finish(reject, failure('BRIDGE_ERROR'));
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
