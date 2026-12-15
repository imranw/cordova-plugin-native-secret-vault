/* Development-only; call after deviceready, with a fresh disposable test installation.
 * Creates persistent test secrets. No delete method by design. Do not run on production.
 * Reusing the same runId is intended only for verifyAfterRestart(). Never log secrets. */
(function () {
    'use strict';
    function vault() { return cordova.plugins.nativeSecretVault; }
    function assert(condition) { if (!condition) throw new Error('SMOKE_ASSERTION_FAILED'); }
    function expectCode(promise, code) {
        return promise.then(function () { throw new Error('EXPECTED_REJECTION'); }, function (err) {
            assert(err.code === code);
        });
    }
    function prefix(runId) {
        assert(typeof runId === 'string' && /^[a-z0-9]{1,40}$/.test(runId));
        return 'nativevault.test.' + runId;
    }
    window.nativeVaultSmoke = {
        createAndVerify: function (runId) {
            var p = prefix(runId), a, b;
            return vault().exists(p + '.main').then(function (present) {
                assert(present === false);
                return expectCode(vault().get(p + '.missing'), 'NOT_FOUND');
            }).then(function () { return vault().generate(p + '.main'); })
              .then(function (value) {
                  a = value; assert(/^[a-f0-9]{64}$/.test(a));
                  return vault().generate(p + '.sync');
              }).then(function (value) {
                  b = value; assert(/^[a-f0-9]{64}$/.test(b) && a !== b);
                  return expectCode(vault().generate(p + '.main'), 'ALREADY_EXISTS');
              }).then(function () { return expectCode(vault().set(p + '.main', 'test'), 'ALREADY_EXISTS'); })
              .then(function () { return vault().get(p + '.main'); })
              .then(function (value) { assert(value === a); return vault().get(p + '.sync'); })
              .then(function (value) { assert(value === b); return vault().set(p + '.known', 'disposable-test-value'); })
              .then(function (ok) { assert(ok === true); return vault().get(p + '.known'); })
              .then(function (value) { assert(value === 'disposable-test-value'); return expectCode(vault().get('../bad'), 'INVALID_ARGUMENT'); })
              .then(function () { return 'PASS: create, read, duplicates and validation'; });
        },
        verifyAfterRestart: function (runId) {
            var p = prefix(runId), a;
            return vault().get(p + '.known').then(function (value) {
                assert(value === 'disposable-test-value'); return vault().get(p + '.main');
            }).then(function (value) {
                a = value; assert(/^[a-f0-9]{64}$/.test(a)); return vault().get(p + '.sync');
            }).then(function (value) {
                assert(/^[a-f0-9]{64}$/.test(value) && a !== value);
                return 'PASS: stored test secrets readable';
            });
        }
    };
}());
