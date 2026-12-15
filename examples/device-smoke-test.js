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
        // Runs through the actual native Android/Keychain bridge on a test device.
        // Use a new run ID. Deliberately creates permanent disposable aliases.
        extendedNativeChecks: function (runId) {
            var p = prefix(runId), a = p + '.concurrent';
            var maxAlias = p + '.max';
            maxAlias += new Array(129 - maxAlias.length).join('a');
            var maxValue = new Array(4097).join('x');
            function result(promise) {
                return promise.then(function (value) { return {ok:true, value:value}; },
                    function (err) { return {ok:false, code:err.code}; });
            }
            return Promise.all([result(vault().generate(a)), result(vault().generate(a))])
                .then(function (results) {
                    var wins = results.filter(function (r) { return r.ok; });
                    var losses = results.filter(function (r) { return !r.ok; });
                    assert(wins.length === 1 && losses.length === 1 && losses[0].code === 'ALREADY_EXISTS');
                    return vault().get(a).then(function (value) { assert(value === wins[0].value); });
                }).then(function () { return vault().set(maxAlias,maxValue); })
                  .then(function (ok) { assert(ok === true); return vault().get(maxAlias); })
                  .then(function (value) { assert(value === maxValue); return expectCode(vault().get(maxAlias+'a'),'INVALID_ARGUMENT'); })
                  .then(function () { return expectCode(vault().set(p+'.invalid','contains space'),'INVALID_ARGUMENT'); })
                  .then(function () { return expectCode(vault().set(p+'.oversize',maxValue+'x'),'INVALID_ARGUMENT'); })
                  .then(function () { return 'PASS: native concurrency and boundary checks'; });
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
