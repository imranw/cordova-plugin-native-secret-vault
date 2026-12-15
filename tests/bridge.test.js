'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const source = fs.readFileSync(require('node:path').join(__dirname, '../www/secure-storage.js'), 'utf8');
let calls = [];
let reply = { success: true, value: true };
const fakeModule = { exports: {} };
vm.runInNewContext(source, {
    module: fakeModule, Promise, Error,
    require: name => {
        assert.equal(name, 'cordova/exec');
        return (ok, fail, service, action, args) => {
            calls.push({ service, action, args: Array.from(args) });
            if (reply.success) ok(reply.value); else fail(reply.value);
        };
    }
});
const api = fakeModule.exports;
(async () => {
    assert.deepEqual(Object.keys(api).sort(), ['exists','generate','get','set']);
    reply = {success:true,value:'a'.repeat(64)};
    assert.equal(await api.generate('test.main'), 'a'.repeat(64));
    assert.deepEqual(calls.pop(), {service:'NativeSecretVault',action:'generate',args:['test.main']});
    assert.equal(await api.get('test.main'), 'a'.repeat(64));
    assert.deepEqual(calls.pop(), {service:'NativeSecretVault',action:'get',args:['test.main']});
    reply = {success:true,value:true};
    assert.equal(await api.set('test.restore', 'test-secret'), true);
    assert.deepEqual(calls.pop(), {service:'NativeSecretVault',action:'set',args:['test.restore','test-secret']});
    reply = {success:true,value:false};
    assert.equal(await api.exists('test.missing'), false);
    assert.deepEqual(calls.pop(), {service:'NativeSecretVault',action:'exists',args:['test.missing']});
    for (const code of ['INVALID_ARGUMENT','NOT_FOUND','ALREADY_EXISTS','UNAVAILABLE','KEY_MISSING','KEY_INVALID','INTEGRITY_ERROR','INCOMPLETE_STATE','STORAGE_ERROR','UNSUPPORTED_PLATFORM']) {
        reply = {success:false,value:{code, message:'must not leak'}};
        await assert.rejects(api.get('test.main'), e => e.code === code && e.message === code);
    }
    for (const value of ['native exception with secret', null, {code:'untrusted error details'}]) {
        reply = {success:false,value};
        await assert.rejects(api.get('test.main'), e => e.code === 'BRIDGE_ERROR' && e.message === 'BRIDGE_ERROR');
    }
    console.log('Bridge tests passed: routing, returned values, create-only API surface and sanitised errors.');
})().catch(e => { console.error(e); process.exitCode = 1; });
