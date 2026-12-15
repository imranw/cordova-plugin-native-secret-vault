# Qualification gates (development/test devices only)

Record platform version, device model, OS security patch, WebView, Cordova CLI/platforms, app build/signing identity, plugin commit and results. Use synthetic data only. Never log database keys or patient data.

## Completed here

* JavaScript mock bridge tests: routing, success values, stable sanitised error contract, no destructive method exposed.
* Desktop Java envelope tests: 220 assertions including round-trip, random IV, wrong key and alias, individual byte tampering, truncation, extra data, bounds, input validation. Uses desktop JCA, not Android Keystore.
* Static package manifest and ZIP verification. See VALIDATION.txt.

## Required before pilot

| Test | Acceptance criterion |
|---|---|
| Cordova Android 15.1.0 debug and release | Compiles and installs with minSdk 24, no manifest overrides. No unexpected dependency or permissions. |
| Android 7.0/7.1 physical handhelds | Generate/set/get/exists succeed. Separate 64-char secrets. Duplicate creates rejected. Check device-specific AES-256 support. |
| Modern Android physical handheld | Repeat; test 32/64-bit architectures as applicable and release optimisations. |
| Existing Cordova iOS platform, Xcode archive and physical iPhones | Plugin registers and all methods work. Check deployment target, signing, accessibility and default access group. |
| Restart after first unlock; airplane mode | Original secrets still usable; no connectivity or prompt. |
| Cold boot before first unlock | No secret available; no new key created. Native return codes may vary. |
| Background fetch / geolocation while screen locked | Actual application background entry point can reopen both databases after first unlock, subject to OS scheduling. |
| PIN change/removal, biometric changes | Original secrets remain accessible on supported device/policy, or fail closed and enter controlled recovery. Never silently replace. Test with screen lock enabled normally. |
| Duplicate generate and concurrent operations | One creation succeeds, other duplicate rejected; original remains unchanged. |
| Invalid args and max-length values | Same validation on both platforms. |
| Simulated crash during key provisioning | Existing key remains unchanged, or incomplete alias is rejected. No auto-reset. Recovery workflow resolves state. |
| Missing Android record while key exists | INCOMPLETE_STATE (or other failure), no regeneration. |
| Missing Android wrapping key while record exists | KEY_MISSING (or other failure), no regeneration. |
| Corrupted/swapped/truncated encrypted record | Error, not plaintext or missing. |
| Backup/restore and reinstall | No unintended export; lost keys fail closed; iOS persistent Keychain items handled correctly. Database file identity and alias mapping verified. |
| Signed application update and Cordova/plugin upgrade | Same original key and database accessible. No alias or access-group change. |
| Device-level forensic review | No plaintext secret in plugin files, preferences, logs or backups; document JS memory limitation. Check release instrumentation and debug settings. |
| Independent source/security review | Crypto usage, key lifecycle, platform behaviour, bridge threat model and dependencies accepted. |

`examples/device-smoke-test.js` can be included temporarily in a development harness and called from a device-ready handler. `nativeVaultSmoke.createAndVerify('run01')` and `nativeVaultSmoke.verifyAfterRestart('run01')` return non-sensitive success messages. Use a new unique run ID for each creation test. For definitive persistence tests, create a synthetic SQLCipher database with a generated secret, store known non-sensitive rows, and verify the same database opens after restart/update. The smoke test checks readability, not byte-for-byte cross-restart equality of generated secrets; the synthetic database test covers that. No test secrets should be used in production.

## Separate application migration gate

Migration is not implemented by this plugin. Require independently verified migration of main and sync DBs, legacy format fixtures, `user_version`, all pending payloads and IDs, attachment/location data, local work queue, offline upgrade, interrupted export/rekey at every state, disk full, both DBs partially migrated, crash recovery, lost keys, skipped migration release, failed server recovery, no plaintext logs, and removal of legacy credentials. Require a pilot before production rollout.
