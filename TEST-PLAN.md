# Qualification gates (development/test devices only)

Record platform version, device model, OS security patch, WebView, Cordova CLI/platforms, app build/signing identity, plugin commit and results. Use synthetic data only. Never log database keys or patient data.

## Completed here

* JavaScript mock bridge tests: routing, success values, stable sanitised error contract, no destructive method exposed.
* Desktop Java envelope tests: 220 assertions including round-trip, random IV, wrong key and alias, individual byte tampering, truncation, extra data, bounds, input validation. Uses desktop JCA, not Android Keystore.
* Desktop Java production record-state tests: 78 assertions using real files, desktop substitute keys and injected directory-sync failures; not Android Keystore.
* Bridge watchdog/late-response tests using fake timers.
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
| Simulated crash during key provisioning | At each boundary (before key generation, key generated, partial stage, full stage, rename, before callback), restart. Valid sole staged record is recovered; incomplete/ambiguous state rejects. No auto-reset. Recovery workflow resolves state. |
| Directory sync failures | Reject safely; original encrypted state retained, subsequent retrieval of valid record returns same secret. Test on each target filesystem/device. |
| Upgrade from original v1 | Existing valid `.ess` record and Keychain value unchanged, existing SQLCipher DB still opens. Test before and after signed upgrade. |
| Watchdog | Suppress callback in a test harness, verify TIMEOUT; late native completion does not resolve old promise; retrieve original alias to establish state. |
| Missing Android record while key exists | INCOMPLETE_STATE (or other failure), no regeneration. |
| Missing Android wrapping key while record exists | KEY_MISSING (or other failure), no regeneration. |
| Corrupted/swapped/truncated encrypted record | Error, not plaintext or missing. |
| Backup/restore and reinstall | No unintended export; lost keys fail closed; iOS persistent Keychain items handled correctly. Database file identity and alias mapping verified. |
| Signed application update and Cordova/plugin upgrade | Same original key and database accessible. No alias or access-group change. |
| Device-level forensic review | No plaintext secret in plugin files, preferences, logs or backups; document JS memory limitation. Check release instrumentation and debug settings. |
| Independent source/security review | Crypto usage, key lifecycle, platform behaviour, bridge threat model and dependencies accepted. |

`examples/device-smoke-test.js` can be included temporarily in a development harness and called from a device-ready handler. `nativeVaultSmoke.createAndVerify('run01')` and `nativeVaultSmoke.verifyAfterRestart('run01')` return non-sensitive success messages. Use a new unique run ID for each creation test. Run `nativeVaultSmoke.extendedNativeChecks('run02')` on actual Android and iOS devices for concurrent duplicate creates and maximum alias/value lengths. This is a device integration harness, not a completed native test. For definitive persistence tests, create a synthetic SQLCipher database with a generated secret, store known non-sensitive rows, and verify the same database opens after restart/update. The smoke test checks readability, not byte-for-byte cross-restart equality of generated secrets; the synthetic database test covers that. No test secrets should be used in production.

## Separate application migration gate

Migration is not implemented by this plugin. Require independently verified migration of main and sync DBs, legacy format fixtures, `user_version`, all pending payloads and IDs, attachment/location data, local work queue, offline upgrade, interrupted export/rekey at every state, disk full, both DBs partially migrated, crash recovery, lost keys, skipped migration release, failed server recovery, no plaintext logs, and removal of legacy credentials. Require a pilot before production rollout.

## Native fault injection (test builds only)

On a disposable Android test app, temporarily instrument the production state machine at each boundary to terminate the process or inject an I/O failure. Do not ship these hooks. Restart without altering the app identity or clearing data. Record only error codes and comparisons against known synthetic values; never record actual secrets. Test a key-only state, incomplete `.pending`, authenticated `.pending`, `.new`, `.bak`, multiple candidates, absent key, corrupt record and full final record. The desktop suite covers these logical states but not Android filesystem/Keystore implementation behaviour. Test on at least two Android 7.x models. On iOS run the device harness, signed upgrade, locked-screen/reboot, concurrent calls, reinstall, backup/restore, and interrupted creation tests; the original Keychain implementation is unchanged.
