# Native Secret Vault 1.0.4

Standalone native Cordova secure storage, designed to protect long-lived application secrets at rest. It has no dependency on SQLCipher and does not modify the installed SQLCipher adapter. This is a development candidate, not a certified or production-qualified release.

## Platform design

| Platform | Implementation |
|---|---|
| Android API 24+ (including Android 7.1/API 25) | Native Android Keystore AES-256-GCM, a non-exportable wrapping key per alias, provider-generated 96-bit IV, 128-bit authentication tag, alias-bound authenticated data, encrypted records in credential-protected no-backup app storage. No external Android libraries. |
| iOS | Generic-password Keychain items using `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`, non-synchronisable, no explicit shared access group. No additional libraries other than Apple's Security framework. |
| Browser | Deliberately unsupported. No insecure fallback. |

Hardware backing depends on the Android device and its Keystore implementation; it is not guaranteed or asserted. Android authentication-bound keys are deliberately not used, to permit unattended access following the first device unlock. iOS items are unavailable until the first unlock after restart. OS/device policy can still prevent access. The plugin does not bypass the lock screen.

## Install

Extract the ZIP into a permanent source-controlled directory outside `platforms/` and `plugins/`. From the root of your Cordova project (Windows CMD):

```cmd
cordova plugin ls
cordova plugin add "C:\CordovaPlugins\cordova-plugin-native-secret-vault"
cordova plugin ls
cordova clean android
cordova build android
```

Adjust the path to where you extracted it. Do not remove other secure storage plugins from a production installation without analysing existing secrets. If using SQLCipher, retain your existing adapter. Use cordova-android 12.0.0 or later and configure Android minSdkVersion to 24 or higher. The engine requirement is a declared support floor, not proof of testing every platform release. The engine metadata does not override an application minimum SDK. The Android code uses only public SDK APIs (the hidden createCredentialProtectedStorageContext method is not used). No Gradle overrides, permissions, Maven dependencies or Pod dependencies are required by this plugin. Build iOS on a Mac with your existing Cordova iOS and Xcode configuration:

```sh
cordova build ios
```

The actual minimum iOS version is determined by your Cordova iOS platform and the application's deployment target. The plugin uses long-established Objective-C Keychain APIs. This package has not been built with your Android or iOS SDKs; API compatibility is a design target, not a verified build result. No changes to Cordova platforms or SQLCipher are bundled.

The plugin identity and storage namespace are part of the persistent key format. Version 1.0.4 retains the neutral-name v1 storage namespace, filenames, ESS1 envelope, iOS service identifier and API. Existing valid neutral-name records are intended to remain readable without rekeying; qualify this with a signed app upgrade. Secrets from a differently named prototype are not automatically accessible. Do not replace a build holding database keys without a verified recovery plan.

## JavaScript API

Use only after Cordova `deviceready` / `$ionicPlatform.ready`. The API returns native JavaScript Promises. Wrap with AngularJS `$q.when()` where digest integration is needed. No initialise call is required.

```javascript
var vault = cordova.plugins.nativeSecretVault;
```

| Method | Resolves to | Behaviour |
|---|---|---|
| `generate(alias)` | 64-character lowercase hex string | Create a new random 32-byte secret with the OS CSPRNG, persist, verify and return it. Duplicate alias rejects. |
| `set(alias, value)` | `true` | Create-only import of a caller-supplied secret; persist and verify. Duplicate alias rejects. |
| `get(alias)` | string | Retrieve and authenticate an existing secret. Rejects if unavailable, missing or corrupt. |
| `exists(alias)` | boolean | True only if the existing secret can be read. False only when the native store reports absence. All other errors reject. |

Aliases are case-sensitive in the intended stores and must contain 1 to 128 ASCII letters, digits, dots, underscores or hyphens, beginning with a letter or digit. Use lowercase versioned aliases in your application. Values must contain 1 to 4096 printable non-space ASCII characters (U+0021 through U+007E). The deliberately narrow string contract covers generated hex passwords and many API tokens. Do not store arbitrary Unicode or binary data without an explicit encoding. Never use aliases for sensitive information or patient identifiers.

Example for an explicitly confirmed fresh installation only:

```javascript
vault.generate('app.main.db.key.v1').then(function (key) {
    // Pass directly to the existing SQLCipher options.key. Never log key.
});
```

Normal startup:

```javascript
vault.get('app.main.db.key.v1').then(function (key) {
    // Use existing SQLCipher opening service.
});
```

There is intentionally no overwrite, remove, clear, list, get-or-create, or browser fallback in this release. These omissions protect long-lived database credentials from accidental destruction. Rotation/recovery should use a new versioned alias and an application-level journal, not destructive updates. Old aliases remain until a separately designed, reviewed retirement procedure is implemented. This is not a general-purpose credential deletion API.

### Error contract

Errors are rejected `Error` objects with stable `error.code` and a message containing only the same code. No provider exceptions or secret values are returned in error messages.

| Code | Meaning / action |
|---|---|
| `NOT_FOUND` | No record found. Do not assume it is a new installation. If a DB exists, stop and recover its original key. |
| `ALREADY_EXISTS` | Create rejected; never overwrites. Use get only when that alias is known to belong to the expected database. |
| `UNAVAILABLE` | First unlock or native security service/authentication issue; wait for unlock or investigate. |
| `KEY_MISSING` | Android record exists but its Keystore key is absent. Recovery required. |
| `KEY_INVALID` | Keystore key unusable or unexpected key type; investigate/recover. |
| `INTEGRITY_ERROR` | Invalid record, authentication failure or read-back mismatch. Do not open or recreate DB. |
| `INCOMPLETE_STATE` | Android wrapping key or record left incomplete; preserve evidence and recover. |
| `INVALID_ARGUMENT` | Invalid action arguments. |
| `STORAGE_ERROR` | Other native error, including some provider failures or I/O errors. Do not treat as absence. |
| `UNSUPPORTED_PLATFORM` | Android below API 24. |
| `BRIDGE_ERROR` | Unexpected Cordova bridge error (including unavailable plugin). |
| `TIMEOUT` | No bridge response within 60 seconds of active JS timer operation. Native work may still complete. Do not treat as absence or cancel/recreate. |

The watchdog applies to every operation on both platforms. It is a JavaScript timer, not a native deadline; suspension or a blocked WebView can delay it. It cannot cancel native work or recover a dead process. After a timeout, discard the timed-out result, reassess the original alias with `get`, and follow your application provisioning/recovery journal. Never use a different alias or password just because the timer fired. Some OS/provider failures are intentionally grouped under STORAGE_ERROR; callers must not depend on distinguishing every native failure. A rejected create may have partially or fully persisted its value. Never retry with a different password blindly. Check state with `get` under the correct provisioning/recovery journal. A missing key and missing ciphertext together cannot be distinguished from fresh provisioning by this plugin. iOS also cannot identify all historical deletion/reinstall cases. An existing database must never be silently rekeyed or recreated because a key is missing.

## Application integration and security boundaries

See `examples/database-key-service.js` for an AngularJS service illustrating normal retrieval and explicit fresh provisioning. Adapt it to your own app module; it is not automatically installed. `examples/device-smoke-test.js` is a development-only smoke test. Both are examples, not changes to your actual application.

The plugin protects the secrets at rest, not against a compromised running application. `get` and `generate` intentionally return the secret through the Cordova bridge. Your unmodified SQLCipher plugin may retain `options.key` in its opening arguments. JS and native strings cannot reliably be erased from memory; no claim is made that secrets are transient or inaccessible to instrumentation. Any JavaScript that can execute in the trusted WebView can call this API. Restrict navigation, remote content, script injection and bridge access; disable production debugging and WebView inspection. Use secure device management and a screen lock; lack of mandatory per-access authentication is an explicit availability trade-off. Android 7.1 is an obsolete OS and carries residual security risks.

Avoid logging secrets, SQL parameters, `PRAGMA key/rekey` statements, bridge calls, options, raw provider exceptions or database contents. Existing application error logging must be reviewed independently. This plugin does not change those logs or protect against crash dumps, debugging, rooted/jailbroken devices, backups of unrelated files, or malicious scripts.

Android uses `getNoBackupFilesDir()` in credential-protected storage, per-alias Keystore wrapping keys and an explicitly staged create. The encrypted `.ess.pending` record is written and synced, its directory is synced, its contents are authenticated using the stored key, and it is renamed to the original `.ess` filename in the same directory. The directory is synced again and the final record is authenticated. No plaintext secret files are created. A sole, fully authenticated staged record (including legacy `.new` or `.bak`) can be promoted by `get`, `exists` or a duplicate create check, preserving the original secret. Multiple candidate records, missing keys, and invalid or partial records fail closed without deletion or key replacement. An interrupted create before a complete record exists can still leave an unusable alias: Keystore and filesystem persistence are not a single atomic transaction. Directory fsync failures are surfaced rather than ignored, including during reads; qualify filesystem/provider support on actual handhelds. In-process serialisation assumes one app process; do not call from multiple Android processes. Android Keystore keys are not exported or backed up. iOS Keychain records use the bundle identifier as part of their service name, and the application's default access group. Review your signing entitlements and access groups; do not share this default group with untrusted apps. Keychain items may survive uninstall/reinstall on iOS; do not assume either survival or erasure. If an alias already exists, verify ownership and retrieve its original value instead of blindly generating a new one. Never infer that a database is safe to recreate from the absence of a Keychain item. Keep package identity, signing and key namespace stable during upgrades.

## Backup, release builds and application recovery

The plugin does not change application backup policies. Device-bound secrets cannot be transferred with a database backup. Exclude the database files, journals/WAL/SHM, and migration copies from inappropriate Android cloud backups and device transfers (review legacy fullBackupContent and Android 12+ dataExtractionRules; allowBackup alone may not cover all OEM transfers). Apply the corresponding iOS database file backup exclusions. If recovery is required, establish a separately authorised escrow/recovery process before rekeying. Review backup behaviour on physical devices.

When enabling R8/minification, verify that Cordova's keep rules cover the native plugin entry point; otherwise add this application-level rule and test a minified release:

```proguard
-keep class nativevault.cordova.securestorage.NativeSecretVault { *; }
```

No consumer application changes, server recovery, or native SQLCipher migration are included. Non-secret migration completion markers should use a recoverable application journal rather than provisioning additional permanent vault aliases. Actual database readability and integrity checks must remain authoritative. Never treat a missing or damaged marker as authority to overwrite a key or delete a database.

## Migration and recovery (not implemented in this ZIP)

This is a standalone key store; it does **not** migrate either database, change SQLCipher formats, implement server escrow, or remove the old password from the application. No data is modified on installation. For existing installations:

1. Take a consistent encrypted recovery backup of both databases, including committed WAL content where relevant. Freeze foreground writes and background sync.
2. Establish a persistent migration journal outside the two databases, with per-database states and versioned aliases. Confirm current DB file identity and legacy format. Do not store plaintext keys in the journal.
3. Generate and persist the new device-specific secret(s) according to the application’s database key policy (one shared key per device or independent per-database keys). If escrow is approved, securely confirm escrow before rekeying. If provisioning is interrupted, use the journal to identify keys already created. Never generate over an existing alias.
4. Open legacy databases and migrate using a separately qualified SQLCipher rekey or encrypted export workflow. Preserve schema versions, pending sync rows, attachments, location records and local work queues. Verify integrity and data equivalence; close and reopen with the new keys.
5. Commit the new active database/alias mapping only after both are independently validated. Make interruptions recoverable, including a partially migrated pair. Never fall back to the shared password after migration commits. Remove legacy encrypted backup copies when retention/recovery policy allows; historical copies may remain vulnerable to the old password.
6. Remove the embedded legacy password in a later release once skipped-version upgrades and recovery have been addressed.

If OS storage is lost, recovery requires the original SQLCipher key and an intact database. An authorised recovery flow can import the original key into a *new* alias with `set` and update the application's mapping only after verification. The server, if used, must have independent key protection (e.g. a managed KMS), authenticated device and administrator access, auditing and tenant isolation. Do not store plaintext escrow keys or expose them in logs. If no recovery copy exists, data encrypted with a lost key may be permanently inaccessible. Device reset or uninstall can also erase the database itself; escrow cannot recover missing data.

## Testing and release gate

Run `npm test` for the mock Cordova bridge tests and `sh tests/run-envelope-tests.sh` for the desktop Java authenticated record tests (JDK required). The latter tests the envelope format with a desktop JCA key, not Android Keystore. On Windows PowerShell, equivalent commands:

```powershell
$testDir = Join-Path $env:TEMP ([guid]::NewGuid().ToString())
New-Item -ItemType Directory -Path $testDir | Out-Null
try {
    javac -d $testDir src/android/SecretEnvelope.java tests/SecretEnvelopeTest.java
    if ($LASTEXITCODE -ne 0) { throw 'javac failed' }
    java -cp $testDir nativevault.cordova.securestorage.SecretEnvelopeTest
    if ($LASTEXITCODE -ne 0) { throw 'Java test failed' }
} finally { Remove-Item -Recurse -Force $testDir }
```

Read `TEST-PLAN.md` before integrating. This delivery has been source-reviewed and tested with a mock bridge and desktop cryptographic provider only. No Android SDK, Cordova CLI or Apple Xcode SDK was available to execute native builds here. Do not deploy to production before build, device, security and migration qualification.

## Design references

* Android KeyGenParameterSpec: https://developer.android.com/reference/android/security/keystore/KeyGenParameterSpec
* Android KeyGenParameterSpec.Builder: https://developer.android.com/reference/android/security/keystore/KeyGenParameterSpec.Builder
* Apple Keychain accessibility: https://developer.apple.com/documentation/security/ksecattraccessibleafterfirstunlockthisdeviceonly
* Cordova Android plugins: https://cordova.apache.org/docs/en/latest/guide/platforms/android/plugin.html
* Cordova iOS plugins: https://cordova.apache.org/docs/en/latest/guide/platforms/ios/plugin.html
* Cordova plugin.xml: https://cordova.apache.org/docs/en/latest/plugin_ref/spec.html

## Licensing

No third-party plugin source is bundled. No project licence has been selected; the repository owner should add the intended licence and appropriate copyright notice before publishing for reuse. The package is marked private to prevent accidental npm publication; this does not prevent installation from a local directory or a public Git repository.
