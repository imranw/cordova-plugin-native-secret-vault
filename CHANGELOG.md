# Changelog

## 1.0.5 (development candidate)

- Align package and plugin version metadata. Includes the Android directory sync compilation fix from 1.0.4.

## 1.0.4 (development candidate)

- Use the public Android SDK O_RDONLY flag and verify the directory descriptor before syncing.

## 1.0.3 (development candidate)

- Include Android public SDK credential-protected context fix; reject device-protected contexts, and handle missing activity/context.
- Declare cordova-android >=12.0.0 in both plugin.xml and npm Cordova metadata; keep app minSdk 24+. iOS support floor remains subject to qualification.
- Replace AtomicFile first-write path with authenticated, synced staging and same-directory promotion. Recover a sole authenticated staged record without replacing its secret. Preserve ambiguous/invalid state and never automatically replace or delete keys.
- Map task rejection and selected linkage failures to sanitised errors, without swallowing fatal VM errors; add 60-second JS watchdog on both platforms (not cancellation).
- Add production record-state desktop tests and extend device integration harness. Preserve existing cryptographic envelope and iOS implementation.
- Document backup/reinstall, lock screen, minification and recovery policies. Preserve MIT licence from public repository.
- No SQLCipher or application migration changes. No native build or physical device qualification claimed.

The release number intentionally avoids the previously discussed 1.0.1/1.0.2 tags. Confirm 1.0.3 is unused before tagging. Existing valid neutral-name v1 records are intended to be compatible. Do not downgrade after interrupted provisioning without verifying storage state.
