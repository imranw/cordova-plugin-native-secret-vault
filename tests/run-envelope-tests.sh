#!/usr/bin/env sh
set -eu
cd "$(dirname "$0")/.."
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
javac -d "$work" --release 11 src/android/SecretEnvelope.java src/android/VaultRecordStore.java tests/SecretEnvelopeTest.java tests/VaultRecordStoreTest.java
java -cp "$work" nativevault.cordova.securestorage.SecretEnvelopeTest
java -cp "$work" nativevault.cordova.securestorage.VaultRecordStoreTest
