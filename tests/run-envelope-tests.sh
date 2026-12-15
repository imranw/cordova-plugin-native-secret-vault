#!/usr/bin/env sh
set -eu
cd "$(dirname "$0")/.."
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
javac -d "$work" src/android/SecretEnvelope.java tests/SecretEnvelopeTest.java
java -cp "$work" nativevault.cordova.securestorage.SecretEnvelopeTest
