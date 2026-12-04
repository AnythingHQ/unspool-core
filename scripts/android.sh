#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
cargo ndk -t arm64-v8a -t armeabi-v7a -t x86_64 -o apps/android/app/src/main/jniLibs build -p unspool-client --release
./scripts/bindings.sh >/dev/null
echo "apps/android is ready: gradle -p apps/android assembleDebug"
