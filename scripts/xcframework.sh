#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
for target in aarch64-apple-ios aarch64-apple-ios-sim; do
  cargo build -p unspool-client --release --target "$target"
done
./scripts/bindings.sh >/dev/null
out=apps/ios
rm -rf "$out/UnspoolClient.xcframework" "$out/Generated"
mkdir -p "$out/Generated" "$out/headers"
cp target/bindings/swift/unspool_client.swift "$out/Generated/"
cp target/bindings/swift/unspool_clientFFI.h "$out/headers/"
cp target/bindings/swift/unspool_clientFFI.modulemap "$out/headers/module.modulemap"
xcodebuild -create-xcframework \
  -library target/aarch64-apple-ios/release/libunspool_client.a -headers "$out/headers" \
  -library target/aarch64-apple-ios-sim/release/libunspool_client.a -headers "$out/headers" \
  -output "$out/UnspoolClient.xcframework"
rm -rf "$out/headers"
(cd "$out" && xcodegen generate)
