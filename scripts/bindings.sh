#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
profile="${PROFILE:-debug}"
flags=""
[ "$profile" = release ] && flags="--release"
cargo build -p unspool-client $flags
case "$(uname -s)" in
  Darwin) lib="target/$profile/libunspool_client.dylib" ;;
  *) lib="target/$profile/libunspool_client.so" ;;
esac
out="target/bindings"
rm -rf "$out"
for language in swift kotlin; do
  cargo run -q -p unspool-client --features bindgen --bin uniffi-bindgen $flags -- \
    generate --library "$lib" --language "$language" --out-dir "$out/$language"
done
echo "$out"
