#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RUST_DIR="$ROOT/../rust/edge-core"
IOS_DIR="$ROOT"
cd "$RUST_DIR"

cargo build --lib
mkdir -p target/uniffi/swift
cargo run --bin uniffi-bindgen -- generate \
  --library target/debug/libiaogpt_mobile_edge_core.dylib \
  --language swift \
  --out-dir target/uniffi/swift

cargo build --release --target aarch64-apple-ios
cargo build --release --target aarch64-apple-ios-sim
cargo build --release --target x86_64-apple-ios
cargo build --release --target aarch64-apple-darwin
cargo build --release --target x86_64-apple-darwin

lipo -create \
  target/aarch64-apple-ios-sim/release/libiaogpt_mobile_edge_core.a \
  target/x86_64-apple-ios/release/libiaogpt_mobile_edge_core.a \
  -output target/libiaogpt_mobile_edge_core-ios-simulator-universal.a

lipo -create \
  target/aarch64-apple-darwin/release/libiaogpt_mobile_edge_core.a \
  target/x86_64-apple-darwin/release/libiaogpt_mobile_edge_core.a \
  -output target/libiaogpt_mobile_edge_core-macos-universal.a

mkdir -p "$IOS_DIR/Frameworks"

xcodebuild -create-xcframework \
  -library target/aarch64-apple-ios/release/libiaogpt_mobile_edge_core.a \
  -headers target/uniffi/swift \
  -library target/libiaogpt_mobile_edge_core-ios-simulator-universal.a \
  -headers target/uniffi/swift \
  -library target/libiaogpt_mobile_edge_core-macos-universal.a \
  -headers target/uniffi/swift \
  -output "$IOS_DIR/Frameworks/iaogpt_mobile_edge_coreFFI.xcframework"

mkdir -p "$IOS_DIR/Sources/IAOGPTEdge/Generated"
find target/uniffi/swift -maxdepth 1 -type f -name '*.swift' -exec cp {} "$IOS_DIR/Sources/IAOGPTEdge/Generated/" \;
