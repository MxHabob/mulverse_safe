#!/usr/bin/env bash
set -euo pipefail

# Build native Android (.so) and/or iOS (.xcframework) binaries for @mulverse/ms-pqv-mobile
# and sync UniFFI generated Kotlin & Swift sources into android/ and ios/.
#
# Usage:
#   ./scripts/build-mobile-libs.sh android   # requires Android NDK + rustup android targets
#   ./scripts/build-mobile-libs.sh ios       # requires macOS + Xcode + rustup ios targets
#   ./scripts/build-mobile-libs.sh all

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MOBILE_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
RUST_DIR="$(cd "$MOBILE_DIR/../rust" && pwd)"
MODE="${1:-android}"

sync_generated_sources() {
  mkdir -p "$MOBILE_DIR/android/src/main/java/uniffi/ms_pqv_ffi" "$MOBILE_DIR/ios"
  cp "$MOBILE_DIR/generated/kotlin/uniffi/ms_pqv_ffi/ms_pqv_ffi.kt" \
     "$MOBILE_DIR/android/src/main/java/uniffi/ms_pqv_ffi/ms_pqv_ffi.kt"
  cp "$MOBILE_DIR/generated/swift/ms_pqv_ffi.swift" "$MOBILE_DIR/ios/ms_pqv_ffi.swift"
  cp "$MOBILE_DIR/generated/swift/ms_pqv_ffiFFI.h" "$MOBILE_DIR/ios/ms_pqv_ffiFFI.h"
  cp "$MOBILE_DIR/generated/swift/ms_pqv_ffiFFI.modulemap" "$MOBILE_DIR/ios/module.modulemap"
}

build_android() {
  local ndk_dir="${ANDROID_NDK_HOME:-}"
  if [[ -z "$ndk_dir" && -n "${ANDROID_HOME:-}" && -d "$ANDROID_HOME/ndk" ]]; then
    ndk_dir="$(ls -d "$ANDROID_HOME"/ndk/* 2>/dev/null | sort -V | tail -n 1)"
  fi
  if [[ -z "$ndk_dir" || ! -d "$ndk_dir" ]]; then
    echo "ERROR: Set ANDROID_NDK_HOME or install Android NDK under \$ANDROID_HOME/ndk" >&2
    exit 1
  fi

  local host_tag="linux-x86_64"
  if [[ "$(uname -s)" == "Darwin" ]]; then host_tag="darwin-x86_64"; fi
  local toolchain="$ndk_dir/toolchains/llvm/prebuilt/$host_tag/bin"
  local api_level="${ANDROID_API_LEVEL:-24}"

  echo "Using Android NDK: $ndk_dir (API $api_level)"
  rustup target add aarch64-linux-android x86_64-linux-android

  (
    cd "$RUST_DIR"
    CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$toolchain/aarch64-linux-android${api_level}-clang" \
    CC_aarch64_linux_android="$toolchain/aarch64-linux-android${api_level}-clang" \
    AR_aarch64_linux_android="$toolchain/llvm-ar" \
      cargo build -p ms-pqv-ffi --target aarch64-linux-android --release

    CARGO_TARGET_X86_64_LINUX_ANDROID_LINKER="$toolchain/x86_64-linux-android${api_level}-clang" \
    CC_x86_64_linux_android="$toolchain/x86_64-linux-android${api_level}-clang" \
    AR_x86_64_linux_android="$toolchain/llvm-ar" \
      cargo build -p ms-pqv-ffi --target x86_64-linux-android --release
  )

  mkdir -p "$MOBILE_DIR/android/src/main/jniLibs/arm64-v8a" \
           "$MOBILE_DIR/android/src/main/jniLibs/x86_64"
  cp "$RUST_DIR/target/aarch64-linux-android/release/libms_pqv_ffi.so" \
     "$MOBILE_DIR/android/src/main/jniLibs/arm64-v8a/libms_pqv_ffi.so"
  cp "$RUST_DIR/target/x86_64-linux-android/release/libms_pqv_ffi.so" \
     "$MOBILE_DIR/android/src/main/jniLibs/x86_64/libms_pqv_ffi.so"
  sync_generated_sources
  ls -lh "$MOBILE_DIR/android/src/main/jniLibs/arm64-v8a/libms_pqv_ffi.so" \
         "$MOBILE_DIR/android/src/main/jniLibs/x86_64/libms_pqv_ffi.so"
}

build_ios() {
  if [[ "$(uname -s)" != "Darwin" ]]; then
    echo "ERROR: iOS xcframework build requires macOS with Xcode installed." >&2
    exit 1
  fi
  rustup target add aarch64-apple-ios aarch64-apple-ios-sim
  (
    cd "$RUST_DIR"
    cargo build -p ms-pqv-ffi --target aarch64-apple-ios --release
    cargo build -p ms-pqv-ffi --target aarch64-apple-ios-sim --release
  )
  sync_generated_sources
  rm -rf "$MOBILE_DIR/ios/MsPqvFfi.xcframework"
  xcodebuild -create-xcframework \
    -library "$RUST_DIR/target/aarch64-apple-ios/release/libms_pqv_ffi.a" \
    -headers "$MOBILE_DIR/generated/swift" \
    -library "$RUST_DIR/target/aarch64-apple-ios-sim/release/libms_pqv_ffi.a" \
    -headers "$MOBILE_DIR/generated/swift" \
    -output "$MOBILE_DIR/ios/MsPqvFfi.xcframework"
}

case "$MODE" in
  android) build_android ;;
  ios) build_ios ;;
  all) build_android && build_ios ;;
  *) echo "Unknown mode: $MODE (use android|ios|all)" >&2; exit 1 ;;
esac
