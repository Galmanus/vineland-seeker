#!/usr/bin/env bash
# Build mobile/vineland-core for Android and drop it where Gradle packages it:
# arm64-v8a (the Seeker, Android phones) and x86_64 (the emulator).
# NDK path and API level match app/build.gradle.kts.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
ndk="${ANDROID_NDK_HOME:-$HOME/.bubblewrap/android_sdk/ndk/29.0.14206865}"
bin="$ndk/toolchains/llvm/prebuilt/linux-x86_64/bin"
cd "$here/../../mobile/vineland-core"
for pair in aarch64-linux-android:arm64-v8a x86_64-linux-android:x86_64; do
  triple="${pair%%:*}"; abi="${pair##*:}"; t="${triple//-/_}"; T="${t^^}"
  env "CARGO_TARGET_${T}_LINKER=$bin/${triple}33-clang" "CC_${t}=$bin/${triple}33-clang" "AR_${t}=$bin/llvm-ar" \
    cargo build --release --locked --target "$triple"
  mkdir -p "$here/app/src/main/jniLibs/$abi"
  cp "${CARGO_TARGET_DIR:-target}/$triple/release/libvineland_core.so" "$here/app/src/main/jniLibs/$abi/"
done
