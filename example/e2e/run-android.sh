#!/usr/bin/env bash
# Installs the release APK on the running emulator and runs the Maestro flow.
# On failure, prints the app's crash and React Native logs from logcat.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
adb install -r "$here/../android/app/build/outputs/apk/release/app-release.apk"
adb logcat -c
if ! maestro test --debug-output "$here/output" "$here/demo.yaml"; then
  mkdir -p "$here/output"
  adb logcat -d > "$here/output/logcat.txt" || true
  echo "::group::logcat (crashes, React Native, native linker)"
  grep -E "AndroidRuntime|FATAL|ReactNativeJS|ReactNative|SoLoader|linker|libc|DEBUG|mls" \
    "$here/output/logcat.txt" | tail -n 300 || true
  echo "::endgroup::"
  echo "::group::Text on screen"
  adb shell uiautomator dump /sdcard/ui.xml > /dev/null 2>&1 || true
  adb shell cat /sdcard/ui.xml 2>/dev/null | grep -o 'text="[^"]*"' | grep -v 'text=""' || true
  echo "::endgroup::"
  exit 1
fi
