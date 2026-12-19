#!/usr/bin/env bash
# Boots an iPhone simulator, installs the release app and runs the Maestro flow.
# On failure, prints the text on screen and the app's log.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
app="$here/../ios/build/Build/Products/Release-iphonesimulator/MLSExample.app"
udid="$(xcrun simctl list devices available -j | python3 -c '
import json, sys
devices = json.load(sys.stdin)["devices"]
ios = sorted((r for r in devices if "iOS" in r), reverse=True)
print(next(d["udid"] for r in ios for d in devices[r] if d["name"].startswith("iPhone")))
')"
echo "Using simulator $udid"
xcrun simctl bootstatus "$udid" -b
xcrun simctl install "$udid" "$app"
if ! maestro --device "$udid" test --debug-output "$here/output" "$here/demo.yaml"; then
  echo "::group::Text on screen"
  maestro --device "$udid" hierarchy 2>/dev/null | grep -o '"text" *: *"[^"]*"' | grep -v '": *""' || true
  echo "::endgroup::"
  echo "::group::App log"
  xcrun simctl spawn "$udid" log show --last 5m --style compact \
    --predicate 'process == "MLSExample"' 2>/dev/null | tail -n 200 || true
  echo "::endgroup::"
  exit 1
fi
