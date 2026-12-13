#!/bin/bash
set -euo pipefail
# Start migration on a fresh iPhone while the app compiles. Prefer the
# oldest supported runtime installed on this hosted Mac image.
read -r device runtime < <(xcrun simctl list devices available -j | python3 -c '
import json,sys
all_devices=json.load(sys.stdin)["devices"]
for runtime in sorted(all_devices):
    if ".iOS-" not in runtime or int(runtime.split(".iOS-")[1].split("-")[0]) < 18: continue
    for device in all_devices[runtime]:
        if "iPhone" in device["name"] and "deviceTypeIdentifier" in device:
            print(device["deviceTypeIdentifier"],runtime)
            sys.exit(0)
sys.exit("An iPhone simulator runtime is required")')
echo "$device $runtime"
udid=$(xcrun simctl create "PM-$RANDOM" "$device" "$runtime")
echo "PM_SIM=$udid" >> "$GITHUB_ENV"
xcrun simctl boot "$udid"
