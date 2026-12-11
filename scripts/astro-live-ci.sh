#!/usr/bin/env bash
set -eu
apk=$(find pilot-apks -name '*x86_64*.apk' -print -quit)
probe=$(find pilot-apks -name '*vpnprobe*.apk' -print -quit)
test -n "$apk" && test -n "$probe"
adb install -r -g "$apk"
adb install -r -g "$probe"
adb shell appops set net.mariweb.vpn ACTIVATE_VPN allow
export ASTRO_TEST_INPUT
ASTRO_TEST_INPUT=$(cat "$RUNNER_TEMP/astro-input.json")
rm -f "$RUNNER_TEMP/astro-input.json"
python3 scripts/astro-android-test.py --central-only --count 3 --max-attempts 40 --interval 3 --rotation-min 35
