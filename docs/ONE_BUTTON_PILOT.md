# One-button Android pilot

Base: v2rayNG 2.3.15 (57907cf354d9769200ed4717b4430d605abe0952). Preserve upstream GPL-3.0 and notices.

First implementation: single Compose screen, existing permission/start/stop path, local JSON bootstrap asset, distinct application ID, forced VPN mode with IPv4/IPv6 full routes. The displayed running state is a service state, not yet proof of internet connectivity. Configuration credentials are not committed. APK contents are extractable; use a revocable test credential, never administrator credentials.

## Build inputs and test procedure
- Initialize both pinned Git submodules recursively. Use upstream .github/workflows/build.yml for exact SDK, NDK, JDK and native library preparation (AndroidLibXrayLite release AAR and hev-socks5-tunnel).
- Provide V2rayNG/app/src/main/assets/managed-profile.json privately at build time: one complete Xray JSON object or a one-element array. Do not upload a credential-bearing APK as a public CI artifact.
- In V2rayNG, run ./gradlew :app:testPlaystoreDebugUnitTest :app:assemblePlaystoreDebug -PABI_FILTERS=x86_64 for an emulator. Use arm64-v8a for a phone. Debug builds only; keep a stable private release signing key for distribution.
- A manual Android emulator run on a standard Ubuntu GitHub-hosted runner with KVM and an x86_64 AVD is feasible. Do not activate workflows or consume billable minutes until explicitly authorized. Upstream workflow publishes signed releases and must not run as-is.
- Install APK with adb, open net.mariweb.vpn, tap Connect, accept Android VPN permission, check service notification and internet from a separate app (not the VPN application's own excluded package), verify expected exit IP and DNS/IPv6 egress, tap Disconnect, repeat after process restart and network change. Save sanitized logs. CI emulator does not reproduce Russian ISP filtering or Samsung background restrictions.
- Production acceptance: same tests on physical Android, Russian Wi-Fi and mobile data, actual video and arbitrary websites, no leak. Separate client and server evidence.

## Not implemented yet
Remote signed configuration updates, telemetry delivery, actual tunnel health status, APK update manager, manifest entry-point cleanup, instrumented tests and branding resources. No APK built or network tests run yet. Do not distribute this initial revision to clients before build and acceptance tests.
