# Android release candidate — 12 December 2026

- Debug build 48981897013: success, Gradle unit tests, ARM64/x86_64 APKs, independent probe.
- Linux routing acceptance 48981958549: 21/21 expected route tags, HTTP 200; ChatGPT body limited.
- Android emulator acceptance 48983347239: success, actual Android 30 VpnService, independent UID, local Xray fixture, DNS resolution, HTTPS and disconnect. Not a real Russian network test and not proof of no DNS/IPv6 leaks.
- Signed ARM64 candidate 48983451718: triggered from 3e1f2a2f747250e2ff3d1dfaf6ec9ce0c8f51f83, encrypted one-time input received. Static deployment profile, no subscription update URL. Administrator bundle encrypted, signing key retained for upgrades. No secrets in plaintext Git.
- Live Android test 48983698447: failed in independent Java probe build before network traffic, unrelated Kotlin plugin resolution. Retry 48983888016 builds pure Java probe directly with Android SDK and reuses the previously tested VPN APK. Final status must be read from Actions.
- Production deployment unchanged. Do not equate signed candidate with public release. Remaining checks include physical ARM64 device, actual network loss/recovery, IPv6 and DNS leak verification, UDP, sustained video, origin link security, per-client credential policy. Existing client UUID shared in candidate; no per-client revocation in this build. No paid proxy purchase.
