# Personal Android releases (candidate, not deployed)

## Compatibility contract
- Already installed shared-key apps keep working without an update, activation, or new URL. Their existing Xray client entries and release endpoints remain in place.
- An ordinary (unmarked) shared APK still keeps its selected cached identity. Do not send the ordinary APK as a personal distribution.
- A personal APK is an explicit opt-in: it has the same package name and signing certificate as the installed app, a build that supports the new policy, a personalized UUID and the signed APK asset `assets/rouge-individual-v1.txt`. A regular template must contain the compile-time asset `assets/rouge-personal-capable-v1.txt` and must not already be personalized. Do not use a historical APK as the template.
- On first connection after installing a personal APK over an older app, the selected cached profile is replaced by the packaged personal profile when their UUIDs differ. Matching cached identities keep refreshed transport. Background startup refuses a mismatched profile until bootstrap has completed. Config refresh retains the installed UUID.
- The personal APK does not use the shared APK updater. Until a personal update channel is implemented, publish new personal builds through the recipient's existing personal download URL. Keep the existing shared APK channel operational and separate.

## Provisioning
Generate a personal UUID, confirm the exact Xray deployment, then run `personalize_android.py` with the newly compiled, signed private template, original keystore, alias and password environment variables. The script replaces the UUID, adds the marker, re-signs and verifies the certificate/asset, and publishes atomically as `android-ID.apk`. Android activation API is disabled; the download token is only a bearer URL. Never embed a production shared UUID in a public release or commit deployment secrets.

## Release gate
Use Android SDK build-tools and a real Android device or emulator: test the old app before deployment, fresh personal install, in-place upgrade of a connected shared app (same package/signature and suitable versionCode), boot/shortcut before first launch, personal reinstall, refresh, and revocation without loss of shared access. Verify that only the personal UUID appears in the personal tunnel and the ordinary APK update path remains accessible. Old app binaries are not retroactively changed. APK signing and these native/device checks have not been performed for this change.

## Android IPC security acceptance
New builds keep the private command/state broadcast receivers non-exported on every supported SDK; widget and boot receivers are private to the app/system, and credentials are no longer explicitly written to the native-config or URL-import logs. The unauthenticated external Tasker control and automatic external profile-import entry points are intentionally no longer exported in these managed builds. Installed old APKs are not retroactively modified; ordinary users of the old shared key are not forced to update.
On a physical device or emulator, verify app connect/stop/restart, notification buttons, Quick Settings, launcher widget, boot/package-replaced behavior, Android-owned always-on restart, and same-UID daemon/UI status messages. A separate unprivileged test app must not be able to inject service commands, fake status, invoke widget control, trigger Tasker or import a profile. Check supported API levels before/after API 33 and verify absence of full UUID/profile logs. These runtime scenarios are pending.
