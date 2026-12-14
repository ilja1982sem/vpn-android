# Rouge VPN Windows 0.3.2 Pilot

- Version code 302, version name `0.3.2-pilot` (301 reserved for an unpublished earlier build).
- Base sanitized source archive SHA256 `6768db430a655fb3fae18225cc405ae04bbc09133220448a84834a8a24e9cc6d`.
- Applied exact Git blobs `3062212b0435de871e60775573aeb48e56f8f730` DNS, `9aaf95ab117f1cb5445208e907694ef21ccfe11a` lifecycle, `aff4db0cfb596f5fb3a8b248b6efd11935077eaa` reliability. All locally reconstructed patch files verified with git hash-object. Candidate accepted targeted Windows run 49369058384.
- Release-only changes: version constants and installation labels; embedded existing private live profile from deployed Android APK. Go 1.23.2, Windows AMD64 cross-build, 11/11 portable unit tests passed, Windows test binary compiled (not executed locally).
- Installer `Rouge-VPN-Setup-302-x64.exe`: 8240640 bytes, SHA256 `063d5bcf6c9476b2a830b80b3dab00107d65498039e6b857dd8b489cd33b67ad`. Existing Ed25519 update key verified against compiled public key and release manifest. No Authenticode signature. No new Actions run.
- Private release bundle delivered to operator outside GitHub; includes signed manifest, installer, public verification key and existing publication script. No private credentials or binaries committed. Rabisu publication and real Windows installation pending operator action. Full 30-minute endurance, positive external IPv6 baseline and production update not yet verified.
