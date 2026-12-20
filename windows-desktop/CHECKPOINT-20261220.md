# Rouge VPN pilot checkpoint — 2026-12-20

Windows 0.3.4 source snapshot from the delivered sanitized archive. Android 2.3.17 remains on `gpt/rabisu-pilot-release-20261213` (cbaa975b968149c7470561662e0dfca0cfa134b0). Windows baseline a8aa5f0c90b41e6e553557bfe104f6e8c7578c8b; prior CI evidence in windows-desktop-ci/ACCEPTANCE-20261214.md. No network changes or new CI runs in this checkpoint.

## Physical Windows acceptance, user-reported 2026-12-19/20
- Xray intentionally terminated; four WFP blocking rules persisted; TCP 1.1.1.1:443 and 8.8.8.8:443 blocked. Chat message failed during outage and succeeded after reconnect. IPv6 baseline unavailable; no comprehensive leak guarantee.
- IPLeak: browser and WebRTC showed only expected VPS IPv4; local mDNS hostname hidden. DNS: Cloudflare Istanbul, 101 probes, one resolver. IPv6 unreachable. IP geolocation database reported Germany, not proof of physical location.
- Torrent tracker: three requests all from expected VPS IP. Peer-observed IP not separately measured. qBittorrent adapter binding recommended; post-binding disconnect test not yet confirmed.
- PowerShell: active adapter `Rouge VPN`, description `Rouge VPN Tunnel`, ifIndex 43 (dynamic). Happ and Outline adapters are unrelated.

## Performance — OPEN
User-reported speed tests, Mbps down/up: VPN 7.22/0.03, direct 6.88/1.02; VPN 6.12/0.84 (idle/download/upload latency 195/219/374 ms), direct 9.08/1.70 (53/416/1738 ms); last pair inferred direct 17.01/6.69 (28/539/979 ms), VPN 6.80/0.00 (790/711/549 ms). Test server equivalence not confirmed. Repeated near-zero VPN upload; root cause unknown. Investigate controlled same-server A/B, XHTTP packet-up vs stream-up/stream-one, VPS load, route/loss, MTU, TUN vs SOCKS. Keep working deployment unchanged until evidence. Functional pilot accepted within tested scope; performance not accepted.

## Next work
Unify Android UI with Windows 0.3.4; add full/split routing choice (Android currently split by default, Windows full). Keep platform-specific settings and native kill-switch implementation. Android updater full production cycle and Windows production update remain unverified. Positive IPv6 baseline and uninterrupted 30-minute endurance still open. No private APK/EXE, live profile, signing key or credentials in public Git. Private builds require authorized local provisioning and offline signing. Server deployment not changed.
