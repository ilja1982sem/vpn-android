# Windows 0.3.0 acceptance — 2026-12-14

- Native WFP component: run 49284665770, PASS TCP/UDP DNS block and independent 15-second recovery; IPv6 no baseline.
- Desktop native: run 49287659354, 13/13 root tests and native installer integration PASS. Local HTTPS with temporary ECDSA root and ephemeral Ed25519 release signature; actual downloaded test-only 0.3.1 installer applied; settings preserved; uninstall PASS. Production Rabisu update origin not published or tested.
- Live original source: run 49286621359, real exit 5.10.223.24; TCP/UDP DNS functional; actual Xray crash blocked new TCP/UDP DNS; watchdog restored baseline; reconnect PASS; intentional disconnect timed out. Built-in DNS ID parser rejected returned ID.
- Live DNS compatibility candidate: run 49287978477, real exit 5.10.223.24; arbitrary UDP STUN observed VPN exit, baseline STUN differed; DNS observation 104.22.145.76 AS14789 CloudFlare Inc Turkey; TCP/UDP DNS blocked after Xray crash; watchdog restored baseline. GUI reconnect button wait timed out (not proven whether app state or modal/UI test synchronization is responsible). No intentional disconnect result in this run.
- Source compatibility fix is staged as apply_dns_fix.py and dns-compatibility.patch; old 0.3.0 installer unchanged.
- Not accepted: reliable GUI reconnect/disconnect sequence, existing flows, browser WebRTC, actual BitTorrent peer test, positive external IPv6 baseline, Windows 10/11 physical host, published update channel and connected-mode update handoff.
- Public branch contains only sanitized source and encrypted per-run provisioning envelopes. Private runtime profiles cleaned by workflow. No server or Android changes.

## Lifecycle follow-up
- Run 49300032252: native theme, tray hide/restore, autoconnect preference and routing mode selection/persistence PASS. Full VPN exit, UDP STUN and Cloudflare DNS confirmed again. Normal disconnect timed out waiting for Connect even without a crash.
- Source inspection found two lifecycle issues: blocking crash modal before apply(), and broadcast CTRL_BREAK from attached GUI console while only CTRL_C was ignored. The candidate lifecycle patch removes blocking crash modal, makes emergency unlock reachable before the instance mutex, and uses guarded CTRL_C with child-only kill fallback. This candidate is not yet a release.
- Run 49300834325 tests corrected lifecycle, actual logon task creation/removal and Edge WebRTC comparison. Await final job evidence before marking these as PASS. IPv6 positive baseline remains absent; actual BitTorrent and Rabisu production update not yet tested.

- Run 49300834325 completed its live test with failure: Windows logon task creation/removal PASS; theme, tray, auto-connect preference, mode persistence PASS again. Edge WebRTC positive baseline confirmed (public srflx = runner IP). Native external-IP wait reached VPN IP, but the client remained busy and the subsequent button-state wait timed out (guard still present). Thus corrected shutdown, crash/reconnect and WebRTC through VPN were not reached in this run; do not mark PASS. Cleanup completed. Candidate remains unreleased.

## Lifecycle readiness follow-up (run 49306210552)
- Overall PASS. Source candidate checks native interface by LUID/index and logs bounded connection readiness. First attempt verified VPS IP and interface up; GUI received connected state. The earlier friendly-name enumeration failure remains a hypothesis, not a proven sole cause.
- Actual Windows GUI normal disconnect, second connection, forced Xray crash, new TCP/UDP DNS blocked, independent 15-second watchdog restored direct internet, reconnect, intentional disconnect: all PASS.
- Microsoft Edge WebRTC positive control srflx 172.200.165.243; with VPN srflx/public candidates only 5.10.223.24; PASS for observed browser candidates. DNS Cloudflare Turkey and arbitrary UDP STUN exit 5.10.223.24 reconfirmed.
- Windows logon task creation/removal, themes, tray, mode preference, auto-connect preference PASS. External IPv6 still lacks positive baseline.
- Independent auto-connect/split/P2P/stability workflow 49307164665 and protected signed update test 49307574693 launched. Their results are not yet accepted. Production Rabisu update origin not published; no Android/server changes.

## Independent network and protected update results
- 49307164665 PASS: real autoconnect full/split, repeat Edge WebRTC with baseline srflx 57.154.216.241 and VPN srflx 5.10.223.24; legal official Ubuntu metadata/tracker/peer handshake without any piece or content transfer; 6 fresh IP/WFP observations over at least 50 seconds; direct RU echo 57.154.216.241, full RU echo 5.10.223.24, split RU echo 57.154.216.241, split foreign echo 5.10.223.24. Peer-observed IP not separately measured. The RU test endpoint is https://whatismyip.ru/api/ip; results demonstrate the tested domain policy, not every domain.
- 49307574693 PASS: native signed TLS manifest and installer download through a bounded local SOCKS5 fixture while actual persistent WFP blocked direct TCP; independent 15-second watchdog used. Installer update/uninstall and unit tests passed. This is not a production Rabisu update test and uses original fixture plus expanded test harness.
- 49308089938 owner-crash and retained UDP test launched; 49308262534 corrected-source protected installer handoff launched. Await final evidence; no release or server changes.
