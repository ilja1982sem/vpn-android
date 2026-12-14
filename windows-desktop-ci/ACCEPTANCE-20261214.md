# Windows 0.3.0 acceptance — 2026-12-14

- Native WFP component: run 49284665770, PASS TCP/UDP DNS block and independent 15-second recovery; IPv6 no baseline.
- Desktop native: run 49287659354, 13/13 root tests and native installer integration PASS. Local HTTPS with temporary ECDSA root and ephemeral Ed25519 release signature; actual downloaded test-only 0.3.1 installer applied; settings preserved; uninstall PASS. Production Rabisu update origin not published or tested.
- Live original source: run 49286621359, real exit 5.10.223.24; TCP/UDP DNS functional; actual Xray crash blocked new TCP/UDP DNS; watchdog restored baseline; reconnect PASS; intentional disconnect timed out. Built-in DNS ID parser rejected returned ID.
- Live DNS compatibility candidate: run 49287978477, real exit 5.10.223.24; arbitrary UDP STUN observed VPN exit, baseline STUN differed; DNS observation 104.22.145.76 AS14789 CloudFlare Inc Turkey; TCP/UDP DNS blocked after Xray crash; watchdog restored baseline. GUI reconnect button wait timed out (not proven whether app state or modal/UI test synchronization is responsible). No intentional disconnect result in this run.
- Source compatibility fix is staged as apply_dns_fix.py and dns-compatibility.patch; old 0.3.0 installer unchanged.
- Not accepted: reliable GUI reconnect/disconnect sequence, existing flows, browser WebRTC, actual BitTorrent peer test, positive external IPv6 baseline, Windows 10/11 physical host, published update channel and connected-mode update handoff.
- Public branch contains only sanitized source and encrypted per-run provisioning envelopes. Private runtime profiles cleaned by workflow. No server or Android changes.
