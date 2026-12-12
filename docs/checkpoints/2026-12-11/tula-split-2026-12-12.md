# Tula split routing — 12 December 2026

Policy commit: a2525ae15ab311871ac7a49ffe9010e204018521. Test commit: 1461815b8aebf198e8356044b7edbe6281693241.

GitHub Actions run 48981958549, job 150656658960: success. Evidence: [run](https://github.com/ilja1982sem/vpn-android/actions/runs/48981958549), artifact `tula-paired-results`.

QuanticData residential SOCKS5, Tula, Rostelecom AS12389, 95.139.234.154 before/after/final. VPN exit 217.160.191.176, Berlin, IONOS AS8560. Xray v26.11.9, same managed Kotlin routing/DNS constants, direct outbound substituted by residential SOCKS for remote test. VLESS transport uses same SOCKS network. All 21 of 21 route tags match expected; all 21 HTTP statuses 200.

| Target | Route | HTTP | Time (ms, three attempts) |
|---|---|---|---|
| yandex.ru/robots.txt | direct | 200 x3 | 880,917,922 |
| ya.ru/robots.txt | direct | 200 x3 | 923,973,1205 |
| vk.com/robots.txt | direct | 200 x3 | 839,766,831 |
| mail.ru/robots.txt | direct | 200 x3 | 887,897,932 |
| google.com/robots.txt | proxy | 200 x3 | 1317,622,569 |
| youtube.com/robots.txt | proxy | 200 x3 | 570,538,553 |
| chatgpt.com/ | proxy | 200 x3 | 924,897,946 |

ChatGPT bodies intentionally capped at 128 KiB (curl exit 63); HTTP reachability and route proven, full page loading not proven. Baseline direct Google and YouTube timed out; ChatGPT HTTP 403; Yandex HTTP 200. No VPS/Hetzner changes.

Not yet accepted: Android unit/build run 48981897013, actual Android TUN and freedom outbound on a device, DNS split including A/AAAA and other query types, Private DNS, literal RU IP, IPv6, UDP, reconnect and prolonged traffic. No claim of full application acceptance. DNS outbound default behavior for non-A/AAAA requires explicit verification. Production branch merge and signed APK pending.
