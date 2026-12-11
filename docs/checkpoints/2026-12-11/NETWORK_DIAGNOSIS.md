# Network diagnosis continuation — 2026-12-11

Base checkpoint: d90f824145ea04d1e74c93a84d89f54d29862ee0. Separate branch avoids automatic Android build on original branch. No live proxy requests, new APK, or server changes.

## Evidence
- All four checkpoint JSONL files reviewed. 11 counted attempts, 7 pass, 4 fail, not 11 independent regions. Rotation-only series did not test a VPN connection. One unstable proxy result excluded.
- Tula 14:54:12 UTC: DNS 8 s cutoff for two targets, TLS 6 s cutoff for exit/neutral, Google TLS succeeded in 608 ms but HTTP headers timed out. Direct HTTPS through AstroProxy returned HTTP 200 in 1.781 s. Linux Xray checks failed at about 8 and 15 s. This narrows issue to shared path, not necessarily Android; does not prove filtering.
- Lipetsk 14:57:02 UTC: all named DNS targets timed out, exit TLS failed in 1.505 s, direct HTTPS control also timed out at 8 s. Linux Xray failed. Direct baseline failure makes that sample inconclusive for VPN-specific failure. Early TLS error is not fixed simply by a longer deadline.
- Kursk and Ulan-Ude: generic timeout evidence only. Nizhny Novgorod excluded unstable sample had successful DNS at 7.266 s, close to 8 s threshold.
- ER-Telecom residential proxy exits, not proven mobile access. Regional reports about mobile restrictions cannot establish the cause on that path. No matching carrier-side logs, server-side Xray/access logs or packet traces available. TUN local connect timing does not demonstrate remote TCP establishment.
- Public contextual monitoring: https://shutdown.fyi/kogda-vklyuchat-internet/tulskaya-oblast/ and https://shutdown.fyi/kogda-vklyuchat-internet/lipetskaya-oblast/ reported mobile restrictions on 13/14 and 10/14 recent days respectively; not independently verified at specific test times.

## Changes
Probe v3 accepts test-only scale 1 or 3 (default 1). Scale 3: DNS 24s, TCP 12s per candidate, TLS/read 18s, HTTP loop deadline 21s, probe aggregate deadline 135s, instrumentation parent 225s, curl control connect 24s / total 45s. Read timeout is an inactivity bound, not an absolute end-to-end TLS deadline. Production VPN settings unchanged. Runner checks scale applied, records requested scale and control timestamps, and can gather direct HTTPS controls before/after each attempt with explicit --diagnostic-controls. Curl timings are cumulative, not independent phase durations. No credentials in document.

## Acceptance and next experiment
Use authorized test host, new v3 probe APK, valid rotated credentials, and explicitly confirmed traffic allowance. Compare scales 1 and 3 with identical stable egress and timestamped controls. If direct HTTPS is unavailable, classify sample baseline-inconclusive for VPN attribution (retain existing functional FAIL separately). Check independent operator/connection type before assigning regional filtering. Correlate with authorized server Xray and HTTPS reverse-proxy logs around recorded UTC windows, including connection arrival and upstream status; distinguish no arrival, server rejection, downstream failure, slow response. Run healthy reference in same time window. Preserve curl exit/status and TLS failure class; do not publish raw secrets/logs. Do not equate geographic proxy labels with regional policy. No root cause claimed until reproduced and correlated. No new live results or compile verification in this change.
