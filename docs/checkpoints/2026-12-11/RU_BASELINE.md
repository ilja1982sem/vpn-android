# Baseline-first methodology — 2026-12-11

User decision: do not test blocked or foreign services until ordinary Russian destinations are proven stable. Do not rebuild Android for this stage. No automatic rotation, new paid requests, or GitHub Actions.

Control targets (small HTTPS GET): yandex.ru/robots.txt, mail.ru/robots.txt, www.rbc.ru/robots.txt, ria.ru/robots.txt, hh.ru/robots.txt. These are candidate controls, not assumed currently accessible. A 3xx proves only the initial endpoint responded; 4xx/5xx or body-size limit proves a response, not successful content. Confirm representative public HTML separately if required; respect rate limits.

1. Direct AstroProxy, no Xray, no Android, 3 serial repetitions of each target. Capture UTC, curl exit, HTTP status, cumulative DNS/connect/TLS/first-byte/total timings and size. Verify stable source IP/ASN before/after each series using existing authorized tooling; source stability is not proven by this script.
2. On the same authorized host and stable source, compare the same 15 requests with the existing Linux Xray path. Use identical 8-second connect/15-second overall timeout, no new protocol or configuration changes. If a timeout occurs, repeat with 24/45 second limits for both paths; preserve original failures.
3. If baseline fails, stop and investigate baseline rather than attributing to VPN or region. If AstroProxy passes but Linux path fails, investigate shared network/server path. Confirm server log correlation. Do not infer a regional restriction from a single proxy address. Repeat on independently verified addresses as appropriate.
4. Only after baseline is stable, consider separate destination-specific experiments. Android integration comes last.

Current execution blocker: current sandbox has curl but no BASELINE_PROXY/ASTRO_TEST_INPUT; direct DNS lookup of www.rbc.ru returned curl 6. This is a sandbox result, not a result from Russia. Existing live credentials were not present in the checkpoint; authorized test host and traffic allowance are required. No new regional measurements claimed.

Standalone script: scripts/ru-baseline.py. Uses existing authorized proxy endpoint through environment variable BASELINE_PROXY (no credential in command line or result). Explicit --live, no implicit network use. Exit 2 if not all initial URLs returned successful HTTP responses. The script does not check the complete page, connection identity or source IP itself. Offline verification: Python syntax compilation; three mocked test cases for curl classifications, parsing/no secret in result or command args, and subprocess timeout; missing endpoint refused before output creation.
