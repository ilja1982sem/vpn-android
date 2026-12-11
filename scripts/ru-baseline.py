#!/usr/bin/env python3
"""Bounded HTTPS baseline. Run only on an authorized host; no rotation or credentials in logs."""
import argparse
import datetime as dt
import json
import os
import statistics
import subprocess
import time
from urllib.parse import urlsplit

TARGETS = ('https://yandex.ru/robots.txt', 'https://mail.ru/robots.txt',
           'https://www.rbc.ru/robots.txt', 'https://ria.ru/robots.txt',
           'https://hh.ru/robots.txt')
FIELDS = ('http_code', 'time_namelookup', 'time_connect', 'time_appconnect',
          'time_starttransfer', 'time_total', 'size_download', 'ssl_verify_result')


def classify(code, http):
    if code == 0 and 200 <= http < 400:
        return 'PASS'
    if code in (0, 63) and http:
        return 'HTTP_RESPONSE_ONLY'
    return {5: 'PROXY_DNS_FAIL', 6: 'DNS_FAIL', 7: 'CONNECT_FAIL',
            28: 'TIMEOUT', 35: 'TLS_FAIL', 60: 'CERT_FAIL',
            97: 'PROXY_HANDSHAKE_FAIL'}.get(code, 'OTHER_FAIL')


def probe(url, env, connect, total):
    row = {'utc': dt.datetime.now(dt.timezone.utc).isoformat(), 'url': url}
    fmt = '\t'.join('%{' + k + '}' for k in FIELDS)
    cmd = ['curl', '-q', '--silent', '--output', os.devnull,
           '--connect-timeout', str(connect), '--max-time', str(total),
           '--max-filesize', '65536', '--write-out', fmt, url]
    try:
        result = subprocess.run(cmd, env=env, capture_output=True, text=True,
                                timeout=total + 5)
        row['curl_exit'] = result.returncode
        vals = result.stdout.strip().split('\t')
        if len(vals) == len(FIELDS):
            row.update({k: float(v) for k, v in zip(FIELDS, vals)})
        row['status'] = classify(result.returncode, int(row.get('http_code', 0)))
    except subprocess.TimeoutExpired:
        row['status'] = 'PROCESS_TIMEOUT'
    except (OSError, ValueError):
        row['status'] = 'SETUP_OR_OUTPUT_ERROR'
    return row


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--label', required=True, choices=('astro', 'xray', 'direct'))
    p.add_argument('--repeats', type=int, default=3, choices=(1, 3, 5))
    p.add_argument('--connect', type=int, default=8, choices=(8, 24))
    p.add_argument('--total', type=int, default=15, choices=(15, 45))
    p.add_argument('--out', required=True)
    p.add_argument('--live', action='store_true', help='Explicitly authorize these bounded requests')
    a = p.parse_args()
    if not a.live:
        p.error('Use --live only after confirming the authorized host and traffic allowance')
    if (a.connect, a.total) not in ((8, 15), (24, 45)):
        p.error('Use matching timeout pairs 8/15 or 24/45')
    proxy = os.environ.get('BASELINE_PROXY', '')
    if a.label != 'direct':
        try:
            u = urlsplit(proxy)
            valid = u.scheme in ('socks5h', 'http', 'https') and u.hostname and u.port
        except ValueError:
            valid = False
        if not valid:
            p.error('BASELINE_PROXY must hold an authorized proxy endpoint (do not put credentials in command arguments)')
    env = {k: v for k, v in os.environ.items() if not k.lower().endswith('_proxy')}
    if a.label != 'direct':
        env['https_proxy'] = proxy
    env['no_proxy'] = ''
    rows = []
    with open(a.out, 'x', encoding='utf-8') as out:
        for n in range(1, a.repeats + 1):
            for url in TARGETS:
                row = probe(url, env, a.connect, a.total)
                row.update(label=a.label, repeat=n, connect_s=a.connect, total_s=a.total)
                rows.append(row)
                out.write(json.dumps(row) + '\n')
                out.flush()
                print(json.dumps(row), flush=True)
                time.sleep(2)
        counts = {s: sum(r['status'] == s for r in rows) for s in sorted({r['status'] for r in rows})}
        times = [r['time_total'] for r in rows if r['status'] == 'PASS' and 'time_total' in r]
        summary = {'summary': True, 'label': a.label, 'count': len(rows), 'counts': counts,
                   'median_pass_s': statistics.median(times) if times else None,
                   'all_pass': counts.get('PASS', 0) == len(rows),
                   'note': 'Proxy IP/ASN stability must be verified externally; curl timings are cumulative.'}
        out.write(json.dumps(summary) + '\n')
        print(json.dumps(summary))
    return 0 if summary['all_pass'] else 2


if __name__ == '__main__':
    raise SystemExit(main())
