#!/usr/bin/env bash
set -euo pipefail
d=$(mktemp -d)
trap 'rm -rf "$d"' EXIT
base=https://github.com/XTLS/Xray-core/releases/download/v26.11.9/Xray-linux-64.zip
curl -fsSL --retry 3 "$base" -o "$d/xray.zip"
curl -fsSL --retry 3 "$base.dgst" -o "$d/xray.zip.dgst"
python3 - "$d" <<'PY'
import hashlib,pathlib,re,sys,zipfile
p=pathlib.Path(sys.argv[1])
h=re.findall(r'(?i)\b[0-9a-f]{64}\b',(p/'xray.zip.dgst').read_text())
assert hashlib.sha256((p/'xray.zip').read_bytes()).hexdigest().lower() in [x.lower() for x in h]
with zipfile.ZipFile(p/'xray.zip') as z:
    for name in ('geoip.dat','geosite.dat'):
        data=z.read(name)
        assert len(data)>10000
        pathlib.Path('V2rayNG/app/src/main/assets',name).write_bytes(data)
PY
