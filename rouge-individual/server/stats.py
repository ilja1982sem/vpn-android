"""Read Xray StatsService without resetting counters; values are since core start."""
import argparse,json,subprocess,re
from registry import connect
PAT=re.compile(r'user>>>rouge-rv-(\d+)>>>traffic>>>(uplink|downlink)\Z')
def summarize(db, payload):
    totals={}
    for item in payload.get('stat',[]):
        m=PAT.fullmatch(item['name'])
        if m: totals.setdefault(int(m[1]),{})[m[2]]=int(item.get('value',0))
    return [dict(r,traffic_since_core_start=totals.get(r['id'])) for r in db.execute("SELECT u.id,u.label,u.revoked,(SELECT count(*) FROM events e WHERE e.user_id=u.id AND e.kind='download_request') AS download_requests FROM users u ORDER BY u.id")]
def main():
    p=argparse.ArgumentParser();p.add_argument('--db',required=True);p.add_argument('--xray',default='/usr/local/bin/xray');p.add_argument('--endpoint',default='127.0.0.1:10085');a=p.parse_args()
    if not re.fullmatch(r'127\.0\.0\.1:[0-9]{1,5}',a.endpoint): raise SystemExit('Loopback only')
    raw=subprocess.check_output([a.xray,'api','statsquery','--server='+a.endpoint,'-pattern','user>>>rouge-rv-'],timeout=10)
    with connect(a.db) as db: print(json.dumps(summarize(db,json.loads(raw)),ensure_ascii=False,indent=2))
if __name__=='__main__': main()
