"""Read Xray StatsService without resetting counters; values are since core start."""
import argparse,json,subprocess,re,fcntl
from registry import connect
PAT=re.compile(r'user>>>rouge-rv-(\d+)>>>traffic>>>(uplink|downlink)\Z')
def summarize(db, payload):
    totals={}
    for item in payload.get('stat',[]):
        m=PAT.fullmatch(item['name'])
        if m: totals.setdefault(int(m[1]),{})[m[2]]=int(item.get('value',0))
    return [dict(r,traffic_since_core_start=totals.get(r['id'])) for r in db.execute("SELECT u.id,u.label,u.revoked,(SELECT count(*) FROM events e WHERE e.user_id=u.id AND e.kind='download_request') AS download_requests FROM users u ORDER BY u.id")]
def accumulate(db, payload, generation):
    """Persist observed deltas; generation identifies a single Xray process."""
    if not generation: raise ValueError('missing core generation')
    samples={}
    for item in payload.get('stat',[]):
        m=PAT.fullmatch(item['name'])
        if m:
            key=(int(m[1]),m[2])
            value=int(item['value'])
            if value<0 or key in samples: raise ValueError('invalid counter sample')
            samples[key]=value
    with db:
        db.execute("""CREATE TABLE IF NOT EXISTS traffic_totals(
            user_id INTEGER NOT NULL REFERENCES users(id), direction TEXT NOT NULL,
            generation TEXT NOT NULL, last_value INTEGER NOT NULL,
            total INTEGER NOT NULL, PRIMARY KEY(user_id,direction))""")
        db.execute('BEGIN IMMEDIATE')
        for (uid,direction),value in samples.items():
            if not db.execute('SELECT 1 FROM users WHERE id=?',(uid,)).fetchone(): continue
            row=db.execute('SELECT generation,last_value,total FROM traffic_totals WHERE user_id=? AND direction=?',(uid,direction)).fetchone()
            if row and row['generation']==generation and value<row['last_value']:
                raise ValueError('counter decreased within core generation')
            delta=value if row is None or row['generation']!=generation or value<row['last_value'] else value-row['last_value']
            total=(row['total'] if row else 0)+delta
            db.execute('INSERT OR REPLACE INTO traffic_totals VALUES(?,?,?,?,?)',(uid,direction,generation,value,total))
    result=summarize(db,payload)
    for r in result:
        r['observed_lifetime_bytes']={x['direction']:x['total'] for x in db.execute('SELECT direction,total FROM traffic_totals WHERE user_id=?',(r['id'],))}
    return result

def generation():
    return subprocess.check_output(['systemctl','show','xray','--property=InvocationID','--value'],timeout=5,text=True).strip()

def main():
    p=argparse.ArgumentParser();p.add_argument('--db',required=True);p.add_argument('--xray',default='/usr/local/bin/xray');p.add_argument('--endpoint',default='127.0.0.1:10085');a=p.parse_args()
    if not re.fullmatch(r'127\.0\.0\.1:[0-9]{1,5}',a.endpoint): raise SystemExit('Loopback only')
    with open(a.db+'.deploy.lock','a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        collect(a)

def collect(a):
    before=generation()
    if not before or before=='0'*32: raise SystemExit('Xray generation unavailable')
    raw=subprocess.check_output([a.xray,'api','statsquery','--server='+a.endpoint,'-pattern','user>>>rouge-rv-'],timeout=10)
    if generation()!=before: raise SystemExit('Xray restarted during sampling')
    with connect(a.db) as db: print(json.dumps(accumulate(db,json.loads(raw),before),ensure_ascii=False,indent=2))
if __name__=='__main__': main()
