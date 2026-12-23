"""Offline candidate generation only. Never modifies running Xray or its config."""
import argparse, copy, json, os, uuid
from pathlib import Path
from registry import connect
PREFIX='rouge-rv-'
def identity(value):
    # Xray also accepts custom user strings; preserve those without rewriting.
    try: return str(uuid.UUID(value))
    except (ValueError, AttributeError, TypeError): return value
def candidate(config, rows, tag):
    out=copy.deepcopy(config)
    matches=[i for i in out['inbounds'] if i.get('tag')==tag and i.get('protocol')=='vless']
    if len(matches)!=1: raise ValueError('Expected exactly one explicitly selected VLESS inbound')
    clients=matches[0]['settings']['clients']
    if not clients: raise ValueError('Refusing to operate without existing clients')
    # Only entries explicitly owned by this registry may be removed.
    known={f'{PREFIX}{r["id"]}':str(uuid.UUID(r['vpn_uuid'])) for r in rows}
    retained=[]
    for c in clients:
        email=c.get('email','')
        if email in known:
            if c.get('id')!=known[email]: raise ValueError('Registry ownership collision')
        elif email.startswith(PREFIX): raise ValueError('Unknown managed client; refusing removal')
        else: retained.append(c)
    if not retained: raise ValueError('No legacy clients remain')
    ids={identity(c['id']) for c in retained}
    for r in rows:
        key=str(uuid.UUID(r['vpn_uuid']))
        if key in ids: raise ValueError('Duplicate UUID')
        ids.add(key)
        if r['revoked'] is None: retained.append({'id':key,'email':f'{PREFIX}{r["id"]}','level':0})
    matches[0]['settings']['clients']=retained
    # Dedicated loopback API, never exposed on the public VPN listener.
    api=out.setdefault('api', {'tag':'rouge-stats-api','services':[]})
    api_tag=api['tag']
    if 'StatsService' not in api.setdefault('services',[]): api['services'].append('StatsService')
    out.setdefault('stats', {})
    level=out.setdefault('policy', {}).setdefault('levels', {}).setdefault('0', {})
    level.update(statsUserUplink=True, statsUserDownlink=True)
    listener={'tag':'rouge-stats-in','listen':'127.0.0.1','port':10085,'protocol':'dokodemo-door','settings':{'address':'127.0.0.1'}}
    existing=[i for i in out['inbounds'] if i.get('tag')==listener['tag'] or i.get('port')==10085]
    if existing and existing!=[listener]: raise ValueError('Stats listener collision')
    if not existing: out['inbounds'].append(listener)
    rules=out.setdefault('routing', {}).setdefault('rules', [])
    rule={'type':'field','inboundTag':['rouge-stats-in'],'outboundTag':api_tag}
    if rule not in rules: rules.insert(0,rule)
    return out

def main():
    p=argparse.ArgumentParser();p.add_argument('--db',required=True);p.add_argument('--config',required=True);p.add_argument('--tag',required=True);p.add_argument('--output',required=True);a=p.parse_args()
    if Path(a.config).resolve()==Path(a.output).resolve(): raise SystemExit('Output must differ from live config')
    with connect(a.db) as db: rows=list(db.execute('SELECT * FROM users ORDER BY id'))
    result=candidate(json.loads(Path(a.config).read_text()),rows,a.tag)
    fd=os.open(a.output,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    with os.fdopen(fd,'w') as f: json.dump(result,f,indent=2);f.write('\n')
if __name__=='__main__': main()
