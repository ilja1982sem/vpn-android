#!/usr/bin/env python3
import argparse, sqlite3, secrets, uuid, hashlib, os, json
from pathlib import Path
from datetime import datetime, timezone

def now(): return datetime.now(timezone.utc).isoformat()
def digest(t): return hashlib.sha256(t.encode()).hexdigest()
def update_digest(key):
    return digest('rouge-individual-android-update-v1:'+str(uuid.UUID(key)))

def connect(path):
    path=Path(path); path.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
    os.umask(0o077)
    db=sqlite3.connect(path); db.row_factory=sqlite3.Row
    db.executescript('''CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, label TEXT NOT NULL, vpn_uuid TEXT UNIQUE NOT NULL, token_hash TEXT UNIQUE NOT NULL, created TEXT NOT NULL, revoked TEXT); CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id), platform TEXT NOT NULL, kind TEXT NOT NULL, at TEXT NOT NULL);''')
    return db

def create(db,label):
    token=secrets.token_urlsafe(32)
    with db:
        cur=db.execute('INSERT INTO users(label,vpn_uuid,token_hash,created) VALUES(?,?,?,?)',(label,str(uuid.uuid4()),digest(token),now()))
    return cur.lastrowid,token

def lookup(db,token):
    return db.execute('SELECT * FROM users WHERE token_hash=? AND revoked IS NULL',(digest(token),)).fetchone()
def record(db,token,platform,kind):
    if platform not in ('android','windows') or kind not in ('download_request','activation'): raise ValueError('invalid event')
    with db:
        u=lookup(db,token)
        if u is None: return False
        db.execute('INSERT INTO events(user_id,platform,kind,at) VALUES(?,?,?,?)',(u['id'],platform,kind,now()))
    return True

def main():
    p=argparse.ArgumentParser();p.add_argument('--db',default='/var/lib/rouge-registry/users.sqlite3');s=p.add_subparsers(dest='cmd',required=True)
    a=s.add_parser('create');a.add_argument('label');s.add_parser('list');a=s.add_parser('revoke');a.add_argument('id',type=int);a=s.add_parser('rotate');a.add_argument('id',type=int)
    a=p.parse_args();db=connect(a.db)
    if a.cmd=='create':
        i,t=create(db,a.label);print(json.dumps({'id':f'RV{i:04d}','activation_token':t},ensure_ascii=False))
    elif a.cmd=='list':
        for r in db.execute('SELECT u.id,u.label,u.created,u.revoked,COUNT(e.id) AS events FROM users u LEFT JOIN events e ON e.user_id=u.id GROUP BY u.id ORDER BY u.id'): print(json.dumps(dict(r),ensure_ascii=False))
    elif a.cmd=='revoke':
        with db: db.execute('UPDATE users SET revoked=? WHERE id=? AND revoked IS NULL',(now(),a.id))
    elif a.cmd=='rotate':
        t=secrets.token_urlsafe(32)
        with db:
            if db.execute('UPDATE users SET token_hash=? WHERE id=? AND revoked IS NULL',(digest(t),a.id)).rowcount!=1: raise SystemExit('Unknown or revoked user')
        print(t)
if __name__=='__main__': main()
