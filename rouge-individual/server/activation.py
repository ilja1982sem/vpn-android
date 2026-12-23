"""Activation is available only for UUIDs explicitly confirmed deployed by operator."""
import re, json, sqlite3
from registry import lookup, now
TOKEN=re.compile(r'[A-Za-z0-9_-]{43}\Z')
def schema(db):
    db.execute('CREATE TABLE IF NOT EXISTS deployed (user_id INTEGER PRIMARY KEY, vpn_uuid TEXT NOT NULL)')
def confirm(db, user_id, uuid):
    schema(db)
    with db:
        row=db.execute('SELECT * FROM users WHERE id=? AND revoked IS NULL',(user_id,)).fetchone()
        if not row or row['vpn_uuid']!=uuid: raise ValueError('UUID mismatch')
        db.execute('INSERT OR REPLACE INTO deployed VALUES (?,?)',(user_id,uuid))
def activate(db, token, platform):
    if not isinstance(token,str) or not TOKEN.fullmatch(token) or platform != 'windows': return None
    schema(db)
    with db:
        u=lookup(db,token)
        if not u: return None
        if not db.execute('SELECT 1 FROM deployed WHERE user_id=? AND vpn_uuid=?',(u['id'],u['vpn_uuid'])).fetchone(): return None
        db.execute('INSERT INTO events(user_id,platform,kind,at) VALUES(?,?,?,?)',(u['id'],platform,'activation',now()))
        return {'schema':1,'uuid':u['vpn_uuid']}
