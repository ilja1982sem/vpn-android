"""Issue identities only after a verified deployment has committed."""
import re
from registry import lookup, now

TOKEN = re.compile(r'[A-Za-z0-9_-]{43}\Z')

def schema(db):
    db.execute('CREATE TABLE IF NOT EXISTS deployed (user_id INTEGER PRIMARY KEY, vpn_uuid TEXT NOT NULL)')
    # Old/manual deployed records are not sufficient: only deploy.py sets this gate.
    db.execute('CREATE TABLE IF NOT EXISTS deployment_gate (singleton INTEGER PRIMARY KEY CHECK(singleton=1), generation TEXT NOT NULL)')

def confirmed(db, user):
    return db.execute(
        'SELECT 1 FROM deployed d JOIN deployment_gate g ON g.singleton=1 '
        'WHERE d.user_id=? AND d.vpn_uuid=?',
        (user['id'], user['vpn_uuid'])
    ).fetchone() is not None

def activate(db, token, platform):
    if not isinstance(token, str) or not TOKEN.fullmatch(token) or platform != 'windows':
        return None
    schema(db)
    with db:
        # Serialize eligibility and the audit event against rotation, revocation and deployment.
        db.execute('BEGIN IMMEDIATE')
        user = lookup(db, token)
        if not user or not confirmed(db, user):
            return None
        db.execute('INSERT INTO events(user_id,platform,kind,at) VALUES(?,?,?,?)',
                   (user['id'], platform, 'activation', now()))
        return {'schema': 1, 'uuid': user['vpn_uuid']}
