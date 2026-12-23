"""Explicit administrator operation. Validate, replace atomically, restart, rollback on failure."""
import argparse, fcntl, json, os, subprocess, tempfile, time
from pathlib import Path
from registry import connect
from activation import schema
from xray_sync import candidate
from stats import collect

def atomic(path, data, st):
    fd, name = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as f:
            os.fchmod(f.fileno(), st.st_mode & 0o777); os.fchown(f.fileno(), st.st_uid, st.st_gid)
            f.write(data); f.flush(); os.fsync(f.fileno())
        os.replace(name, path)
    finally:
        if os.path.exists(name): os.unlink(name)

def apply(db, path, tag, validate, restart):
    schema(db); db.commit()
    db.execute('BEGIN IMMEDIATE')
    changed=False
    try:
        old=path.read_bytes(); st=path.stat(); rows=list(db.execute('SELECT * FROM users ORDER BY id'))
        new=json.dumps(candidate(json.loads(old),rows,tag),indent=2).encode()+b'\n'
        with tempfile.TemporaryDirectory() as d:
            test=Path(d)/'config.json'; test.write_bytes(new); validate(test)
        if json.loads(old)!=json.loads(new):
            backup=path.with_name(path.name+'.rouge-backup-'+str(time.time_ns()))
            atomic(backup,old,st); atomic(path,new,st); changed=True; restart()
        db.execute('DELETE FROM deployed')
        db.executemany('INSERT INTO deployed VALUES (?,?)',[(r['id'],r['vpn_uuid']) for r in rows if r['revoked'] is None]); db.commit()
    except BaseException:
        db.rollback()
        if changed:
            atomic(path,old,st); restart()
        raise

def main():
    p=argparse.ArgumentParser(); p.add_argument('--db',required=True); p.add_argument('--config',required=True); p.add_argument('--tag',required=True); p.add_argument('--xray',default='/usr/local/bin/xray'); a=p.parse_args()
    def validate(path): subprocess.run([a.xray,'run','-test','-config',str(path)],check=True,timeout=30)
    def restart():
        subprocess.run(['systemctl','restart','xray'],check=True,timeout=30); subprocess.run(['systemctl','is-active','--quiet','xray'],check=True,timeout=10)
    with open(a.db+'.deploy.lock','a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        with connect(a.db) as db:
            # Flush observed counters before a planned restart when the API is configured.
            current=json.loads(Path(a.config).read_text())
            if any(i.get('tag')=='rouge-stats-in' for i in current.get('inbounds',[])):
                collect(argparse.Namespace(db=a.db,xray=a.xray,endpoint='127.0.0.1:10085'))
            apply(db,Path(a.config),a.tag,validate,restart)
if __name__=='__main__': main()
