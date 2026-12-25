"""Loopback-only download gateway; nginx terminates TLS and serves files."""
import argparse, re, os, json, hmac
from activation import activate, confirmed, schema
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from registry import connect, lookup, now, update_digest
ROUTE=re.compile(r'/install/([A-Za-z0-9_-]{43})/(android|windows)\Z')
UPDATE=re.compile(r'/install/update/([1-9][0-9]{0,17})/([a-f0-9]{64})/(latest\.json|Rouge-VPN-([1-9][0-9]{0,9})-universal\.apk)\Z')
FILES={'android':('android.apk','Rouge-VPN.apk','application/vnd.android.package-archive'),'windows':('windows.exe','Rouge-VPN-Setup.exe','application/octet-stream')}
def authorize(db,path,method):
    if method not in ('GET','HEAD'): return None
    update=UPDATE.fullmatch(path)
    if update:
        identifier, digest, filename, version=update.groups()
        schema(db)
        with db:
            db.execute('BEGIN IMMEDIATE')
            user=db.execute('SELECT * FROM users WHERE id=? AND revoked IS NULL',(int(identifier),)).fetchone()
            if user is None or not hmac.compare_digest(update_digest(user['vpn_uuid']),digest) or not confirmed(db,user):
                return None
            if version is None:
                return (f'android-{identifier}-latest.json','latest.json','application/json')
            return (f'android-{identifier}-{version}.apk',filename,FILES['android'][2])
    m=ROUTE.fullmatch(path)
    if not m: return None
    token,platform=m.groups()
    schema(db)
    with db:
        db.execute('BEGIN IMMEDIATE')
        user=lookup(db,token)
        if user is None or not confirmed(db,user): return None
        if method=='GET':
            db.execute('INSERT INTO events(user_id,platform,kind,at) VALUES(?,?,?,?)',
                       (user['id'],platform,'download_request',now()))
    return (FILES[platform][0], f"Rouge-VPN-Setup-{token}.exe", FILES[platform][2]) if platform=="windows" else (f"android-{user['id']}.apk",FILES[platform][1],FILES[platform][2])
class Handler(BaseHTTPRequestHandler):
    def log_message(self,*args): pass # never log bearer tokens
    def do_POST(self):
        if self.path != '/activate': self.send_error(404); return
        try:
            n=int(self.headers.get('Content-Length','0'))
            if not 0<n<=1024: self.send_error(400); return
            data=json.loads(self.rfile.read(n))
            with connect(self.server.db) as db: result=activate(db,data.get('token'),data.get('platform'))
        except Exception: self.send_error(400); return
        if not result: self.send_error(404); return
        body=json.dumps(result).encode()
        self.send_response(200); self.send_header('Content-Type','application/json'); self.send_header('Cache-Control','no-store'); self.send_header('Content-Length',str(len(body))); self.end_headers(); self.wfile.write(body)
    def do_GET(self): self.serve()
    def do_HEAD(self): self.serve()
    def serve(self):
        try:
            with connect(self.server.db) as db: result=authorize(db,self.path,self.command)
        except Exception:
            self.send_error(503); return
        if not result: self.send_error(404); return
        path,name,mime=result
        self.send_response(200)
        self.send_header('X-Accel-Redirect','/_rouge_private_files/'+path)
        self.send_header('Content-Disposition',f'attachment; filename="{name}"')
        self.send_header('Content-Type',mime)
        self.send_header('Cache-Control','private, no-store')
        self.send_header('Referrer-Policy','no-referrer')
        self.end_headers()
if __name__=='__main__':
    os.umask(0o077)
    p=argparse.ArgumentParser(); p.add_argument('--db',default='/var/lib/rouge-registry/users.sqlite3'); p.add_argument('--port',type=int,default=18765); a=p.parse_args()
    s=ThreadingHTTPServer(('127.0.0.1',a.port),Handler); s.db=a.db; s.serve_forever()
