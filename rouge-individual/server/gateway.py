"""Loopback-only download gateway; nginx terminates TLS and serves files."""
import argparse, re, os, json
from activation import activate, schema
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from registry import connect, record, lookup
ROUTE=re.compile(r'/install/([A-Za-z0-9_-]{43})/(android|windows)\Z')
FILES={'android':('android.apk','Rouge-VPN.apk','application/vnd.android.package-archive'),'windows':('windows.exe','Rouge-VPN-Setup.exe','application/octet-stream')}
def authorize(db,path,method):
    m=ROUTE.fullmatch(path)
    if not m or method not in ('GET','HEAD'): return None
    token,platform=m.groups()
    user=lookup(db,token)
    if user is None: return None
    if platform in ("android", "windows"):
        schema(db)
        if not db.execute("SELECT 1 FROM deployed WHERE user_id=? AND vpn_uuid=?",(user["id"],user["vpn_uuid"])).fetchone(): return None
    if method=='GET':
        if not record(db,token,platform,'download_request'): return None
    elif lookup(db,token) is None: return None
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
