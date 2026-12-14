"""Minimal legal BitTorrent protocol smoke test: Ubuntu metadata, tracker, peer handshake.
No piece requests or payload transfers. Does not independently attest the peer-observed IP."""
import hashlib, os, random, socket, struct, time, urllib.parse, urllib.request, json, ipaddress
def decode(data, i=0, capture=False):
    c=data[i:i+1]
    if c==b"i":
        j=data.index(b"e",i);return int(data[i+1:j]),j+1
    if c in (b"l",b"d"):
        d={} if c==b"d" else [];i+=1
        while data[i:i+1]!=b"e":
            v,i=decode(data,i)
            if isinstance(d,dict):
                start=i;item,i=decode(data,i);d[v]=item
                if capture and v==b"info":d[b"_info_raw"]=data[start:i]
            else:d.append(v)
        return d,i+1
    j=data.index(b":",i);n=int(data[i:j]);return data[j+1:j+1+n],j+1+n
url="https://releases.ubuntu.com/24.04/ubuntu-24.04.5-live-server-amd64.iso.torrent"
with urllib.request.urlopen(url,timeout=12) as r:
    raw=r.read(2*1024*1024+1)
if len(raw)>2*1024*1024:raise RuntimeError("metadata exceeds limit")
meta,_=decode(raw,capture=True)
ih=hashlib.sha1(meta[b"_info_raw"]).digest()
left=meta[b"info"].get(b"length",0)
if not left:left=sum(x[b"length"] for x in meta[b"info"].get(b"files",[]))
if left<=0:raise RuntimeError("bad metadata size")
pid=b"-RG0300-"+os.urandom(6).hex().encode()
port=49155
trackers=[meta[b"announce"]]+[u for tier in meta.get(b"announce-list",[]) for u in tier]
def announce_http(url,event):
    query=urllib.parse.urlencode({"info_hash":ih,"peer_id":pid,"port":port,"uploaded":0,"downloaded":0,"left":left,"compact":1,"numwant":15,"event":event})
    with urllib.request.urlopen(url+("&" if "?" in url else "?")+query,timeout=8) as r:
        out,_=decode(r.read(1024*1024))
    if b"failure reason" in out:raise RuntimeError("tracker rejected announce")
    return out.get(b"peers",b"")
def announce_udp(url,event):
    u=urllib.parse.urlparse(url);c=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);c.settimeout(4)
    try:
        c.connect((u.hostname,u.port or 80));tx=random.randrange(2**32)
        c.send(struct.pack("!QII",0x41727101980,0,tx));d=c.recv(2048)
        act,returned,connection=struct.unpack("!IIQ",d[:16])
        if act!=0 or returned!=tx:raise RuntimeError("bad UDP connect reply")
        tx=random.randrange(2**32)
        c.send(struct.pack("!QII20s20sQQQIIIiH",connection,1,tx,ih,pid,0,left,0,2 if event=="started" else 3,0,random.randrange(2**32),15 if event=="started" else 0,port))
        d=c.recv(65535);act,returned=struct.unpack("!II",d[:8])
        if act!=1 or returned!=tx or len(d)<20:raise RuntimeError("bad UDP announce reply")
        return d[20:]
    finally:c.close()
peers=[];used=None
for rawurl in dict.fromkeys(trackers):
    u=rawurl.decode("ascii")
    if not u.startswith(("http://","https://","udp://")):continue
    fn=announce_udp if u.startswith("udp://") else announce_http
    try:
        data=fn(u,"started");used=(fn,u)
        if isinstance(data,bytes):
            peers=[(socket.inet_ntoa(data[i:i+4]),int.from_bytes(data[i+4:i+6],"big")) for i in range(0,len(data)-5,6)]
        if peers:break
        fn(u,"stopped");used=None
    except Exception:continue
if not peers:raise RuntimeError("no IPv4 peers returned by legal torrent trackers")
handshake=False
try:
    for host,p in peers[:8]:
        if not p or not ipaddress.ip_address(host).is_global:continue
        try:
            with socket.create_connection((host,p),timeout=2) as c:
                c.settimeout(2);c.sendall(b"\x13BitTorrent protocol"+b"\x00"*8+ih+pid)
                d=b""
                while len(d)<68:
                    b=c.recv(68-len(d))
                    if not b:break
                    d+=b
                if len(d)==68 and d[:20]==b"\x13BitTorrent protocol" and d[28:48]==ih:
                    handshake=True;break
        except OSError:continue
finally:
    if used:
        try:used[0](used[1],"stopped")
        except Exception:pass
print(json.dumps({"tracker":True,"peer_count":len(peers),"peer_handshake":handshake,"content_bytes":0}))
