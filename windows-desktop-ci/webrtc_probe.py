"""Browser-level WebRTC ICE test on disposable Windows CI, no personal traffic."""
import json,sys,ipaddress
from playwright.sync_api import sync_playwright
with sync_playwright() as p:
    browser=p.chromium.launch(channel="msedge",headless=True,args=["--no-first-run"])
    page=browser.new_page()
    page.route("http://127.0.0.1:49621/",lambda route:route.fulfill(status=200,content_type="text/html",body="<html><body>Rouge CI WebRTC probe</body></html>"))
    page.goto("http://127.0.0.1:49621/")
    result=page.evaluate("""async () => {
      const pc=new RTCPeerConnection({iceServers:[{urls:"stun:stun.l.google.com:19302"},{urls:"stun:stun.cloudflare.com:3478"}]});
      const candidates=[];
      pc.onicecandidate=e=>{if(e.candidate){const c=e.candidate;candidates.push({type:c.type,address:c.address,relatedAddress:c.relatedAddress,protocol:c.protocol,candidate:c.candidate})}};
      pc.createDataChannel("rouge-ci");
      await pc.setLocalDescription(await pc.createOffer());
      await Promise.race([new Promise(resolve=>{if(pc.iceGatheringState==="complete")resolve();else pc.addEventListener("icegatheringstatechange",()=>{if(pc.iceGatheringState==="complete")resolve()})}),new Promise(resolve=>setTimeout(resolve,12000))]);
      const state=pc.iceGatheringState;pc.close();return {state,candidates};
    }""")
    browser.close()
def public_ip(s):
    try:
        ip=ipaddress.ip_address(s)
        return str(ip) if ip.is_global else None
    except (ValueError,TypeError):
        return None
ips=set()
srflx=set()
for c in result["candidates"]:
    for field in ("address","relatedAddress"):
        ip=public_ip(c.get(field))
        if ip: ips.add(ip)
    # Candidate string is checked as well in case Chromium omits JS fields.
    parts=c["candidate"].split()
    if len(parts)>5:
        ip=public_ip(parts[4])
        if ip:
            ips.add(ip)
            if c["type"]=="srflx": srflx.add(ip)
    if "raddr" in parts:
        i=parts.index("raddr")
        if i+1<len(parts):
            ip=public_ip(parts[i+1])
            if ip:ips.add(ip)
    if c["type"]=="srflx":
        ip=public_ip(c.get("address"))
        if ip:srflx.add(ip)
print(json.dumps({"state":result["state"],"public_ips":sorted(ips),"srflx_ips":sorted(srflx),"candidate_count":len(result["candidates"])}))
