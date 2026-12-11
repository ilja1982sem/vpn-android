package net.mariweb.vpnprobe;

import android.app.Instrumentation;
import android.content.Context;
import android.net.ConnectivityManager;
import android.net.NetworkCapabilities;
import android.os.Bundle;
import android.os.SystemClock;
import android.util.Base64;
import org.json.JSONObject;
import java.net.*;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.*;
import javax.net.ssl.*;

/** Independent Android UID. Explicitly bounded DNS/TCP/TLS/HTTP phases. */
public class Probe extends Instrumentation {
    private static final String[][] TARGETS = {
        {"exit","1.1.1.1","/cdn-cgi/trace"},
        {"google","www.google.com","/generate_204"},
        {"youtube","www.youtube.com","/robots.txt"},
        {"telegram","web.telegram.org","/"},
        {"neutral","www.cloudflare.com","/cdn-cgi/trace"}
    };
    private static final ExecutorService DNS = Executors.newCachedThreadPool(r -> {
        Thread t = new Thread(r,"probe-dns"); t.setDaemon(true); return t;
    });
    private static String encode(JSONObject o) {
        return Base64.encodeToString(o.toString().getBytes(StandardCharsets.UTF_8), Base64.NO_WRAP);
    }
    private synchronized void event(String target, String phase, String state, long ms, String error) {
        try {
            JSONObject e = new JSONObject().put("target",target).put("phase",phase).put("state",state).put("ms",ms);
            if(error!=null) e.put("error",error);
            Bundle b = new Bundle(); b.putString("probe_event_b64",encode(e)); sendStatus(1,b);
        } catch(Exception ignored) {}
    }
    private static String errorType(Throwable e) {
        if(e instanceof ExecutionException && e.getCause()!=null) return e.getCause().getClass().getSimpleName();
        return e.getClass().getSimpleName();
    }
    private int timeoutScale = 1;
    @Override public void onCreate(Bundle args) {
        super.onCreate(args);
        if (args != null && "3".equals(args.getString("probe_timeout_scale"))) timeoutScale = 3;
        start();
    }
    private JSONObject check(String[] t) {
        JSONObject item = new JSONObject(), timings = new JSONObject();
        String phase = "dns";
        long start = SystemClock.elapsedRealtime(), at = start;
        try {
            event(t[0],phase,"start",0,null);
            Future<InetAddress[]> task = DNS.submit(() -> InetAddress.getAllByName(t[1]));
            InetAddress[] addresses;
            try { addresses = task.get(8L * timeoutScale,TimeUnit.SECONDS); }
            finally { task.cancel(true); }
            if(addresses.length==0) throw new UnknownHostException();
            item.put("dns_ok",true);
            timings.put(phase,SystemClock.elapsedRealtime()-at);
            event(t[0],phase,"ok",SystemClock.elapsedRealtime()-at,null);
            phase="tcp"; at=SystemClock.elapsedRealtime();
            event(t[0],phase,"start",0,null);
            // Bound fallback to two candidates; record the chosen address family.
            Socket raw=null;
            IOException last=null;
            for(int i=0;i<Math.min(addresses.length,2);i++) {
                Socket candidate=new Socket();
                try {
                    candidate.connect(new InetSocketAddress(addresses[i],443),4000 * timeoutScale);
                    raw=candidate;
                    item.put("family",addresses[i] instanceof Inet6Address ? "IPv6":"IPv4");
                    break;
                } catch(IOException e) { last=e; try {candidate.close();}catch(IOException ignored){} }
            }
            if(raw==null) throw last==null?new ConnectException():last;
            timings.put(phase,SystemClock.elapsedRealtime()-at);
            event(t[0],phase,"ok",SystemClock.elapsedRealtime()-at,null);
            try(Socket transport=raw) {
                phase="tls"; at=SystemClock.elapsedRealtime();
                event(t[0],phase,"start",0,null);
                transport.setSoTimeout(6000 * timeoutScale);
                SSLSocketFactory factory=(SSLSocketFactory)SSLSocketFactory.getDefault();
                try(SSLSocket ssl=(SSLSocket)factory.createSocket(transport,t[1],443,true)) {
                    SSLParameters params=ssl.getSSLParameters();
                    params.setEndpointIdentificationAlgorithm("HTTPS");
                    if(!t[1].equals("1.1.1.1")) params.setServerNames(Collections.singletonList(new SNIHostName(t[1])));
                    ssl.setSSLParameters(params); ssl.setSoTimeout(6000 * timeoutScale); ssl.startHandshake();
                    item.put("tls_protocol",ssl.getSession().getProtocol());
                    timings.put(phase,SystemClock.elapsedRealtime()-at);
                    event(t[0],phase,"ok",SystemClock.elapsedRealtime()-at,null);
                    phase="http_headers"; at=SystemClock.elapsedRealtime();
                    event(t[0],phase,"start",0,null);
                    String request="GET "+t[2]+" HTTP/1.1\r\nHost: "+t[1]+"\r\nConnection: close\r\nAccept-Encoding: identity\r\n\r\n";
                    ssl.getOutputStream().write(request.getBytes(StandardCharsets.US_ASCII));
                    ssl.getOutputStream().flush();
                    InputStream in=ssl.getInputStream();
                    ByteArrayOutputStream headers=new ByteArrayOutputStream();
                    int tail=0;
                    while(headers.size()<16384) {
                        if(SystemClock.elapsedRealtime()-at>7000L * timeoutScale) throw new SocketTimeoutException();
                        int v=in.read(); if(v<0) throw new EOFException();
                        headers.write(v); tail=(tail<<8)|v;
                        if(tail==0x0d0a0d0a) break;
                    }
                    if(tail!=0x0d0a0d0a) throw new IOException("header limit");
                    String first=headers.toString("US-ASCII").split("\r\n",2)[0];
                    String[] parts=first.split(" ",3);
                    int code=Integer.parseInt(parts[1]);
                    item.put("http",code);
                    timings.put(phase,SystemClock.elapsedRealtime()-at);
                    event(t[0],phase,"ok",SystemClock.elapsedRealtime()-at,null);
                    if(t[0].equals("exit") && code==200) {
                        phase="http_body"; at=SystemClock.elapsedRealtime();
                        event(t[0],phase,"start",0,null);
                        ByteArrayOutputStream body=new ByteArrayOutputStream();
                        byte[] buffer=new byte[512];
                        while(body.size()<4096 && SystemClock.elapsedRealtime()-at<7000L * timeoutScale) {
                            int n=in.read(buffer,0,Math.min(buffer.length,4096-body.size()));
                            if(n<0) break;
                            body.write(buffer,0,n);
                            for(String line:body.toString("UTF-8").split("\n")) {
                                if(line.startsWith("ip=") && line.trim().length()>3 && body.toString("UTF-8").contains(line+"\n"))
                                    item.put("ip",line.substring(3).trim());
                            }
                            if(item.has("ip")) break;
                        }
                        if(!item.has("ip")) throw new IOException("missing trace IP");
                        timings.put(phase,SystemClock.elapsedRealtime()-at);
                        event(t[0],phase,"ok",SystemClock.elapsedRealtime()-at,null);
                    }
                }
            }
            item.put("phase","complete");
        } catch(Exception e) {
            try { item.put("phase",phase).put("error",errorType(e));
                  timings.put(phase,SystemClock.elapsedRealtime()-at); } catch(Exception ignored){}
            event(t[0],phase,"failed",SystemClock.elapsedRealtime()-at,errorType(e));
        }
        try { item.put("timings_ms",timings).put("ms",SystemClock.elapsedRealtime()-start); }catch(Exception ignored){}
        return item;
    }
    @Override public void onStart() {
        Bundle result=new Bundle(); JSONObject report=new JSONObject();
        ExecutorService workers=Executors.newFixedThreadPool(TARGETS.length,r->{
            Thread t=new Thread(r,"probe-target"); t.setDaemon(true); return t;
        });
        try {
            Context c=getTargetContext();
            ConnectivityManager cm=(ConnectivityManager)c.getSystemService(Context.CONNECTIVITY_SERVICE);
            NetworkCapabilities nc=cm.getNetworkCapabilities(cm.getActiveNetwork());
            report.put("vpn",nc!=null&&nc.hasTransport(NetworkCapabilities.TRANSPORT_VPN));
            report.put("probe_version","3-phased-http1");
            report.put("timeout_scale",timeoutScale);
            report.put("android_sdk",android.os.Build.VERSION.SDK_INT);
            long deadline=SystemClock.elapsedRealtime()+45000L * timeoutScale;
            List<Future<JSONObject>> tasks=new ArrayList<>();
            for(String[] target:TARGETS) tasks.add(workers.submit(()->check(target)));
            JSONObject checks=new JSONObject(), dns=new JSONObject();
            for(int i=0;i<TARGETS.length;i++) {
                JSONObject item;
                try { item=tasks.get(i).get(Math.max(1,deadline-SystemClock.elapsedRealtime()),TimeUnit.MILLISECONDS); }
                catch(Exception e) {
                    tasks.get(i).cancel(true);
                    item=new JSONObject().put("phase","overall_deadline").put("error",errorType(e));
                }
                checks.put(TARGETS[i][0],item);
                if(i>=1&&i<=3) dns.put(TARGETS[i][1],item.optBoolean("dns_ok",false));
            }
            report.put("dns_resolution",dns).put("checks",checks);
        } catch(Exception e) {try{report.put("error",errorType(e));}catch(Exception ignored){}}
        finally {workers.shutdownNow();DNS.shutdownNow();}
        result.putString("probe_json_b64",encode(report));
        finish(android.app.Activity.RESULT_OK,result);
    }
}
