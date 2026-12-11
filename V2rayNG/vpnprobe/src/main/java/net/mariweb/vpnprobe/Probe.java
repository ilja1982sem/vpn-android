package net.mariweb.vpnprobe;

import android.app.Instrumentation;
import android.content.Context;
import android.net.ConnectivityManager;
import android.net.NetworkCapabilities;
import android.os.Bundle;
import android.util.Base64;
import org.json.JSONObject;
import java.net.InetAddress;
import java.net.URL;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import javax.net.ssl.HttpsURLConnection;

/** Independent UID: no proxy override or network binding. */
public class Probe extends Instrumentation {
    @Override public void onCreate(Bundle args) { super.onCreate(args); start(); }
    @Override public void onStart() {
        Bundle result = new Bundle();
        JSONObject report = new JSONObject();
        try {
            Context c = getTargetContext();
            ConnectivityManager cm = (ConnectivityManager)c.getSystemService(Context.CONNECTIVITY_SERVICE);
            NetworkCapabilities nc = cm.getNetworkCapabilities(cm.getActiveNetwork());
            report.put("vpn", nc != null && nc.hasTransport(NetworkCapabilities.TRANSPORT_VPN));
            JSONObject dns = new JSONObject();
            for (String host : new String[]{"www.google.com", "www.youtube.com", "web.telegram.org"}) {
                try { dns.put(host, InetAddress.getAllByName(host).length > 0); }
                catch (Exception e) { dns.put(host, false); }
            }
            report.put("dns_resolution", dns);
            JSONObject checks = new JSONObject();
            for (String[] target : new String[][]{
                {"exit", "https://1.1.1.1/cdn-cgi/trace"},
                {"google", "https://www.google.com/generate_204"},
                {"youtube", "https://www.youtube.com/robots.txt"},
                {"telegram", "https://web.telegram.org/"},
                {"neutral", "https://www.cloudflare.com/cdn-cgi/trace"}
            }) {
                JSONObject item = new JSONObject();
                long start = System.nanoTime();
                HttpsURLConnection conn = null;
                try {
                    conn = (HttpsURLConnection)new URL(target[1]).openConnection();
                    conn.setConnectTimeout(6000); conn.setReadTimeout(6000);
                    conn.setInstanceFollowRedirects(false);
                    conn.setUseCaches(false);
                    int code = conn.getResponseCode();
                    item.put("http", code);
                    if (code >= 200 && code < 300) {
                        try (InputStream in = conn.getInputStream()) {
                            byte[] buffer = new byte[1024];
                            ByteArrayOutputStream out = new ByteArrayOutputStream();
                            while (out.size() < 4096) {
                                int n = in.read(buffer, 0, Math.min(buffer.length, 4096-out.size()));
                                if (n < 0) break;
                                out.write(buffer,0,n);
                            }
                            if (target[0].equals("exit")) {
                                for (String line : out.toString("UTF-8").split("\\n")) {
                                    if (line.startsWith("ip=")) item.put("ip", line.substring(3).trim());
                                }
                            }
                        }
                    }
                } catch (Exception e) { item.put("error", e.getClass().getSimpleName()); }
                finally { if (conn != null) conn.disconnect(); }
                item.put("ms", (System.nanoTime()-start)/1000000);
                checks.put(target[0],item);
            }
            report.put("checks",checks);
        } catch (Exception e) {
            try { report.put("error",e.getClass().getSimpleName()); } catch(Exception ignored) {}
        }
        result.putString("probe_json_b64", Base64.encodeToString(report.toString().getBytes(StandardCharsets.UTF_8), Base64.NO_WRAP));
        finish(android.app.Activity.RESULT_OK, result);
    }
}
