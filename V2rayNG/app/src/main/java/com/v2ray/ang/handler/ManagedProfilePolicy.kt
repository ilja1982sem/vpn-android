package com.v2ray.ang.handler

import com.google.gson.JsonArray
import com.google.gson.JsonObject
import com.google.gson.JsonParser

/** Full-tunnel policy for a single trusted VLESS/XHTTP/TLS deployment profile. */
object ManagedProfilePolicy {
    const val VPN_DNS = "1.1.1.1,1.0.0.1"

    fun normalize(input: String): String {
        val root = JsonParser.parseString(input)
        val profile = if (root.isJsonArray && root.asJsonArray.size() == 1) root.asJsonArray[0] else root
        require(profile.isJsonObject) { "Expected a single JSON profile" }
        val config = profile.asJsonObject.deepCopy()
        val outbounds = config.getAsJsonArray("outbounds")
        val proxy = outbounds.map { it.asJsonObject }.single {
            it.get("protocol")?.asString == "vless"
        }
        val stream = proxy.getAsJsonObject("streamSettings")
        require(stream.get("network")?.asString == "xhttp")
        require(stream.get("security")?.asString == "tls")
        val tls = stream.getAsJsonObject("tlsSettings")
        require(tls.get("allowInsecure")?.asBoolean != true)
        require(!proxy.has("proxySettings") && !proxy.has("sendThrough"))
        require(stream.getAsJsonObject("sockopt")?.has("dialerProxy") != true)
        // The only data outbound is the existing VPN transport.
        proxy.addProperty("tag", "proxy")
        config.add("outbounds", JsonArray().apply { add(proxy) })
        // Loopback only; the upstream Android code adds the native TUN inbound if needed.
        val inbounds = config.getAsJsonArray("inbounds")
        for (inbound in inbounds) {
            val obj = inbound.asJsonObject
            require(obj.get("protocol")?.asString in setOf("socks", "http", "mixed", "tun"))
            if (obj.get("protocol")?.asString != "tun") obj.addProperty("listen", "127.0.0.1")
        }
        config.add("routing", JsonParser.parseString(
            """{"domainStrategy":"AsIs","rules":[{"type":"field","network":"tcp,udp","outboundTag":"proxy"}]}"""
        ))
        // Android DNS packets (all record types) traverse the same VPN outbound.
        // Xray's own DNS uses non-local DoH, which also enters the routing system.
        config.add("dns", JsonParser.parseString(
            """{"servers":["https://1.1.1.1/dns-query","https://1.0.0.1/dns-query","https://8.8.8.8/dns-query"],"queryStrategy":"UseIP"}"""
        ))
        config.remove("fakedns")
        config.add("log", JsonObject().apply { addProperty("loglevel", "warning") })
        return config.toString()
    }
}
