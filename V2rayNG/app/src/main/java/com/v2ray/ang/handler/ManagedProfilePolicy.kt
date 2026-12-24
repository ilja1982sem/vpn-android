package com.v2ray.ang.handler

import com.google.gson.JsonArray
import com.google.gson.JsonObject
import com.google.gson.JsonParser

/** Russia bypass policy for a single trusted VLESS/XHTTP/TLS deployment profile. */
object ManagedProfilePolicy {
    const val VPN_DNS = "1.1.1.1,1.0.0.1"

    // Shared with the Linux routing acceptance test; proxy must remain outbound #0.
    const val ROUTING_JSON = """{"domainStrategy":"IPIfNonMatch","rules":[{"type":"field","inboundTag":["managed-dns-ru"],"outboundTag":"direct"},{"type":"field","inboundTag":["managed-dns-vpn"],"outboundTag":"proxy"},{"type":"field","port":"53","network":"tcp,udp","outboundTag":"dns-out"},{"type":"field","domain":["domain:google.com","domain:google.ru","domain:googlevideo.com","domain:gstatic.com","domain:googleapis.com","domain:youtube.com","domain:youtu.be","domain:ytimg.com","domain:chatgpt.com","domain:openai.com","domain:oaistatic.com","domain:oaiusercontent.com"],"outboundTag":"proxy"},{"type":"field","domain":["geosite:category-ru","domain:ru","domain:su","domain:xn--p1ai","domain:ya.ru","domain:yandex.com","domain:vk.com","domain:ok.ru","domain:mail.ru"],"outboundTag":"direct"},{"type":"field","ip":["geoip:ru","geoip:private"],"outboundTag":"direct"},{"type":"field","domain":["geosite:private"],"outboundTag":"direct"}]}"""
    const val DNS_JSON = """{"hosts":{"common.dot.dns.yandex.net":["77.88.8.8","77.88.8.1"]},"servers":[{"address":"https://1.1.1.1/dns-query","domains":["domain:google.com","domain:google.ru","domain:googlevideo.com","domain:gstatic.com","domain:googleapis.com","domain:youtube.com","domain:youtu.be","domain:ytimg.com","domain:chatgpt.com","domain:openai.com","domain:oaistatic.com","domain:oaiusercontent.com"],"skipFallback":true,"tag":"managed-dns-vpn"},{"address":"https://common.dot.dns.yandex.net/dns-query","domains":["geosite:category-ru","domain:ru","domain:su","domain:xn--p1ai","domain:ya.ru","domain:yandex.com","domain:vk.com","domain:ok.ru","domain:mail.ru"],"skipFallback":true,"tag":"managed-dns-ru"},{"address":"https://1.1.1.1/dns-query","tag":"managed-dns-vpn"},{"address":"https://1.0.0.1/dns-query","tag":"managed-dns-vpn"}],"queryStrategy":"UseIPv4","disableFallbackIfMatch":true}"""
    const val FULL_ROUTING_JSON = """{"domainStrategy":"AsIs","rules":[{"type":"field","inboundTag":["managed-dns-vpn"],"outboundTag":"proxy"},{"type":"field","port":"53","network":"tcp,udp","outboundTag":"dns-out"},{"type":"field","network":"tcp,udp","outboundTag":"proxy"}]}"""
    const val FULL_DNS_JSON = """{"servers":[{"address":"https://1.1.1.1/dns-query","tag":"managed-dns-vpn"},{"address":"https://1.0.0.1/dns-query","tag":"managed-dns-vpn"}],"queryStrategy":"UseIPv4"}"""
    const val DIRECT_JSON = """{"protocol":"freedom","tag":"direct","settings":{"domainStrategy":"UseIPv4"}}"""
    const val DNS_OUT_JSON = """{"protocol":"dns","tag":"dns-out","settings":{}}"""

    private fun managedUser(config: JsonObject): JsonObject {
        val proxy = config.getAsJsonArray("outbounds").map { it.asJsonObject }.single {
            it.get("protocol")?.asString == "vless"
        }
        val server = proxy.getAsJsonObject("settings").getAsJsonArray("vnext").single().asJsonObject
        return server.getAsJsonArray("users").single().asJsonObject
    }

    /** Return the canonical UUID of a valid managed profile, without exposing it in errors. */
    fun identity(input: String): String {
        val id = managedUser(JsonParser.parseString(normalize(input)).asJsonObject).get("id").asString
        val parsed = java.util.UUID.fromString(id).toString()
        require(parsed.equals(id, ignoreCase = true) && parsed != "00000000-0000-0000-0000-000000000000")
        return parsed
    }

    /** Only an explicitly personalized package may replace an existing identity. */
    fun installedProfile(cached: String?, individual: String?): String {
        if (individual == null) return normalize(requireNotNull(cached))
        val packaged = normalize(individual)
        val id = identity(packaged)
        return if (cached != null && runCatching { identity(cached) }.getOrNull() == id) {
            normalize(cached)
        } else packaged
    }

    /** Configuration refresh may change transport, never the installed identity. */
    fun preserveIdentity(previous: String, incoming: String): String {
        val old = JsonParser.parseString(normalize(previous)).asJsonObject
        val next = JsonParser.parseString(normalize(incoming)).asJsonObject
        val id = managedUser(old).get("id").asString
        require(java.util.UUID.fromString(id).toString().equals(id, ignoreCase = true))
        require(id != "00000000-0000-0000-0000-000000000000")
        managedUser(next).addProperty("id", id)
        return next.toString()
    }

    fun normalize(input: String, full: Boolean = false): String {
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
        // Preserve the trusted transport; rebuild only the fixed local bypass and DNS outbounds.
        proxy.addProperty("tag", "proxy")
        config.add("outbounds", JsonArray().apply {
            add(proxy)
            if (!full) add(JsonParser.parseString(DIRECT_JSON))
            add(JsonParser.parseString(DNS_OUT_JSON))
        })
        // Loopback only; the upstream Android code adds the native TUN inbound if needed.
        val inbounds = config.getAsJsonArray("inbounds")
        for (inbound in inbounds) {
            val obj = inbound.asJsonObject
            require(obj.get("protocol")?.asString in setOf("socks", "http", "mixed", "tun"))
            if (obj.get("protocol")?.asString != "tun") obj.addProperty("listen", "127.0.0.1")
            obj.add("sniffing", JsonParser.parseString("""{"enabled":true,"destOverride":["http","tls","quic"],"routeOnly":true}"""))
        }
        config.add("routing", JsonParser.parseString(if (full) FULL_ROUTING_JSON else ROUTING_JSON))
        config.add("dns", JsonParser.parseString(if (full) FULL_DNS_JSON else DNS_JSON))
        config.remove("fakedns")
        config.add("log", JsonObject().apply { addProperty("loglevel", "warning") })
        return config.toString()
    }
}
