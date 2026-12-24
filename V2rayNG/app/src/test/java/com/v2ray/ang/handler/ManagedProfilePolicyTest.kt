package com.v2ray.ang.handler

import com.google.gson.JsonParser
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test

class ManagedProfilePolicyTest {
    private val source = """{"inbounds":[{"protocol":"socks","listen":"0.0.0.0","port":10808}],"outbounds":[{"tag":"old","protocol":"vless","settings":{},"streamSettings":{"network":"xhttp","security":"tls","tlsSettings":{"serverName":"example.invalid","allowInsecure":false}}},{"protocol":"freedom","tag":"direct"}],"routing":{"rules":[{"outboundTag":"direct","domain":["geosite:cn"]}]},"dns":{"servers":["localhost"]}}"""

    @Test
    fun splitRoutingPolicy() {
        val result = JsonParser.parseString(ManagedProfilePolicy.normalize(source)).asJsonObject
        val out = result.getAsJsonArray("outbounds")
        assertEquals(listOf("proxy", "direct", "dns-out"), out.map { it.asJsonObject.get("tag").asString })
        assertEquals("freedom", out[1].asJsonObject.get("protocol").asString)
        assertEquals("127.0.0.1", result.getAsJsonArray("inbounds")[0].asJsonObject.get("listen").asString)
        val routing = result.getAsJsonObject("routing")
        assertEquals("IPIfNonMatch", routing.get("domainStrategy").asString)
        val rules = routing.getAsJsonArray("rules").map { it.asJsonObject }
        assertTrue(rules.any { it.get("outboundTag").asString == "direct" && it.getAsJsonArray("domain")?.any { d -> d.asString == "geosite:category-ru" } == true })
        assertTrue(rules.any { it.get("outboundTag").asString == "direct" && it.getAsJsonArray("ip")?.any { ip -> ip.asString == "geoip:ru" } == true })
        assertTrue(rules.any { it.get("outboundTag").asString == "proxy" && it.getAsJsonArray("domain")?.any { d -> d.asString == "domain:youtube.com" } == true })
        assertFalse(rules.any { it.keySet() == setOf("type","network","outboundTag") })
        assertTrue(result.getAsJsonObject("dns").get("disableFallbackIfMatch").asBoolean)
        assertEquals("UseIPv4", result.getAsJsonObject("dns").get("queryStrategy").asString)
        assertEquals("UseIPv4", out[1].asJsonObject.getAsJsonObject("settings").get("domainStrategy").asString)
        assertFalse(result.toString().contains("geosite:cn"))
        assertEquals(result, JsonParser.parseString(ManagedProfilePolicy.normalize(result.toString())).asJsonObject)
    }

    @Test
    fun fullModeRoutesAllPublicTrafficAndDnsThroughProxyWithoutChangingIdentity() {
        val raw = profile(personal)
        val full = JsonParser.parseString(ManagedProfilePolicy.normalize(raw, full = true)).asJsonObject
        assertEquals(listOf("proxy", "dns-out"), full.getAsJsonArray("outbounds").map { it.asJsonObject.get("tag").asString })
        val rules = full.getAsJsonObject("routing").getAsJsonArray("rules")
        assertEquals(listOf("proxy", "dns-out", "proxy"), rules.map { it.asJsonObject.get("outboundTag").asString })
        assertEquals("AsIs", full.getAsJsonObject("routing").get("domainStrategy").asString)
        assertFalse(full.toString().contains("yandex"))
        assertEquals(personal, ManagedProfilePolicy.identity(full.toString()))
        assertEquals(full, JsonParser.parseString(ManagedProfilePolicy.normalize(full.toString(), full = true)))
        assertEquals(JsonParser.parseString(ManagedProfilePolicy.normalize(raw)),
            JsonParser.parseString(ManagedProfilePolicy.normalize(full.toString())))
    }

    @Test
    fun insecureTlsRejected() {
        assertThrows(IllegalArgumentException::class.java) {
            ManagedProfilePolicy.normalize(source.replace("allowInsecure\":false", "allowInsecure\":true"))
        }
    }

    private fun profile(id: String) = source.replace(
        """"settings":{}""",
        """"settings":{"vnext":[{"users":[{"id":"$id"}]}]}"""
    )
    private val shared = "11111111-1111-4111-8111-111111111111"
    private val personal = "22222222-2222-4222-8222-222222222222"

    @Test
    fun legacyCacheKeepsItsIdentity() {
        assertEquals(shared, ManagedProfilePolicy.identity(ManagedProfilePolicy.installedProfile(profile(shared), null)))
        assertEquals(personal, ManagedProfilePolicy.identity(ManagedProfilePolicy.installedProfile(profile(personal), null)))
    }

    @Test
    fun personalPackageReplacesSharedCacheAndHandlesFreshInstall() {
        for (cached in listOf(profile(shared), null, "broken")) {
            assertEquals(personal, ManagedProfilePolicy.identity(
                ManagedProfilePolicy.installedProfile(cached, profile(personal))
            ))
        }
    }

    @Test
    fun matchingPersonalCacheKeepsRefreshedTransport() {
        val cached = profile(personal).replace("example.invalid", "new.example.invalid")
        assertEquals(ManagedProfilePolicy.normalize(cached),
            ManagedProfilePolicy.installedProfile(cached, profile(personal)))
    }

    @Test
    fun configurationRefreshCannotChangeIdentity() {
        assertEquals(shared, ManagedProfilePolicy.identity(
            ManagedProfilePolicy.preserveIdentity(profile(shared), profile(personal))))
        assertEquals(personal, ManagedProfilePolicy.identity(
            ManagedProfilePolicy.preserveIdentity(profile(personal), profile(shared))))
    }

    @Test
    fun invalidPersonalPackageFailsClosed() {
        assertThrows(IllegalArgumentException::class.java) {
            ManagedProfilePolicy.installedProfile(profile(shared), profile("00000000-0000-0000-0000-000000000000"))
        }
        assertThrows(IllegalArgumentException::class.java) {
            ManagedProfilePolicy.installedProfile(profile(shared), profile("invalid"))
        }
    }
}
