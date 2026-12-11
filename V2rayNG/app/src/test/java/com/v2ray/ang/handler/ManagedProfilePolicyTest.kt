package com.v2ray.ang.handler

import com.google.gson.JsonParser
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test

class ManagedProfilePolicyTest {
    private val source = """{"inbounds":[{"protocol":"socks","listen":"0.0.0.0","port":10808}],"outbounds":[{"tag":"old","protocol":"vless","settings":{},"streamSettings":{"network":"xhttp","security":"tls","tlsSettings":{"serverName":"example.invalid","allowInsecure":false}}},{"protocol":"freedom","tag":"direct"}],"routing":{"rules":[{"outboundTag":"direct","domain":["geosite:cn"]}]},"dns":{"servers":["localhost"]}}"""

    @Test
    fun fullTunnelPolicy() {
        val result = JsonParser.parseString(ManagedProfilePolicy.normalize(source)).asJsonObject
        assertEquals(1, result.getAsJsonArray("outbounds").size())
        assertEquals("proxy", result.getAsJsonArray("outbounds")[0].asJsonObject.get("tag").asString)
        assertEquals("127.0.0.1", result.getAsJsonArray("inbounds")[0].asJsonObject.get("listen").asString)
        val rules = result.getAsJsonObject("routing").getAsJsonArray("rules")
        assertEquals(1, rules.size())
        assertEquals("tcp,udp", rules[0].asJsonObject.get("network").asString)
        assertFalse(result.toString().contains("geosite:"))
        assertFalse(result.toString().contains("localhost"))
        assertFalse(result.toString().contains("+local://"))
        assertTrue(result.getAsJsonObject("dns").getAsJsonArray("servers").all { it.asString.startsWith("https://") })
    }

    @Test
    fun insecureTlsRejected() {
        assertThrows(IllegalArgumentException::class.java) {
            ManagedProfilePolicy.normalize(source.replace("allowInsecure\":false", "allowInsecure\":true"))
        }
    }
}
