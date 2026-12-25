package com.v2ray.ang.handler

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Test

class RougePersonalUpdateTest {
    private val personal = "https://5.10.223.24:8443/install/update/7/" + "a".repeat(64) + "/latest.json"

    @Test
    fun personalChannelIsSeparateAndBoundToTheService() {
        assertEquals(personal, RougeUpdater.validateManifestUrl(personal, true).toString())
        for (invalid in listOf(
            personal.replace("5.10.223.24", "example.com"), personal.replace(":8443", ""),
            personal.replace("/install/update/7/", "/rouge/"), personal + "?redirect=yes",
            personal.replace("https:", "http:")
        )) {
            assertThrows(IllegalArgumentException::class.java) {
                RougeUpdater.validateManifestUrl(invalid, true)
            }
        }
        assertEquals("Rouge-VPN-4000758-universal.apk", RougeUpdater.updateFilename(4000758, true))
        assertEquals("Rouge-VPN-4000758-arm64.apk", RougeUpdater.updateFilename(4000758, false))
    }

    @Test
    fun universalLimitDoesNotRelaxLegacyBounds() {
        val raw = """{"versionCode":4000758,"versionName":"2.3.18","size":100000000,"sha256":"${"a".repeat(64)}"}"""
        assertEquals(100000000L, RougeUpdater.parseManifest(raw, true).size)
        assertThrows(IllegalArgumentException::class.java) { RougeUpdater.parseManifest(raw) }
    }
}
