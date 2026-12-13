package com.v2ray.ang.handler

import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test

class RougeUpdaterTest {
    private val hash = "a".repeat(64)
    private fun manifest(code: Long = 4000758L, size: Long = 100L, sha: String = hash) =
        """{"versionCode":$code,"versionName":"2.3.18","size":$size,"sha256":"$sha"}"""

    @Test fun validManifest() {
        val release = RougeUpdater.parseManifest(manifest())
        assertEquals(4000758L, release.code)
        assertEquals("2.3.18", release.name)
        assertEquals(100L, release.size)
        assertEquals(hash, release.sha256)
    }

    @Test fun rejectInvalidManifest() {
        assertThrows(IllegalArgumentException::class.java) { RougeUpdater.parseManifest(manifest(code = 0)) }
        assertThrows(IllegalArgumentException::class.java) { RougeUpdater.parseManifest(manifest(size = 0)) }
        assertThrows(IllegalArgumentException::class.java) { RougeUpdater.parseManifest(manifest(size = 100000000)) }
        assertThrows(IllegalArgumentException::class.java) { RougeUpdater.parseManifest(manifest(sha = "invalid")) }
    }
}
