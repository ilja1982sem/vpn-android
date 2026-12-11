package com.v2ray.ang.handler

import android.content.Context
import com.google.gson.JsonParser
import com.v2ray.ang.AppConfig

/** A single managed profile. The deployment asset is supplied outside Git. */
object ManagedBootstrap {
    private const val ASSET = "managed-profile.json"

    fun ensureProfile(context: Context): Boolean {
        return try {
            MmkvManager.encodeSettings(AppConfig.PREF_MODE, AppConfig.VPN)
            MmkvManager.encodeSettings(AppConfig.PREF_VPN_BYPASS_LAN, "2")
            MmkvManager.encodeSettings(AppConfig.PREF_IPV6_ENABLED, true)
            MmkvManager.encodeSettings(AppConfig.PREF_PER_APP_PROXY, false)
            MmkvManager.encodeSettings(AppConfig.PREF_PROXY_SHARING, false)
            MmkvManager.encodeSettings(AppConfig.PREF_APPEND_HTTP_PROXY, false)
            MmkvManager.encodeSettings(AppConfig.PREF_VPN_DNS, ManagedProfilePolicy.VPN_DNS)
            val existing = MmkvManager.getSelectServer()
            if (!existing.isNullOrBlank() && !MmkvManager.decodeServerRaw(existing).isNullOrBlank()) {
                return true
            }
            val raw = context.assets.open(ASSET).bufferedReader().use { it.readText() }
            val parsed = JsonParser.parseString(raw)
            val profile = if (parsed.isJsonArray && parsed.asJsonArray.size() == 1) {
                parsed.asJsonArray[0]
            } else parsed
            if (!profile.isJsonObject) return false
            val obj = profile.asJsonObject
            if (!obj.has("inbounds") || !obj.has("outbounds") || !obj.has("routing")) return false
            val normalized = ManagedProfilePolicy.normalize(obj.toString())
            val result = AngConfigManager.importBatchConfig(normalized, "", false)
            if (result.first != 1) return false
            val guid = MmkvManager.decodeServerList("").singleOrNull() ?: return false
            MmkvManager.setSelectServer(guid)
            true
        } catch (_: Exception) {
            false
        }
    }
}
