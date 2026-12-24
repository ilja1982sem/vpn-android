package com.v2ray.ang.handler

import android.content.Context
import android.util.Log
import java.net.URL
import javax.net.ssl.HttpsURLConnection
import com.google.gson.JsonParser
import com.v2ray.ang.AppConfig
import com.v2ray.ang.BuildConfig
import com.v2ray.ang.util.LogUtil
import com.google.gson.JsonObject
import com.google.gson.JsonArray

/** A single managed profile. The deployment asset is supplied outside Git. */
object ManagedBootstrap {
    private const val ASSET = "managed-profile.json"
    private const val INDIVIDUAL_MARKER = "rouge-individual-v1.txt"
    private const val UPDATE_ASSET = "managed-update-url.txt"
    private const val FULL_MODE = "rouge_full_mode"
    private const val DARK_THEME = "rouge_dark_theme"

    fun fullMode(): Boolean = MmkvManager.decodeSettingsBool(FULL_MODE, false)
    fun setFullMode(full: Boolean): Boolean = MmkvManager.encodeSettings(FULL_MODE, full)
    fun darkTheme(): Boolean? = MmkvManager.decodeSettingsString(DARK_THEME)?.toBooleanStrictOrNull()
    fun setDarkTheme(dark: Boolean): Boolean = MmkvManager.encodeSettings(DARK_THEME, dark.toString())

    private const val LAST_CHECK = "managed_last_check"
    private const val CHECK_INTERVAL = 6 * 60 * 60 * 1000L

    fun isIndividual(context: Context): Boolean =
        requireNotNull(context.assets.list("")).contains(INDIVIDUAL_MARKER)

    private fun individualProfile(context: Context): String? {
        if (!isIndividual(context)) return null
        require(context.assets.open(INDIVIDUAL_MARKER).bufferedReader().use { it.readText().trim() } == "1")
        val raw = context.assets.open(ASSET).bufferedReader().use { it.readText() }
        ManagedProfilePolicy.identity(raw)
        return raw
    }

    // Boot, shortcuts and other entry points must not use a stale shared cache after
    // a personal APK replaces a legacy APK. Opening the app completes the migration.
    fun permitsProfile(context: Context, raw: String?): Boolean = try {
        val packaged = individualProfile(context)
        packaged == null || (raw != null && ManagedProfilePolicy.identity(raw) == ManagedProfilePolicy.identity(packaged))
    } catch (e: Exception) {
        // Parser exceptions may contain credentials; log the type, not their message.
        LogUtil.w("ManagedVPN", "PERSONAL_PROFILE_CHECK_FAILED: ${e.javaClass.simpleName}")
        false
    }

    private fun refresh(context: Context, guid: String) {
        val now = System.currentTimeMillis()
        if (now - MmkvManager.decodeSettingsLong(LAST_CHECK, 0L) in 0 until CHECK_INTERVAL) return
        MmkvManager.encodeSettings(LAST_CHECK, now)
        try {
            val url = URL(context.assets.open(UPDATE_ASSET).bufferedReader().use { it.readText().trim() })
            require(url.protocol == "https" && url.userInfo == null)
            val connection = url.openConnection() as HttpsURLConnection
            try {
                connection.instanceFollowRedirects = false
                connection.connectTimeout = 4000
                connection.readTimeout = 4000
                require(connection.responseCode == 200)
                val bytes = connection.inputStream.use { input ->
                    val out = java.io.ByteArrayOutputStream()
                    val buffer = ByteArray(8192)
                    while (true) {
                        val count = input.read(buffer)
                        if (count < 0) break
                        require(out.size() + count <= 524288)
                        out.write(buffer, 0, count)
                    }
                    out.toByteArray()
                }
                require(bytes.size <= 524288)
                // Retain the installed identity even if a common refresh template contains another UUID.
                val old = MmkvManager.decodeServerRaw(guid) ?: return
                val normalized = ManagedProfilePolicy.preserveIdentity(old, bytes.toString(Charsets.UTF_8))
                if (old != normalized) {
                    MmkvManager.encodeSettings("managed_previous_profile", old)
                    MmkvManager.encodeServerRaw(guid, normalized)
                    Log.i("ManagedVPN", "CONFIG_UPDATED")
                }
            } finally { connection.disconnect() }
        } catch (_: Exception) {
            Log.w("ManagedVPN", "CONFIG_REFRESH_FAILED_CACHE_RETAINED")
        }
    }

    fun ensureProfile(context: Context): Boolean {
        return try {
            MmkvManager.encodeSettings(AppConfig.PREF_MODE, AppConfig.VPN)
            MmkvManager.encodeSettings(AppConfig.PREF_VPN_BYPASS_LAN, "2")
            // The current Rabisu node has IPv4-only egress. Do not advertise IPv6 on the managed TUN.
            MmkvManager.encodeSettings(AppConfig.PREF_IPV6_ENABLED, false)
            MmkvManager.encodeSettings(AppConfig.PREF_PER_APP_PROXY, false)
            MmkvManager.encodeSettings(AppConfig.PREF_PROXY_SHARING, false)
            MmkvManager.encodeSettings(AppConfig.PREF_APPEND_HTTP_PROXY, false)
            MmkvManager.encodeSettings(AppConfig.PREF_VPN_DNS, ManagedProfilePolicy.VPN_DNS)
            val individual = individualProfile(context)
            // Test-only configuration, writable via ADB run-as on a debuggable APK.
            // Never accepted by a release build.
            if (BuildConfig.DEBUG && individual == null) {
                val testFile = java.io.File(context.filesDir, "astro-pilot.json")
                if (testFile.isFile) {
                    require(testFile.length() <= 524288)
                    val input = JsonParser.parseString(testFile.readText()).asJsonObject
                    val normalized = JsonParser.parseString(
                        ManagedProfilePolicy.normalize(input.get("profile").toString())
                    ).asJsonObject
                    val astro = input.getAsJsonObject("astro")
                    val host = astro.get("host").asString
                    val port = astro.get("port").asInt
                    require(host.matches(Regex("[A-Za-z0-9.-]+")) && port in 1..65535)
                    val outbounds = normalized.getAsJsonArray("outbounds")
                    val stream = outbounds[0].asJsonObject.getAsJsonObject("streamSettings")
                    val sockopt = stream.getAsJsonObject("sockopt") ?: JsonObject().also { stream.add("sockopt", it) }
                    sockopt.addProperty("dialerProxy", "astro-test")
                    val server = JsonObject().apply {
                        addProperty("address", host)
                        addProperty("port", port)
                        if (astro.has("user")) {
                            add("users", JsonArray().apply { add(JsonObject().apply {
                                addProperty("user", astro.get("user").asString)
                                addProperty("pass", astro.get("password").asString)
                            }) })
                        }
                    }
                    // In a remote test the Russian network is represented by SOCKS5, not the runner IP.
                    val testDirect = JsonObject().apply {
                        addProperty("tag", "direct")
                        addProperty("protocol", "socks")
                        add("settings", JsonObject().apply {
                            add("servers", JsonArray().apply { add(server.deepCopy()) })
                        })
                    }
                    outbounds.set(1, testDirect)
                    outbounds.add(JsonObject().apply {
                        addProperty("tag", "astro-test")
                        addProperty("protocol", "socks")
                        add("settings", JsonObject().apply {
                            add("servers", JsonArray().apply { add(server) })
                        })
                    })
                    val result = AngConfigManager.importBatchConfig(normalized.toString(), "", false)
                    require(result.first == 1)
                    val guid = MmkvManager.decodeServerList("").single()
                    MmkvManager.setSelectServer(guid)
                    Log.i("ManagedVPN", "ASTRO_TEST_PROFILE_READY")
                    return true
                }
            }
            val existing = MmkvManager.getSelectServer()
            if (!existing.isNullOrBlank() && !MmkvManager.decodeServerRaw(existing).isNullOrBlank()) {
                // Migrate cached full-tunnel profiles even when the update service is unavailable.
                val old = MmkvManager.decodeServerRaw(existing) ?: return false
                val normalized = ManagedProfilePolicy.installedProfile(old, individual)
                if (old != normalized) MmkvManager.encodeServerRaw(existing, normalized)
                if (individual != null && !permitsProfile(context, MmkvManager.decodeServerRaw(existing))) return false
                refresh(context, existing)
                return true
            }
            val raw = individual ?: context.assets.open(ASSET).bufferedReader().use { it.readText() }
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
            if (individual != null && !permitsProfile(context, MmkvManager.decodeServerRaw(guid))) return false
            MmkvManager.encodeSettings(LAST_CHECK, System.currentTimeMillis())
            Log.i("ManagedVPN", "CONFIG_BOOTSTRAP_OK")
            true
        } catch (_: Exception) {
            Log.w("ManagedVPN", "CONFIG_BOOTSTRAP_FAILED")
            false
        }
    }
}
