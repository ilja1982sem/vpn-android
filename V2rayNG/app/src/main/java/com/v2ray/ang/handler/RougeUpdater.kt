package com.v2ray.ang.handler

import android.content.Context
import android.content.Intent
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.provider.Settings
import androidx.core.content.FileProvider
import com.google.gson.JsonParser
import java.io.File
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.net.URL
import java.security.MessageDigest
import java.util.zip.ZipFile
import javax.net.ssl.HttpsURLConnection

/** Private release channel; network requests use the app's existing VPN-excluded UID. */
object RougeUpdater {
    private const val ASSET = "rouge-release-url.txt"
    private const val PERSONAL_ASSET = "rouge-personal-update-url.txt"
    private const val PROFILE_ASSET = "assets/managed-profile.json"
    private const val PERSONAL_MARKER = "assets/rouge-individual-v1.txt"
    private const val LIMIT = 80L * 1024 * 1024
    private const val PERSONAL_LIMIT = 160L * 1024 * 1024
    data class Release(val code: Long, val name: String, val size: Long, val sha256: String)

    fun parseManifest(raw: String, personal: Boolean = false): Release {
        val o = JsonParser.parseString(raw).asJsonObject
        val code = o.get("versionCode").asLong
        val name = o.get("versionName").asString
        val size = o.get("size").asLong
        val hash = o.get("sha256").asString
        require(code in 1..2_100_000_000L && name.matches(Regex("[0-9A-Za-z._-]{1,40}")))
        require(size in 1..(if (personal) PERSONAL_LIMIT else LIMIT) && hash.matches(Regex("[a-f0-9]{64}")))
        return Release(code, name, size, hash)
    }

    internal fun validateManifestUrl(raw: String, personal: Boolean): URL {
        val url = URL(raw)
        require(url.protocol == "https" && url.userInfo == null && url.query == null &&
            url.ref == null && url.path.endsWith("/latest.json"))
        if (personal) require(url.host == "5.10.223.24" && url.port == 8443 &&
            url.path.matches(Regex("/install/update/[1-9][0-9]{0,17}/[a-f0-9]{64}/latest\\.json")))
        return url
    }

    private fun manifestUrl(context: Context, personal: Boolean): URL {
        val asset = if (personal) PERSONAL_ASSET else ASSET
        return validateManifestUrl(context.assets.open(asset).bufferedReader().use { it.readText().trim() }, personal)
    }

    internal fun updateFilename(code: Long, personal: Boolean): String {
        require(code in 1..2_100_000_000L)
        return "Rouge-VPN-" + code + if (personal) "-universal.apk" else "-arm64.apk"
    }

    private fun checkIncomingIdentity(context: Context, file: File, personal: Boolean) {
        ZipFile(file).use { zip ->
            val marker = zip.getEntry(PERSONAL_MARKER)
            if (!personal) {
                require(marker == null)
                return
            }
            require(marker != null && marker.size in 1L..8L)
            fun readAsset(name: String, limit: Int): String {
                val entry = requireNotNull(zip.getEntry(name))
                require(entry.size in 1L..limit.toLong())
                return zip.getInputStream(entry).use { input ->
                    val out = java.io.ByteArrayOutputStream()
                    val buffer = ByteArray(4096)
                    while (true) {
                        val count = input.read(buffer)
                        if (count < 0) break
                        require(out.size() + count <= limit)
                        out.write(buffer, 0, count)
                    }
                    out.toString(Charsets.UTF_8.name())
                }
            }
            require(readAsset(PERSONAL_MARKER, 8).trim() == "1")
            require(ManagedBootstrap.permitsProfile(context, readAsset(PROFILE_ASSET, 524288)))
            require(readAsset("assets/" + PERSONAL_ASSET, 1024).trim() == manifestUrl(context, true).toString())
            require(zip.getEntry("assets/" + ASSET) == null)
        }
    }

    private fun connect(url: URL): HttpsURLConnection =
        (url.openConnection() as HttpsURLConnection).apply {
            instanceFollowRedirects = false
            connectTimeout = 7000
            readTimeout = 12000
            useCaches = false
        }

    @Suppress("DEPRECATION")
    private fun code(info: PackageInfo): Long =
        if (Build.VERSION.SDK_INT >= 28) info.longVersionCode else info.versionCode.toLong()

    @Suppress("DEPRECATION")
    private fun signatures(info: PackageInfo): Set<String> {
        val signers = if (Build.VERSION.SDK_INT >= 28)
            info.signingInfo?.apkContentsSigners else info.signatures
        return requireNotNull(signers).map { digest(it.toByteArray()) }.toSet().also { require(it.isNotEmpty()) }
    }

    private fun digest(bytes: ByteArray): String = hex(MessageDigest.getInstance("SHA-256").digest(bytes))
    private fun hex(bytes: ByteArray): String = bytes.joinToString("") { "%02x".format(it.toInt() and 255) }

    @Suppress("DEPRECATION")
    private fun flags(): Int =
        if (Build.VERSION.SDK_INT >= 28) PackageManager.GET_SIGNING_CERTIFICATES else PackageManager.GET_SIGNATURES

    @Suppress("DEPRECATION")
    fun check(context: Context): Release? {
        val personal = ManagedBootstrap.isIndividual(context)
        // Older pilot APKs without a personal update asset remain usable.
        if (personal && requireNotNull(context.assets.list("")).none { it == PERSONAL_ASSET }) return null
        val conn = connect(manifestUrl(context, personal))
        try {
            if (conn.responseCode == 404) return null
            require(conn.responseCode == 200)
            val bytes = conn.inputStream.use { input ->
                val out = java.io.ByteArrayOutputStream()
                val buffer = ByteArray(4096)
                while (true) {
                    val n = input.read(buffer)
                    if (n < 0) break
                    require(out.size() + n <= 16384)
                    out.write(buffer, 0, n)
                }
                out.toByteArray()
            }
            val release = parseManifest(bytes.toString(Charsets.UTF_8), personal)
            return release.takeIf { it.code > code(context.packageManager.getPackageInfo(context.packageName, 0)) }
        } finally { conn.disconnect() }
    }

    @Suppress("DEPRECATION")
    fun download(context: Context, release: Release, progress: (Int) -> Unit): File {
        val personal = ManagedBootstrap.isIndividual(context)
        require(release.size in 1..(if (personal) PERSONAL_LIMIT else LIMIT))
        val url = URL(manifestUrl(context, personal), updateFilename(release.code, personal))
        val dir = File(context.cacheDir, "rouge-updates").apply { mkdirs() }
        val tmp = File(dir, "pending.apk")
        val target = File(dir, "Rouge-VPN.apk")
        tmp.delete()
        val conn = connect(url)
        try {
            require(conn.responseCode == 200)
            val md = MessageDigest.getInstance("SHA-256")
            var count = 0L
            conn.inputStream.use { input ->
                tmp.outputStream().use { output ->
                    val buffer = ByteArray(65536)
                    while (true) {
                        val n = input.read(buffer)
                        if (n < 0) break
                        count += n
                        require(count <= release.size)
                        md.update(buffer, 0, n)
                        output.write(buffer, 0, n)
                        progress((count * 100 / release.size).toInt())
                    }
                }
            }
            require(count == release.size && hex(md.digest()) == release.sha256)
            val pm = context.packageManager
            val installed = pm.getPackageInfo(context.packageName, flags())
            val incoming = requireNotNull(pm.getPackageArchiveInfo(tmp.absolutePath, flags()))
            require(incoming.packageName == context.packageName && code(incoming) == release.code &&
                code(incoming) > code(installed) && signatures(incoming) == signatures(installed))
            checkIncomingIdentity(context, tmp, personal)
            target.delete()
            require(tmp.renameTo(target))
            return target
        } finally {
            conn.disconnect()
            tmp.delete()
        }
    }

    fun canInstall(context: Context): Boolean =
        Build.VERSION.SDK_INT < 26 || context.packageManager.canRequestPackageInstalls()

    fun requestInstallPermission(context: Context) {
        if (Build.VERSION.SDK_INT >= 26) context.startActivity(
            Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES, Uri.parse("package:" + context.packageName))
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        )
    }

    suspend fun install(context: Context, file: File) {
        withContext(Dispatchers.IO) { checkIncomingIdentity(context, file, ManagedBootstrap.isIndividual(context)) }
        require(canInstall(context))
        val uri = FileProvider.getUriForFile(context, context.packageName + ".cache", file)
        context.startActivity(Intent(Intent.ACTION_VIEW).setDataAndType(uri, "application/vnd.android.package-archive")
            .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_ACTIVITY_NEW_TASK))
    }
}
