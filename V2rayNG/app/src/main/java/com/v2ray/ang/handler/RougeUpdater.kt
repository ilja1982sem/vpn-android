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
import javax.net.ssl.HttpsURLConnection

/** Private release channel; network requests use the app's existing VPN-excluded UID. */
object RougeUpdater {
    private const val ASSET = "rouge-release-url.txt"
    private const val LIMIT = 80L * 1024 * 1024
    data class Release(val code: Long, val name: String, val size: Long, val sha256: String)

    fun parseManifest(raw: String): Release {
        val o = JsonParser.parseString(raw).asJsonObject
        val code = o.get("versionCode").asLong
        val name = o.get("versionName").asString
        val size = o.get("size").asLong
        val hash = o.get("sha256").asString
        require(code > 0 && name.matches(Regex("[0-9A-Za-z._-]{1,40}")))
        require(size in 1..LIMIT && hash.matches(Regex("[a-f0-9]{64}")))
        return Release(code, name, size, hash)
    }

    private fun manifestUrl(context: Context): URL {
        val url = URL(context.assets.open(ASSET).bufferedReader().use { it.readText().trim() })
        require(url.protocol == "https" && url.userInfo == null && url.query == null &&
            url.ref == null && url.path.endsWith("/latest.json"))
        return url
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
        // A shared-channel APK does not contain this recipient's identity.
        if (ManagedBootstrap.isIndividual(context)) return null
        val conn = connect(manifestUrl(context))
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
            val release = parseManifest(bytes.toString(Charsets.UTF_8))
            return release.takeIf { it.code > code(context.packageManager.getPackageInfo(context.packageName, 0)) }
        } finally { conn.disconnect() }
    }

    @Suppress("DEPRECATION")
    fun download(context: Context, release: Release, progress: (Int) -> Unit): File {
        require(!ManagedBootstrap.isIndividual(context)) { "Use your personal download link" }
        val url = URL(manifestUrl(context), "Rouge-VPN-" + release.code + "-arm64.apk")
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
        require(withContext(Dispatchers.IO) { !ManagedBootstrap.isIndividual(context) })
        require(canInstall(context))
        val uri = FileProvider.getUriForFile(context, context.packageName + ".cache", file)
        context.startActivity(Intent(Intent.ACTION_VIEW).setDataAndType(uri, "application/vnd.android.package-archive")
            .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_ACTIVITY_NEW_TASK))
    }
}
