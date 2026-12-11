plugins { alias(libs.plugins.android.application) }
android {
    namespace = "net.mariweb.vpnprobe"
    compileSdk = 37
    defaultConfig {
        applicationId = "net.mariweb.vpnprobe"
        minSdk = 24
        targetSdk = 35
        versionCode = 1
        versionName = "1.0"
    }
}
