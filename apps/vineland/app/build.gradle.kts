import java.util.Properties

plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.compose.compiler)
}

android {
    // The sanctions list the pool publishes, bundled as-is (not copied) so the
    // app and the operator's publisher read the same file.
    sourceSets["main"].assets.directories.add("../../../docs/sanctions")
    namespace = "app.vineland.seeker"
    compileSdk = 37
    ndkVersion = "29.0.14206865"

    defaultConfig {
        // Same id as the first Seeker build, so an update keeps the notes.
        applicationId = "app.vineland.seeker"
        minSdk = 33
        targetSdk = 37
        versionCode = 4
        versionName = "1.0.1"
        // The Seeker is arm64; x86_64 is for the emulator (build-core.sh builds both).
        ndk { abiFilters += listOf("arm64-v8a", "x86_64") }
        // The relayer and CoinGecko price proxy (Plan 7, Task 8): the public
        // devnet relayer; -Pvineland.relayer=http://127.0.0.1:18787 with
        // `adb reverse tcp:18787 tcp:18787` points a build at a local one.
        buildConfigField("String", "RELAYER_URL", "\"" + (project.findProperty("vineland.relayer") ?: "https://187-41-104-93.sslip.io") + "\"")

        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }

    // The release key lives outside the repo: -Pvineland.keystore=<file> names a
    // properties file (storeFile, storePassword, keyAlias, keyPassword).
    // Without it the release build is unsigned.
    val keystore = (project.findProperty("vineland.keystore") as String?)?.let { file(it) }?.takeIf { it.exists() }
    signingConfigs {
        if (keystore != null) create("release") {
            val k = Properties().apply { keystore.inputStream().use { load(it) } }
            storeFile = file(k.getProperty("storeFile"))
            storePassword = k.getProperty("storePassword")
            keyAlias = k.getProperty("keyAlias")
            keyPassword = k.getProperty("keyPassword")
        }
    }
    // The release lint pass needs a lint download this offline build doesn't have.
    lint { checkReleaseBuilds = false }
    buildTypes {
        release {
            // No R8: the release runs the same code as the debug build tested on
            // the Seeker (JNI names and reflection stay as they are).
            isMinifyEnabled = false
            isShrinkResources = false
            if (keystore != null) signingConfig = signingConfigs.getByName("release")
            // -Pvineland.idSuffix=.judge installs the release beside the debug
            // build on the same phone (a fresh install, the debug build's keys kept).
            (project.findProperty("vineland.idSuffix") as String?)?.let { applicationIdSuffix = it }
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    buildFeatures {
        compose = true
        buildConfig = true
    }
}

dependencies {
    implementation(platform(libs.androidx.compose.bom))
    implementation(libs.androidx.activity.compose)
    implementation(libs.androidx.compose.material3)
    implementation(libs.androidx.compose.ui)
    implementation(libs.androidx.compose.ui.graphics)
    implementation(libs.androidx.compose.ui.tooling.preview)
    implementation(libs.androidx.core.ktx)
    implementation(libs.androidx.lifecycle.runtime.compose)
    implementation(libs.androidx.lifecycle.runtime.ktx)
    implementation(libs.androidx.lifecycle.viewmodel.compose)
    implementation(libs.multimult)
    implementation(libs.seeker.connect)
    implementation(libs.seeker.connect.compose)
    testImplementation(libs.junit)
    androidTestImplementation(platform(libs.androidx.compose.bom))
    androidTestImplementation(libs.androidx.compose.ui.test.junit4)
    androidTestImplementation(libs.androidx.espresso.core)
    androidTestImplementation(libs.androidx.junit)
    debugImplementation(libs.androidx.compose.ui.test.manifest)
    debugImplementation(libs.androidx.compose.ui.tooling)
}
