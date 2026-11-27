plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.android)
    alias(libs.plugins.kotlin.compose)
}

fun prop(name: String) = (project.findProperty(name) as String?) ?: ""

android {
    namespace = "app.rahyab.android"
    compileSdk = 36

    defaultConfig {
        applicationId = "app.rahyab"
        minSdk = 24
        targetSdk = 36
        // CI passes these from the git tag (see .github/workflows/release.yml).
        versionCode = prop("rahyab.versionCode").toIntOrNull() ?: 1
        versionName = prop("rahyab.versionName").ifEmpty { "0.1.0-dev" }
        // Trusted signing keys / mirrors for signed catalog updates.
        buildConfigField("String", "UPDATE_KEYS", "\"${prop("rahyab.updateKeys")}\"")
        buildConfigField("String", "UPDATE_URLS", "\"${prop("rahyab.updateUrls")}\"")
    }

    androidResources {
        @Suppress("UnstableApiUsage")
        generateLocaleConfig = true
        // Only ship our two UI languages (libraries bring ~90).
        localeFilters += listOf("fa", "en")
    }

    signingConfigs {
        create("release") {
            val ks = prop("rahyab.keystore")
            if (ks.isNotEmpty()) {
                storeFile = file(ks)
                storePassword = prop("rahyab.keystorePassword")
                keyAlias = prop("rahyab.keyAlias")
                keyPassword = prop("rahyab.keyPassword")
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
            signingConfig = when {
                prop("rahyab.keystore").isNotEmpty() -> signingConfigs.getByName("release")
                // Test builds only: installable, but the key changes between CI runs.
                prop("rahyab.debugSignRelease") == "true" -> signingConfigs.getByName("debug")
                else -> null
            }
        }
        debug {
            applicationIdSuffix = ".debug"
        }
    }

    splits {
        abi {
            isEnable = true
            reset()
            include("arm64-v8a", "armeabi-v7a", "x86_64")
            isUniversalApk = true
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions {
        jvmTarget = "17"
    }
    buildFeatures {
        compose = true
        buildConfig = true
    }
    packaging {
        // Compress the Go core inside the APK (12.7 MB -> ~5 MB per ABI). Most users in Iran
        // download APKs directly over mobile data / messengers, so file size beats the
        // small install-time extraction cost. Play (AAB) delivery compresses anyway.
        jniLibs.useLegacyPackaging = true
        // AndroidX libs ship x86 natives but the Go core has no x86 build: an x86 folder
        // without libgojni.so would make the universal APK crash on x86 devices.
        jniLibs.excludes += "lib/x86/**"
        resources.excludes += "/META-INF/{AL2.0,LGPL2.1}"
    }
    lint {
        abortOnError = true
        warningsAsErrors = false
        disable += setOf("GradleDependency", "AndroidGradlePluginVersion", "NewerVersionAvailable")
    }
}

dependencies {
    // Rahyab core built with: make -C .. android && cp ../dist/rahyab.aar app/libs/
    implementation(files("libs/rahyab.aar"))

    implementation(libs.androidx.core.ktx)
    implementation(libs.androidx.appcompat)
    implementation(libs.androidx.activity.compose)
    implementation(libs.androidx.lifecycle.runtime.compose)
    implementation(libs.androidx.lifecycle.viewmodel.compose)
    implementation(libs.androidx.lifecycle.service)
    implementation(libs.androidx.navigation.compose)
    implementation(libs.androidx.datastore.preferences)
    implementation(libs.androidx.splashscreen)
    implementation(libs.kotlinx.coroutines.android)

    implementation(platform(libs.compose.bom))
    implementation(libs.compose.ui)
    implementation(libs.compose.ui.graphics)
    implementation(libs.compose.ui.tooling.preview)
    implementation(libs.compose.material3)
    implementation(libs.compose.material.icons)
    debugImplementation(libs.compose.ui.tooling)
}
