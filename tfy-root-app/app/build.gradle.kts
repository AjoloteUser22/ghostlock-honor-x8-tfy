@file:Suppress("UnstableApiUsage")

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.plugin.compose")
}


// The runtime binaries stay in the parent repo's artifacts/ and data/ trees;
// they are copied into generated assets at build time so the app module does
// not duplicate ~15 MB of binaries in git.
val generatedTfyAssets = layout.buildDirectory.dir("generated/tfyAssets")
val repoRoot = rootProject.layout.projectDirectory.dir("..")
val prepareTfyAssets = tasks.register<Sync>("prepareTfyAssets") {
    description = "Copy TFY runtime binaries from the parent repo into app assets"
    into(generatedTfyAssets)
    from(repoRoot.file("artifacts/ghostlock-select")) {
        into("tfy")
        rename { "ghostlock-select" }
    }
    from(repoRoot.file("data/x_census_hold3")) {
        into("tfy")
        rename { "x_census_hold3" }
    }
    from(repoRoot.file("data/x_census_hold4")) {
        into("tfy")
        rename { "x_census_hold4" }
    }
    from(repoRoot.file("artifacts/kernelsu.ko")) {
        into("tfy")
        rename { "kernelsu.ko" }
    }
    from(repoRoot.file("artifacts/ksud-3.4.0")) {
        into("tfy")
        rename { "ksud" }
    }
    inputs.files(
        repoRoot.file("artifacts/ghostlock-select"),
        repoRoot.file("data/x_census_hold3"),
        repoRoot.file("data/x_census_hold4"),
        repoRoot.file("artifacts/kernelsu.ko"),
        repoRoot.file("artifacts/ksud-3.4.0"),
    )
    outputs.dir(generatedTfyAssets)
}

android {
    namespace = "com.tfyroot.app"
    compileSdk {
        version = release(37) {
            minorApiLevel = 2
        }
    }

    defaultConfig {
        applicationId = "com.tfyroot.app"
        minSdk = 31
        targetSdk = 37
        versionCode = 1
        versionName = "0.1.0"
    }

    buildFeatures {
        compose = true
        aidl = true
        buildConfig = true
    }

    sourceSets {
        named("main") {
            assets.srcDir(layout.buildDirectory.dir("generated/tfyAssets").get().asFile)
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
        }
    }

    packaging {
        jniLibs {
            useLegacyPackaging = true
        }
    }

    lint {
        disable += "ChromeOsAbiSupport"
    }
}

kotlin {
    jvmToolchain(21)
}

dependencies {
    implementation("androidx.activity:activity-compose:1.13.0")
    implementation("androidx.compose.foundation:foundation:1.12.1")
    implementation("androidx.compose.material3:material3:1.5.0")
    implementation("androidx.compose.material:material-icons-extended:1.7.8")
    implementation("dev.rikka.shizuku:api:13.1.5")
    implementation("dev.rikka.shizuku:provider:13.1.5")
    testImplementation("junit:junit:4.13.2")
}

tasks.named("preBuild") {
    dependsOn(prepareTfyAssets)
}
