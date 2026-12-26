// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0

// Tests in virtual and in stepped time (not published): test source sets only depend on it. docs/architecture.md.
plugins {
    id("kuicksilver.kmp")
}
kotlin {
    sourceSets {
        commonMain.dependencies {
            api(project(":kuicksilver-tls"))
            api(libs.kotlinx.coroutines.test)
        }
    }
}
