// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0

import org.gradle.api.Project

/**
 * The JDK every build compiles and tests with: `jdk` of `[jvm]` in gradle/toolchains.toml, the one place it is written
 * (the CI setup action reads it too; tools/check/pins.sh fails on a copy that differs).
 */
fun Project.pinnedJdk(): Int {
    val toml = providers.fileContents(rootProject.layout.projectDirectory.file("gradle/toolchains.toml")).asText.get()
    val v = Regex("^jdk = \"([0-9]+)\"", RegexOption.MULTILINE).find(toml)?.groupValues?.get(1)
    return v?.toInt() ?: error("gradle/toolchains.toml: no [jvm] jdk = \"<major>\"")
}
