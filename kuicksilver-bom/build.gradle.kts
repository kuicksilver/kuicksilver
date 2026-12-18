// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0

// The bill of materials: `implementation(platform("io.kuicksilver:kuicksilver-bom:<version>"))` pins every Kuicksilver module to one version.
plugins {
    `java-platform`
    id("com.vanniktech.maven.publish")
}
group = "io.kuicksilver"
version = providers.gradleProperty("kuicksilver.version").getOrElse("0.3.0-SNAPSHOT")

val bomModules = listOf("native", "tls", "ktor-network", "quic", "http3", "http2", "ktor-client", "ktor-server").map { "kuicksilver-$it" }
dependencies {
    constraints {
        for (m in bomModules) api(project(":$m"))
    }
}
// Every platform publication of each module too (-jvm, -android, -iosarm64, ...), as ktor-bom and kotlinx-coroutines-bom
// do: a Maven consumer depends on kuicksilver-<m>-jvm directly (the root POM's artifact is the metadata jar), and Maven
// has no Gradle module metadata, so without these constraints an import of the BOM leaves that version unmanaged. The
// list is read from the modules' Maven publications (whatever targets each one declares), lazily, once every project is
// evaluated; the root publication is the project constraint above. tools/check/bom-coverage.py checks the published POM.
val platformArtifacts = provider {
    bomModules.flatMap { m ->
        project(":$m").extensions.getByType<PublishingExtension>().publications.withType<MavenPublication>()
            .filter { it.name != "kotlinMultiplatform" }.map { it.groupId to it.artifactId }
    }.sortedBy { it.second }
}
configurations.named("api") {
    dependencyConstraints.addAllLater(platformArtifacts.map { l ->
        l.map { (g, a) -> project.dependencies.constraints.create("$g:$a:${project.version}") }
    })
}
// its CycloneDX SBOM lists every constrained artifact, root and platform, as the POM does (SbomWiring.kt; attached to the
// GitHub release with the others)
registerCyclonedxSbom("Bill of materials for the Kuicksilver modules", platformConstraints = bomModules).configure {
    platformConstraints.set(platformArtifacts.map { l -> bomModules + l.map { it.second } })
}

mavenPublishing {
    publishToMavenCentral(automaticRelease = false)
    if (providers.gradleProperty("kuicksilver.sign").orNull != "false" && (providers.gradleProperty("signingInMemoryKey").isPresent || providers.gradleProperty("signing.keyId").isPresent)) signAllPublications()
    configure(com.vanniktech.maven.publish.JavaPlatform())
    coordinates("io.kuicksilver", project.name, project.version.toString())
    pom {
        name.set(project.name)
        description.set("Bill of materials for the Kuicksilver modules (QUIC, HTTP/3 and TLS 1.3 over OpenSSL 4.1 for Kotlin Multiplatform)")
        inceptionYear.set("2026")
        url.set("https://github.com/kuicksilver/kuicksilver")
        licenses { license { name.set("Apache-2.0"); url.set("https://www.apache.org/licenses/LICENSE-2.0.txt"); distribution.set("repo") } }
        developers { developer { id.set("kuicksilver"); name.set("The Kuicksilver Authors"); email.set("hello@kuicksilver.io"); url.set("https://kuicksilver.io") } }
        scm { url.set("https://github.com/kuicksilver/kuicksilver"); connection.set("scm:git:https://github.com/kuicksilver/kuicksilver.git"); developerConnection.set("scm:git:ssh://git@github.com/kuicksilver/kuicksilver.git") }
        issueManagement { system.set("GitHub"); url.set("https://github.com/kuicksilver/kuicksilver/issues") }
    }
}
