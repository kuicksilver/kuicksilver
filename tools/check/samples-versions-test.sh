#!/usr/bin/env bash
# Copyright 2026 The Kuicksilver Authors
# SPDX-License-Identifier: Apache-2.0
# Negative controls of tools/check/samples-versions.py on a fixture tree (a repository catalog, a settings floor, a
# sample with its own catalog): the tree as written passes; a shared version that drifted, a library of the
# repository's catalog at another version, a floor the sample's catalog holds at another version, a literal version in
# a sample script, a mirror whose repository floor moved, a sample that reads the repository's catalog, a sample without
# a catalog and a stale allow line each fail; --write copies the shared versions over and the tree then passes. The
# forms a literal hides in fail too: a version in a `val`, a named `version = "..."`, a catalog plugin with an inline
# version or under a renamed key (by its id: org.jetbrains.kotlin.* against kotlin); a version in a comment, the
# kuicksilver.version default, a raw string's quotes and an allowlisted bare literal pass; a version-looking value in a
# sample's gradle.properties fails unless allowlisted by its property.
# Usage: tools/check/samples-versions-test.sh   (exit 1 when a control behaves wrongly)
set -uo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
fails=0
fixture() { # <name>: a tree where the sample agrees with the repository
  local t="$tmp/$1"
  mkdir -p "$t/gradle" "$t/tools/check" "$t/samples/s/gradle" "$t/samples/s/app"
  printf '[versions]\nkotlin = "2.0.0"\nktor = "3.0.0"\n\n[libraries]\nktor-core = { module = "io.ktor:ktor-core", version.ref = "ktor" }\n' > "$t/gradle/libs.versions.toml"
  printf 'val floors = listOf("io.x:floor:1.5")\n' > "$t/settings.gradle.kts"
  printf '[versions]\nkotlin = "2.0.0"\nktor = "3.0.0"\nfloor = "1.5"\nown = "9.9"\n\n[libraries]\nktor-core = { module = "io.ktor:ktor-core", version.ref = "ktor" }\nfloor = { module = "io.x:floor", version.ref = "floor" }\nown = { module = "io.own:own", version.ref = "own" }\n' > "$t/samples/s/gradle/libs.versions.toml"
  printf 'rootProject.name = "s"\nval floors = listOf("io.x:floor:1.5")\n' > "$t/samples/s/settings.gradle.kts"
  printf 'dependencies {\n    implementation(libs.ktor.core)\n    implementation("io.kuicksilver:kuicksilver-bom:$kuicksilver")\n    implementation("androidx.y:y:1.0")\n}\n' > "$t/samples/s/app/build.gradle.kts"
  printf 'samples/s/app/build.gradle.kts | androidx.y:y | the sample'"'"'s own\nsamples/s/settings.gradle.kts | io.x:floor | mirror of settings.gradle.kts\n' > "$t/tools/check/samples-versions.allow"
  echo "$t"
}
expect() { # <0|1> <label> <root> [--write] [pattern]
  python3 -I "$here/samples-versions.py" ${4:-} "$3" > "$tmp/out.txt" 2>&1; local got=$?
  if [ "$got" != "$1" ] || { [ -n "${5:-}" ] && ! grep -qF -- "$5" "$tmp/out.txt"; }; then
    echo "FAIL: $2 (exit $got, expected $1${5:+ and '$5'})"; sed 's/^/  | /' "$tmp/out.txt"; fails=1
  else echo "ok: $2"; fi
}
expect 0 "a sample that agrees with the repository" "$(fixture same)"
t="$(fixture drift)"; sed -i.bak 's/^ktor = "3.0.0"/ktor = "3.1.0"/' "$t/gradle/libs.versions.toml"
expect 1 "negative: a shared version the repository moved" "$t" "" 'versions | samples/s/gradle/libs.versions.toml: ktor is "3.0.0"'
expect 0 "--write copies it over" "$t" --write
if grep -q '^ktor = "3.1.0"' "$t/samples/s/gradle/libs.versions.toml"; then echo "ok: the sample's catalog has it"; else echo "FAIL: not written"; fails=1; fi
t="$(fixture inline)"; sed -i.bak 's/^ktor-core = .*/ktor-core = { module = "io.ktor:ktor-core", version = "2.0.0" }/' "$t/samples/s/gradle/libs.versions.toml"
expect 1 "negative: a library of the repository's catalog at another version" "$t" "" "library | samples/s/gradle/libs.versions.toml: ktor-core (io.ktor:ktor-core) is 2.0.0"
t="$(fixture floor)"; sed -i.bak 's/^floor = "1.5"/floor = "1.4"/' "$t/samples/s/gradle/libs.versions.toml"
expect 1 "negative: a floor the sample's catalog holds at another version" "$t" "" "settings.gradle.kts pins io.x:floor:1.5"
t="$(fixture literal)"; printf 'dependencies {\n    implementation("io.z:z:2.1")\n    implementation("androidx.y:y:1.0")\n}\n' > "$t/samples/s/app/build.gradle.kts"
expect 1 "negative: a literal version in a sample script" "$t" "" "literal | samples/s/app/build.gradle.kts:2: io.z:z:2.1"
t="$(fixture plugin)"; printf 'plugins { id("org.x.p") version "1.0" }\ndependencies { implementation("androidx.y:y:1.0") }\n' > "$t/samples/s/app/build.gradle.kts"
expect 1 "negative: a plugin version written in a sample script" "$t" "" "literal | samples/s/app/build.gradle.kts:1: org.x.p:1.0"
t="$(fixture mirror)"; printf 'val floors = listOf("io.x:floor:1.6")\n' > "$t/settings.gradle.kts"
expect 1 "negative: a mirrored floor the repository moved" "$t" "" "io.x:floor:1.5, but settings.gradle.kts pins 1.6"
t="$(fixture outside)"; printf 'dependencyResolutionManagement { versionCatalogs { create("r") { from(files("../../gradle/libs.versions.toml")) } } }\nval floors = listOf("io.x:floor:1.5")\n' > "$t/samples/s/settings.gradle.kts"
expect 1 "negative: a sample that reads the repository's catalog" "$t" "" "outside | samples/s/settings.gradle.kts"
t="$(fixture nocatalog)"; rm "$t/samples/s/gradle/libs.versions.toml"
expect 1 "negative: a sample without a catalog of its own" "$t" "" "outside | samples/s: no catalog of its own"
t="$(fixture stale)"; printf 'samples/s/app/build.gradle.kts | io.gone:gone | was here\n' >> "$t/tools/check/samples-versions.allow"
expect 1 "negative: an allow line that matches nothing" "$t" "" "stale | tools/check/samples-versions.allow:3"
t="$(fixture val)"; printf 'val zVersion = "3.6.0"\ndependencies {\n    implementation("io.z:z:$zVersion")\n    implementation("androidx.y:y:1.0")\n}\n' > "$t/samples/s/app/build.gradle.kts"
expect 1 "negative: a version in a val, interpolated into a coordinate" "$t" "" 'literal | samples/s/app/build.gradle.kts:1: "3.6.0"'
t="$(fixture named)"; printf 'dependencies {\n    implementation(group = "io.z", name = "z", version = "3.6.0")\n    implementation("androidx.y:y:1.0")\n}\n' > "$t/samples/s/app/build.gradle.kts"
expect 1 "negative: a named version argument" "$t" "" 'literal | samples/s/app/build.gradle.kts:2: "3.6.0"'
t="$(fixture namedref)"; printf 'val v = providers.gradleProperty("z").get()\ndependencies {\n    implementation(group = "io.z", name = "z", version = "$v")\n    implementation("androidx.y:y:1.0")\n}\n' > "$t/samples/s/app/build.gradle.kts"
expect 1 "negative: a named version argument that is no literal still fails" "$t" "" 'literal | samples/s/app/build.gradle.kts:3: "$v"'
t="$(fixture comment)"; printf '// was implementation("io.z:z:2.1"), version = "2.1"\n/* "3.6.0" */\nval k = providers.gradleProperty("kuicksilver.version").getOrElse("0.3.0-SNAPSHOT")\ndependencies { implementation("androidx.y:y:1.0") }\n' > "$t/samples/s/app/build.gradle.kts"
expect 0 "a version in a comment and the kuicksilver.version default pass" "$t"
t="$(fixture bare)"; printf 'val host = "127.0.0.1"\ndependencies { implementation("androidx.y:y:1.0") }\n' > "$t/samples/s/app/build.gradle.kts"
expect 1 "negative: a version-looking literal not in the allowlist" "$t" "" 'literal | samples/s/app/build.gradle.kts:1: "127.0.0.1"'
printf 'samples/s/app/build.gradle.kts | "127.0.0.1" | an address\n' >> "$t/tools/check/samples-versions.allow"
expect 0 "an allowlisted bare literal passes" "$t"
t="$(fixture plugininline)"; printf '\n[plugins]\nkotlin-jvm = { id = "org.jetbrains.kotlin.jvm", version = "1.9.0" }\n' >> "$t/samples/s/gradle/libs.versions.toml"
expect 1 "negative: a catalog plugin with an inline version" "$t" "" 'plugin | samples/s/gradle/libs.versions.toml: kotlin-jvm (org.jetbrains.kotlin.jvm) is 1.9.0, the repository'"'"'s gradle/libs.versions.toml has kotlin = "2.0.0"'
t="$(fixture pluginkey)"; sed -i.bak 's/^own = "9.9"/own = "9.9"\nkt = "1.9.0"/' "$t/samples/s/gradle/libs.versions.toml"
printf '\n[plugins]\nkotlin-jvm = { id = "org.jetbrains.kotlin.jvm", version.ref = "kt" }\n' >> "$t/samples/s/gradle/libs.versions.toml"
expect 1 "negative: a catalog plugin under a renamed version key" "$t" "" 'versions | samples/s/gradle/libs.versions.toml: kt is "1.9.0"'
expect 0 "--write sets the renamed key" "$t" --write
t="$(fixture pluginok)"; printf '\n[plugins]\nkotlin-jvm = { id = "org.jetbrains.kotlin.jvm", version.ref = "kotlin" }\nother = { id = "org.other.p", version = "5.0" }\n' >> "$t/samples/s/gradle/libs.versions.toml"
expect 0 "a catalog plugin on the repository's key, and one the repository does not have, pass" "$t"
t="$(fixture raw)"; printf 'val s = """ // "1.2.3" is in the string """\nval u = """\n// no comment\n"""\ndependencies { implementation("androidx.y:y:1.0") }\n' > "$t/samples/s/app/build.gradle.kts"
expect 1 "negative: a version inside a raw string is still a literal" "$t" "" 'literal | samples/s/app/build.gradle.kts:1: "1.2.3"'
t="$(fixture props)"; printf 'org.gradle.jvmargs=-Xmx2g\n# zVersion=1.0.0\nzVersion=3.6.0\n' > "$t/samples/s/gradle.properties"
expect 1 "negative: a version in a sample's gradle.properties" "$t" "" 'literal | samples/s/gradle.properties:3: zVersion=3.6.0'
printf 'samples/s/gradle.properties | zVersion | the sample'"'"'s own\n' >> "$t/tools/check/samples-versions.allow"
expect 0 "an allowlisted gradle.properties value passes" "$t"
exit $fails
