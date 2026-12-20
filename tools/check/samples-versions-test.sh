#!/usr/bin/env bash
# Copyright 2026 The Kuicksilver Authors
# SPDX-License-Identifier: Apache-2.0
# Negative controls of tools/check/samples-versions.py on a fixture tree (a repository catalog, a settings floor, a
# sample with its own catalog): the tree as written passes; a shared version that drifted, a library of the
# repository's catalog at another version, a floor the sample's catalog holds at another version, a literal version in
# a sample script, a mirror whose repository floor moved, a sample that reads the repository's catalog, a sample without
# a catalog and a stale allow line each fail; --write copies the shared versions over and the tree then passes.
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
exit $fails
