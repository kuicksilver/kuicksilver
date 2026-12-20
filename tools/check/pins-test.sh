#!/usr/bin/env bash
# Copyright 2026 The Kuicksilver Authors
# SPDX-License-Identifier: Apache-2.0
# Negative controls of tools/check/pins.sh on a scratch repository. Pass: the clean tree (an action by SHA with its
# version comment, a Dockerfile and a script image by digest, the wrapper's checksum, the JDK pin and the numbers written
# for it, pip with --require-hashes, the listed exception). Fail: an action by tag, an image tag with two digests, a
# jvmToolchain, a JavaLanguageVersion, a java-version and an eclipse-temurin tag of another JDK, no JDK pin, a pip
# install without --require-hashes, an exception that installs nothing. Usage: pins-test.sh
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
fails=0
d1=$(printf 'a%.0s' $(seq 64)); d2=$(printf 'b%.0s' $(seq 64)); sha=$(printf 'c%.0s' $(seq 40))
mk() { mkdir -p "$(dirname "$1")"; printf '%s\n' "$2" > "$1"; }
fixture() { # a clean tree in $tmp/r
  rm -rf "$tmp/r"; mkdir -p "$tmp/r"; cd "$tmp/r" || exit 2
  git init -q -b main .
  mk gradle/toolchains.toml $'[jvm]\njdk = "21"'
  mk gradle/wrapper/gradle-wrapper.properties "distributionSha256Sum=$d1"
  mk tools/interop/h3spec.sh $'mac_sha256='"$d1"$'\nlinux_sha256='"$d1"
  mk tools/interop/run-local.sh '"$venv/bin/pip" -q install -r "$runner/requirements.txt"'
  mk tools/ci/matrix.sh "KSL_UBUNTU_IMAGE=\"ubuntu:24.04@sha256:$d1\""
  mk tools/x.Dockerfile "FROM ubuntu:24.04@sha256:$d1"
  mk tools/docs/site.sh '"$py" -m pip install --require-hashes -r tools/docs/requirements.txt'
  mk m/build.gradle.kts $'kotlin { jvmToolchain(21) }\nval l = JavaLanguageVersion.of(21)'
  mk .github/workflows/w.yml "      - uses: actions/setup-java@$sha # v6.0.1
        with: { java-version: '21' }
      - run: docker run eclipse-temurin:21@sha256:$d2 true"
  git add -A
}
case_() { # <name> <0|1> <pattern or -> [setup command...]
  local name=$1 want=$2 pat=$3 out rc; shift 3
  fixture; [ $# -eq 0 ] || "$@"; git add -A 2>/dev/null   # an unreadable file (a case below) stays as staged
  out=$(bash "$here/pins.sh" "$tmp/r" 2>&1); rc=$?; [ "$rc" = 0 ] || rc=1
  if [ "$rc" = "$want" ] && { [ "$pat" = - ] || grep -qE -- "$pat" <<< "$out"; }; then echo "ok   $name"
  else echo "FAIL $name: exit $rc, want $want and '$pat'"; sed 's/^/     | /' <<< "$out" | head -5; fails=$((fails + 1)); fi
}
case_ "a clean tree passes" 0 "pins OK"
case_ "negative: an action by tag" 1 "action not pinned by commit SHA" sed -i.bak "s/@$sha/@v6/" .github/workflows/w.yml
case_ "negative: an image tag with two digests" 1 "ubuntu:24.04 is pinned to 2 digests" \
  sh -c "printf 'FROM ubuntu:24.04@sha256:%s\n' $d2 > tools/y.Dockerfile"
case_ "negative: jvmToolchain of another JDK" 1 "m/build.gradle.kts: JDK 17" sed -i.bak 's/jvmToolchain(21)/jvmToolchain(17)/' m/build.gradle.kts
case_ "negative: JavaLanguageVersion of another JDK" 1 "JDK 25, gradle/toolchains.toml" sed -i.bak 's/of(21)/of(25)/' m/build.gradle.kts
case_ "negative: java-version of another JDK" 1 "w.yml: JDK 17" sed -i.bak "s/java-version: '21'/java-version: '17'/" .github/workflows/w.yml
case_ "negative: an eclipse-temurin tag of another JDK" 1 "w.yml: JDK 17" sed -i.bak 's/eclipse-temurin:21/eclipse-temurin:17/' .github/workflows/w.yml
case_ "negative: no JDK pin" 1 "no \[jvm\] jdk" sh -c 'printf "[android]\n" > gradle/toolchains.toml'
case_ "negative: pip install without --require-hashes" 1 "site.sh: pip install without --require-hashes" \
  sed -i.bak 's/--require-hashes //' tools/docs/site.sh
case_ "negative: an exception that installs nothing" 1 "PIP_UNHASHED names tools/interop/run-local.sh" \
  sh -c 'printf "true\n" > tools/interop/run-local.sh'
case_ "a commented pip install is no install" 0 "pins OK" sh -c 'printf "# pip install x\n" >> tools/docs/site.sh'
case_ "a negative control's fixture is no pin" 0 "pins OK" sh -c "printf 'jvmToolchain(17)\\npip install x\\n' > tools/x-test.sh"
case_ "negative: a Dockerfile's eclipse-temurin of another JDK" 1 "\.clusterfuzzlite/Dockerfile: JDK 17" \
  sh -c "mkdir -p .clusterfuzzlite && printf 'FROM ubuntu:24.04@sha256:$d1\\nCOPY --from=eclipse-temurin:17-jdk@sha256:$d2 /opt/java /opt/jdk\\n' > .clusterfuzzlite/Dockerfile"
case_ "negative: a tag pinned to another digest in .clusterfuzzlite" 1 "eclipse-temurin:21 is pinned to 2 digests" \
  sh -c "mkdir -p .clusterfuzzlite && printf 'FROM ubuntu:24.04@sha256:$d1\\nCOPY --from=eclipse-temurin:21@sha256:$d1 /a /b\\n' > .clusterfuzzlite/Dockerfile"
case_ "negative: pip with a long global option before install" 1 "tools/p.sh: pip install without --require-hashes" \
  sh -c "printf 'pip --isolated install x\\n' > tools/p.sh"
case_ "negative: a pip install in a Dockerfile" 1 "tools/y.Dockerfile: pip install without --require-hashes" \
  sh -c "printf 'FROM ubuntu:24.04@sha256:$d1\\nRUN pip3 install x\\n' > tools/y.Dockerfile"
case_ "--require-hashes on the continued line counts" 0 "pins OK" \
  sh -c "printf 'pip install \\\\\\n  --require-hashes -r r.txt\\n' > tools/p.sh"
case_ "negative: COPY --from= an image by tag" 1 "Dockerfile: image not pinned by digest: --from=eclipse-temurin:21-jdk" \
  sh -c "mkdir -p .clusterfuzzlite && printf 'FROM ubuntu:24.04@sha256:$d1\\nCOPY --from=eclipse-temurin:21-jdk /opt/java /opt/jdk\\n' > .clusterfuzzlite/Dockerfile"
case_ "negative: RUN --mount=from= an image by tag" 1 "y.Dockerfile: image not pinned by digest: --from=busybox:1" \
  sh -c "printf 'FROM ubuntu:24.04@sha256:$d1\\nRUN --mount=type=bind,from=busybox:1,target=/b true\\n' > tools/y.Dockerfile"
case_ "COPY --from= a stage of the file or a stage number is no image" 0 "pins OK" \
  sh -c "printf 'FROM ubuntu:24.04@sha256:$d1 AS build\\nFROM ubuntu:24.04@sha256:$d1\\nCOPY --from=build /a /a\\nCOPY --from=0 /b /b\\n' > tools/y.Dockerfile"
case_ "negative: a Containerfile's base image by tag" 1 "Containerfile: base image not pinned by digest" \
  sh -c "printf 'FROM ubuntu:24.04\\n' > tools/Containerfile"
case_ "negative: an unhashed pip install after && on a continued line" 1 "y.Dockerfile: pip install without --require-hashes: +pip install foo" \
  sh -c "printf 'FROM ubuntu:24.04@sha256:$d1\\nRUN pip install --require-hashes -r a.txt && \\\\\\n    pip install foo\\n' > tools/y.Dockerfile"
case_ "negative: --require-hashes in a comment does not count" 1 "p.sh: pip install without --require-hashes: pip install foo" \
  sh -c "printf 'pip install foo # TODO --require-hashes\\n' > tools/p.sh"
case_ "negative: a global option with its value before install" 1 "p.sh: pip install without --require-hashes" \
  sh -c "printf 'pip --index-url https://pypi.example/simple install foo\\npip --cache-dir /c install bar\\n' > tools/p.sh"
case_ "negative: RUN --mount=from= as the mount's first key" 1 "y.Dockerfile: image not pinned by digest: --from=busybox:1" \
  sh -c "printf 'FROM ubuntu:24.04@sha256:$d1\\nRUN --mount=from=busybox:1,target=/b true\\n' > tools/y.Dockerfile"
case_ "negative: COPY --from= on a continued line" 1 "y.Dockerfile: image not pinned by digest: --from=busybox:1" \
  sh -c "printf 'FROM ubuntu:24.04@sha256:$d1\\nCOPY \\\\\\n  --from=busybox:1 /a /a\\n' > tools/y.Dockerfile"
case_ "negative: ONBUILD COPY --from= an image by tag" 1 "y.Dockerfile: image not pinned by digest: --from=busybox:1" \
  sh -c "printf 'FROM ubuntu:24.04@sha256:$d1\\nONBUILD COPY --from=busybox:1 /a /a\\n' > tools/y.Dockerfile"
case_ "a stage named in another case is no image" 0 "pins OK" \
  sh -c "printf 'FROM ubuntu:24.04@sha256:$d1 AS Build\\nFROM ubuntu:24.04@sha256:$d1\\nCOPY --from=build /a /a\\n' > tools/y.Dockerfile"
case_ "negative: pip3.12 install" 1 "p.sh: pip install without --require-hashes: pip3.12 install foo" \
  sh -c "printf 'pip3.12 install foo\\n' > tools/p.sh"
case_ "negative: pip in a command substitution, the flag outside it" 1 "p.sh: pip install without --require-hashes: pip install foo" \
  sh -c "printf 'x=\$(pip install foo) --require-hashes\\n' > tools/p.sh"
# every scan fails closed: one that does not run to its end fails the run instead of reading as one that found nothing
case_ "negative: an unreadable file makes the pip scan fail" 1 "the pip scan did not run to its end" \
  sh -c "printf 'pip install --require-hashes -r r.txt\\n' > tools/p.sh && git add tools/p.sh && chmod 000 tools/p.sh"
chmod 644 "$tmp/r/tools/p.sh" 2>/dev/null
for name in workflows uses dockerfiles lines from stages fromimages h2spec autobahn digests-raw digests tags jdk pip owner; do
  KSL_PINS_BREAK_SCAN=$name case_ "negative: the $name scan breaks" 1 "the $name scan did not run to its end"
done
cd "$here" || exit 2
[ "$fails" = 0 ] && echo "pins-test: all passed" || { echo "pins-test: $fails failed"; exit 1; }
