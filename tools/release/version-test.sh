#!/usr/bin/env bash
# Copyright 2026 The Kuicksilver Authors
# SPDX-License-Identifier: Apache-2.0
# Negative controls of tools/release/version.py, the one version grammar and version source: each form takes its
# versions and refuses the others, through `check`, through `ere` with bash =~ and grep -E, and through the module (the
# three agree on every vector); version_key orders SNAPSHOT < alphaN < betaN < rcN < final, N numerically; `default`
# reads build-logic's kuicksilver.version default of the tree or of a commit and refuses none, two or a non-SNAPSHOT
# one; `scan` finds a planted copy of each kind (grammar, X.Y.Z pattern, hand-written default, getOrElse reader) and
# a stale exemption, and leaves comments, tests and build-logic's fallbacks alone. Against this repository: every
# former checker refuses a leading zero and a dotted prerelease, and the site, history and release modules take the
# grammar from version.py.
# Usage: tools/release/version-test.sh
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "$here/../.." && pwd)"
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
v=(python3 -I "$here/version.py")
rc=0
ok() { echo "ok: $1"; }
bad() { echo "FAIL: $1"; rc=1; }

# ------------------------------------------------------------------------------------------------ the grammar per form
# <version> <the forms that take it, space-separated; - for none>
vectors=(
  "0.3.0|final release any" "1.0.0|final release any" "10.20.30|final release any" "0.0.0|final release any"
  "0.3.0-alpha1|prerelease release any" "0.3.0-beta2|prerelease release any" "0.3.0-rc1|prerelease release any"
  "0.3.0-rc10|prerelease release any" "0.3.0-SNAPSHOT|snapshot any" "10.0.0-SNAPSHOT|snapshot any"
  "01.3.0|-" "0.03.0|-" "0.3.00|-" "0.3.0-rc0|-" "0.3.0-rc01|-" "0.3.0-rc.1|-" "0.3.0-RC1|-" "0.3.0-rc|-"
  "0.3.0-preview1|-" "0.3.0-snapshot|-" "0.3|-" "0.3.0.1|-" "v0.3.0|-" " 0.3.0|-" "0.3.0 |-" "0.3.0-|-" "|-"
  "0.3.0-SNAPSHOT-rc1|-" "0.3.0-rc1-SNAPSHOT|-" "0.3.0
0.4.0|-" $'0.3.0\n|-' "٠.3.0|-"
)
forms=(final prerelease release snapshot any)
disagree=""
for f in "${forms[@]}"; do
  ere=$("${v[@]}" ere "$f") || { bad "ere $f"; continue; }
  for e in "${vectors[@]}"; do
    ver=${e%%|*}; want=${e#*|}
    case " $want " in *" $f "*) exp=0 ;; *) exp=1 ;; esac
    "${v[@]}" check "$f" "$ver" 2>/dev/null; c=$?
    if [[ "$ver" =~ $ere ]]; then b=0; else b=1; fi
    if printf '%s' "$ver" | grep -qxE "$ere" && [ "$(printf '%s' "$ver" | wc -l | tr -d ' ')" = 0 ]; then g=0; else g=1; fi
    m=$(python3 -I -c 'import importlib.util,sys; sys.dont_write_bytecode=True
s=importlib.util.spec_from_file_location("v",sys.argv[1]); v=importlib.util.module_from_spec(s); s.loader.exec_module(v)
print(0 if v.ok(sys.argv[3],sys.argv[2]) else 1)' "$here/version.py" "$f" "$ver")
    [ "$c$b$g$m" = "$exp$exp$exp$exp" ] || disagree="$disagree [$f '$ver': want $exp, check $c, bash $b, grep $g, module $m]"
  done
done
[ -z "$disagree" ] && ok "negative_versionForms: every form takes its versions and refuses the rest (check, bash =~, grep -E and the module agree)" \
  || bad "forms:$disagree"
"${v[@]}" check release 0.3.0 0.3.1-rc1 2>/dev/null && ! "${v[@]}" check release 0.3.0 01.3.1 2>/dev/null \
  && ok "check takes several versions and fails on any bad one" || bad "check with several versions"
"${v[@]}" check nosuch 0.3.0 2>/dev/null; [ $? = 2 ] && { "${v[@]}" ere 2>/dev/null; [ $? = 2 ]; } \
  && ok "negative: an unknown form or a missing argument is a usage error (2)" || bad "usage errors"

# ------------------------------------------------------------------------------------------------ the order
order=$(python3 -I -c 'import importlib.util,sys; sys.dont_write_bytecode=True
s=importlib.util.spec_from_file_location("v",sys.argv[1]); v=importlib.util.module_from_spec(s); s.loader.exec_module(v)
vs=["0.10.0","0.4.0","0.4.0-rc10","0.4.1-SNAPSHOT","0.4.0-SNAPSHOT","0.4.0-alpha1","0.4.0-rc9","0.4.0-beta1","0.9.0","1.0.0-alpha2","1.0.0-alpha10"]
print(" ".join(sorted(vs, key=v.version_key)))' "$here/version.py")
[ "$order" = "0.4.0-SNAPSHOT 0.4.0-alpha1 0.4.0-beta1 0.4.0-rc9 0.4.0-rc10 0.4.0 0.4.1-SNAPSHOT 0.9.0 0.10.0 1.0.0-alpha2 1.0.0-alpha10" ] \
  && ok "version_key: SNAPSHOT < alphaN < betaN < rcN < final, N and each component numerically" || bad "order: $order"

# ------------------------------------------------------------------------------------------------ the default version
t="$tmp/tree"; mkdir -p "$t/tools/release" "$t/build-logic/src/main/kotlin"; cp "$here/version.py" "$t/tools/release/"
kmp="$t/build-logic/src/main/kotlin/kuicksilver.kmp.gradle.kts"
git -C "$t" init -q -b main; git -C "$t" config user.email t@t; git -C "$t" config user.name t; git -C "$t" config commit.gpgsign false
printf 'plugins { }\nversion = providers.gradleProperty("kuicksilver.version").getOrElse("0.7.0-SNAPSHOT")\n' > "$kmp"
git -C "$t" add -A; git -C "$t" commit -q -m one
printf 'version = providers.gradleProperty("kuicksilver.version").getOrElse("0.8.0-SNAPSHOT")\n' > "$kmp"
tv=(python3 -I "$t/tools/release/version.py")
[ "$("${tv[@]}" default)" = 0.8.0-SNAPSHOT ] && [ "$("${tv[@]}" base)" = 0.8.0 ] && [ "$(cd "$t" && "${tv[@]}" default HEAD)" = 0.7.0-SNAPSHOT ] \
  && ok "default: the working tree's, or the commit's (git show), whatever the current directory" || bad "default of tree and commit"
printf 'version = "0.8.0"\n' > "$kmp"; ! "${tv[@]}" default 2>/dev/null && ok "negative_defaultUnreadable: no getOrElse default is refused" || bad "no default"
printf 'version = providers.gradleProperty("kuicksilver.version").getOrElse("0.8.0")\n' > "$kmp"
! "${tv[@]}" default 2>/dev/null && ok "negative_defaultNotSnapshot: a default that is not X.Y.Z-SNAPSHOT is refused" || bad "non-SNAPSHOT default"
printf 'version = providers.gradleProperty("kuicksilver.version").getOrElse("0.8.0-SNAPSHOT")\nversion = providers.gradleProperty("kuicksilver.version").getOrElse("0.9.0-SNAPSHOT")\n' > "$kmp"
! "${tv[@]}" default 2>/dev/null && ok "negative_defaultTwice: two defaults are refused, not one picked" || bad "two defaults"
! (cd "$t" && "${tv[@]}" default no-such-commit 2>/dev/null) && ok "negative: a commit that does not exist is refused" || bad "missing commit"
[ "$("${v[@]}" default)" = "$(cd "$root" && bash tools/docs/version-at.sh HEAD)" ] || [ -n "$(git -C "$root" status --porcelain -- build-logic)" ] \
  && ok "version-at.sh is version.py default at a commit" || bad "version-at.sh and version.py default differ"

# ------------------------------------------------------------------------------------------------ the copies (scan)
s="$tmp/scan"; mkdir -p "$s/tools/release" "$s/tools/ci" "$s/tools/interop" "$s/.github/workflows" "$s/build-logic/src/main/kotlin"
cp "$here/version.py" "$s/tools/release/"
git -C "$s" init -q -b main
clean() {
  printf 'x=$(grep -lE "[0-9]+\\.[0-9]+\\.[0-9]+-SNAPSHOT" f)\ny=$(git grep -l "getOrElse(" f)\n' > "$s/tools/release/local-release.sh"
  printf 'tv=$(grep -oE "[0-9]+\\.[0-9]+\\.[0-9]+")\n' | tee "$s/tools/ci/interop-host.sh" > "$s/tools/interop/run-local.sh"
  printf '# e.g. 0.3.0-SNAPSHOT in a comment\nrun: python3 -I tools/release/version.py check release "$V"\n' > "$s/.github/workflows/w.yml"
  printf 'version = providers.gradleProperty("kuicksilver.version").getOrElse("0.3.0-SNAPSHOT")\n' > "$s/build-logic/src/main/kotlin/kuicksilver.kmp.gradle.kts"
  printf 'v=0.3.0-SNAPSHOT; [[ $v =~ ^[0-9]+\\.[0-9]+\\.[0-9]+(-(alpha|beta|rc)[1-9][0-9]*)?$ ]]\n' > "$s/tools/ci/fixture-test.sh"
  rm -f "$s/tools/ci/planted.sh"; git -C "$s" add -A
}
scan() { "${v[@]}" scan "$s" > "$tmp/scan.txt" 2>&1; }
clean; scan && grep -q '^version: 0 finding' "$tmp/scan.txt" \
  && ok "scan: a clean tree passes (comments, *-test.sh, build-logic's fallback and the exempted finders left alone)" \
  || { bad "scan of a clean tree"; sed 's/^/  | /' "$tmp/scan.txt"; }
plant() { # <name> <rule> <line>
  clean; printf '%s\n' "$3" > "$s/tools/ci/planted.sh"; git -C "$s" add -A
  if ! scan && grep -q "^tools/ci/planted.sh:1 | $2 |" "$tmp/scan.txt"; then ok "$1"; else bad "$1"; sed 's/^/  | /' "$tmp/scan.txt"; fi
}
plant "negative_scanGrammarCopy: a copy of the prerelease grammar" grammar '[[ $v =~ -(alpha|beta|rc)[1-9] ]]'
plant "negative_scanGrammarCopy: a copy of the number grammar" grammar 're = "^(0|[1-9][0-9]*)$"'
plant "negative_scanVersionPattern: a hand-written X.Y.Z pattern (bash)" pattern '[[ $v =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]'
plant "negative_scanVersionPattern: a hand-written X.Y.Z pattern (Python)" pattern 'V = re.compile(r"^\d+\.\d+\.\d+$")'
plant "negative_scanHardCodedDefault: the default version written by hand" default 'bash tools/docs/site.sh 0.3.0-SNAPSHOT build/site'
plant "negative_scanDefaultReader: a hand-written getOrElse reader" reader "v=\$(sed -n 's/.*getOrElse(\"\\(.*\\)\")/\\1/p' f.kts)"
clean; printf 'y=1\n' > "$s/tools/interop/run-local.sh"; git -C "$s" add -A
! scan && grep -q '^tools/interop/run-local.sh | pattern | stale exemption' "$tmp/scan.txt" \
  && ok "negative_scanStaleExemption: an exemption that no longer matches is a finding" || { bad "stale exemption"; sed 's/^/  | /' "$tmp/scan.txt"; }
clean; git -C "$s" rm -q --cached tools/ci/interop-host.sh; rm "$s/tools/ci/interop-host.sh"
! scan && grep -q '^tools/ci/interop-host.sh | pattern | exemption for a file that does not exist' "$tmp/scan.txt" \
  && ok "negative_scanMissingExemptedFile: an exemption for a file that is gone is a finding" || { bad "missing exempted file"; sed 's/^/  | /' "$tmp/scan.txt"; }

# ------------------------------------------------------------------------------------------------ this repository
"${v[@]}" scan > "$tmp/scan.txt" 2>&1 && ok "scan: this repository holds no copy" || { bad "scan of this repository"; sed 's/^/  | /' "$tmp/scan.txt"; }
cd "$root" || exit 2
refused=""
for bad_v in 0.03.0 0.3.0-rc.1; do
  (bash tools/docs/site.sh "$bad_v" "$tmp/site" > /dev/null 2>&1); [ $? = 2 ] || refused="$refused site.sh:$bad_v"
  (bash tools/release/xcframework.sh "$bad_v" > /dev/null 2>&1); [ $? = 2 ] || refused="$refused xcframework.sh:$bad_v"
  (bash tools/release/swift-package-check.sh files "$bad_v" > /dev/null 2>&1); [ $? = 2 ] || refused="$refused swift-package-check.sh:$bad_v"
  (bash tools/verify/verify-release.sh "$bad_v" > /dev/null 2>&1); [ $? = 2 ] || refused="$refused verify-release.sh:$bad_v"
  (python3 -I tools/release/github-repository.py pack --version "$bad_v" --m2 "$tmp/none" --out-dir "$tmp/none" --time 0 > /dev/null 2>&1) \
    && refused="$refused github-repository.py:$bad_v"
done
[ -z "$refused" ] && ok "negative_formerCheckersRefuse: site.sh, xcframework.sh, swift-package-check.sh, verify-release.sh and github-repository.py refuse 0.03.0 and 0.3.0-rc.1" \
  || bad "a former checker took a bad version:$refused"
same=$(python3 -I -c 'import importlib.util,sys; sys.dont_write_bytecode=True
def load(n, p):
    s=importlib.util.spec_from_file_location(n,p); m=importlib.util.module_from_spec(s); s.loader.exec_module(m); return m
site=load("s","tools/docs/site.py"); hist=load("h","tools/docs/history.py"); gh=load("g","tools/release/github-repository.py")
v=sys.modules["ksl_version"]
print(site.VERSION is v.VERSION and hist.VERSION is v.VERSION and gh.PRERELEASE is v.PRERELEASE and site.version_key is v.version_key
      and hist.version_key is v.version_key and hist.VERSIONED is v.IN_FILE_NAME)' 2>&1)
[ "$same" = True ] && ok "site.py, history.py and github-repository.py take the grammar and the order from version.py" || bad "modules: $same"
[ -z "$(find "$root/tools" -name '__pycache__' -newer "$tmp" 2>/dev/null)" ] && ok "loading version.py writes no bytecode into the tree" || bad "a __pycache__ appeared"

[ "$rc" = 0 ] && echo "version-test: all passed" || echo "version-test: FAILED" >&2
exit $rc
