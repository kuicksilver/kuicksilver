#!/usr/bin/env bash
# Copyright 2026 The Kuicksilver Authors
# SPDX-License-Identifier: Apache-2.0
# Negative controls of tools/ci/lint-gates.sh. On a scratch repository with a list of stub checks (KSL_LINT_GATES_LIST):
# a failing check fails the run, prints its output and is named in the FAIL list, and the checks after it still run; a
# check that exits 77 (its tool missing) is skipped outside CI and fails under CI=true; --group runs one group; an unknown
# group or option is refused with exit 2; KSL_FUZZ_FORMATS_BASE is the merge base with origin/main when unset, and kept
# when set, also empty. Against this repository: every group of the list is called by the lint job of
# .github/workflows/build.yml and the job calls no other, no script of the list is called by that job other than
# through lint-gates.sh (no inline copy of the list left to drift), local-matrix.sh calls the groups docs, gates and
# negatives and holds no copy of the first two nor the loop of the third, and every script the list names exists.
# Usage: tools/ci/lint-gates-test.sh
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "$here/../.." && pwd)"
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
rc=0
ok() { echo "ok: $1"; }
bad() { echo "FAIL: $1"; [ ! -f "$tmp/out.txt" ] || sed 's/^/  | /' "$tmp/out.txt"; rc=1; }

r="$tmp/repo"
mkdir -p "$r/tools/ci"
cp "$here/lint-gates.sh" "$r/tools/ci/"
git -C "$r" init -q -b main
git -C "$r" config user.email t@t; git -C "$r" config user.name t
git -C "$r" commit -q --allow-empty -m base
git -C "$r" update-ref refs/remotes/origin/main HEAD
base=$(git -C "$r" rev-parse HEAD)
git -C "$r" checkout -qb topic
git -C "$r" commit -q --allow-empty -m topic
cat > "$tmp/list.txt" <<'EOF'
a|first|echo first-ran
a|broken|echo broken-says-why; exit 3
b|later|echo later-ran
b|missing-tool|echo no tool; exit 77
c|base|echo "base=[$KSL_FUZZ_FORMATS_BASE]"
EOF
run() { (cd "$tmp" && env -u CI -u KSL_FUZZ_FORMATS_BASE KSL_LINT_GATES_LIST="$tmp/list.txt" bash "$r/tools/ci/lint-gates.sh" "$@") > "$tmp/out.txt" 2>&1; }
has() { grep -qF -- "$1" "$tmp/out.txt"; }

run; st=$?
[ "$st" = 1 ] && has "lint-gates: FAIL a/broken" && ok "a failing check fails the run and is listed" || bad "a failing check (exit $st)"
has "broken: broken-says-why" && ok "the failed check's output is printed" || bad "the failed check's output"
has "first-ran" && bad "negative: a passing check's output is printed without --verbose" || ok "negative: a passing check's output stays quiet"
grep -Eq '^ok +b +later' "$tmp/out.txt" && ok "the checks after a failure still run" || bad "the checks after a failure"
grep -Eq '^skip +b +missing-tool' "$tmp/out.txt" && ! has "FAIL a/broken b/missing-tool" && ok "a missing tool is skipped outside CI" \
  || bad "a missing tool outside CI"
has "base=[$base]" && bad "negative: --verbose is off, yet the base was printed" || true
run --group b; st=$?
[ "$st" = 0 ] && grep -Eq '^ok +b +later' "$tmp/out.txt" && ! has "first" && ok "--group runs that group only" || bad "--group b (exit $st)"
(cd "$tmp" && CI=true KSL_LINT_GATES_LIST="$tmp/list.txt" bash "$r/tools/ci/lint-gates.sh" --group b) > "$tmp/out.txt" 2>&1; st=$?
[ "$st" = 1 ] && has "lint-gates: FAIL b/missing-tool" && ok "under CI a missing tool fails" || bad "a missing tool under CI (exit $st)"
run --group c --verbose; st=$?
[ "$st" = 0 ] && has "base=[$base]" && ok "unset KSL_FUZZ_FORMATS_BASE: the merge base with origin/main" || bad "the computed base (exit $st)"
(cd "$tmp" && KSL_FUZZ_FORMATS_BASE="" KSL_LINT_GATES_LIST="$tmp/list.txt" bash "$r/tools/ci/lint-gates.sh" --group c --verbose) \
  > "$tmp/out.txt" 2>&1
has "base=[]" && ok "an empty KSL_FUZZ_FORMATS_BASE stays empty (CI: no base)" || bad "an empty base was replaced"
(cd "$tmp" && KSL_FUZZ_FORMATS_BASE=abc KSL_LINT_GATES_LIST="$tmp/list.txt" bash "$r/tools/ci/lint-gates.sh" --group c --verbose) \
  > "$tmp/out.txt" 2>&1
has "base=[abc]" && ok "a given KSL_FUZZ_FORMATS_BASE is kept" || bad "a given base was replaced"
run --group nosuch; st=$?
[ "$st" = 2 ] && has "no group 'nosuch'" && ok "negative: an unknown group is refused" || bad "an unknown group (exit $st)"
run --bogus; st=$?
[ "$st" = 2 ] && ok "negative: an unknown option is refused" || bad "an unknown option (exit $st)"
run --list --group a; st=$?
[ "$st" = 0 ] && has "a broken echo broken-says-why; exit 3" && ! has "later" && ok "--list prints the group's checks, runs none" \
  || bad "--list (exit $st)"
rm -f "$tmp/out.txt"

# this repository: the list against the workflow and the local gate
wf="$root/.github/workflows/build.yml"; lm="$root/tools/ci/local-matrix.sh"
list=$(bash "$here/lint-gates.sh" --list) || { echo "FAIL: lint-gates.sh --list"; exit 1; }
groups=$(awk '{ print $1 }' <<< "$list" | awk '!seen[$0]++' | sort)
code() { sed -e 's/^[[:space:]]*#.*$//' -e 's/[[:space:]]#[[:space:]].*$//' "$1"; }   # without comments
# held in variables: grep -q ending a pipe early would fail its writer under pipefail
# the lint job, and the gradle-deps job for the group that needs Gradle's BouncyCastle (deps): other jobs run some negative
# controls of the list beside their builds (ar-diff-test.sh)
wf_code=$(code "$wf" | awk '/^  [A-Za-z0-9_-]+:[[:space:]]*$/ { injob = ($1 == "lint:" || $1 == "gradle-deps:") } injob'); lm_code=$(code "$lm")
called=$(printf '%s\n' "$wf_code" | grep -F 'tools/ci/lint-gates.sh' | grep -oE -- '--group [a-z0-9-]+' | awk '{ print $2 }' | sort -u)
if [ "$groups" = "$called" ]; then ok "build.yml calls every group of the list, and only those"
else echo "FAIL: groups of lint-gates.sh and those build.yml calls differ:"; diff <(echo "$groups") <(echo "$called") | sed 's/^/  | /'; rc=1; fi
scripts=$(awk '{ $1 = ""; $2 = ""; print }' <<< "$list" | grep -oE 'tools/[A-Za-z0-9_./-]+\.(sh|py)' | sort -u)
inline=""; missing=""
while IFS= read -r s; do
  [ -n "$s" ] || continue
  [ -f "$root/$s" ] || missing="$missing $s"
  [ "$s" = tools/ci/lint-gates.sh ] || ! grep -qF -- "$s" <<< "$wf_code" || inline="$inline $s"
done <<< "$scripts"
[ -z "$inline" ] && ok "the lint job calls no check of the list but through lint-gates.sh" || { echo "FAIL: the lint job of build.yml calls directly:$inline"; rc=1; }
[ -z "$missing" ] && ok "every script the list names exists" || { echo "FAIL: missing:$missing"; rc=1; }
copied=""
while read -r g _ cmd; do
  # a negative control may run elsewhere in the gate on its own (ar-diff-test.sh after the double build)
  case "$g" in docs|gates) ;; *) continue ;; esac
  s=$(grep -oE 'tools/[A-Za-z0-9_./-]+\.(sh|py)' <<< "$cmd" | head -1)
  ! grep -qF -- "$s" <<< "$lm_code" || copied="$copied $s"
done <<< "$list"
grep -qF -- 'tools/check/$t-test.sh' <<< "$lm_code" && copied="$copied tools/check/\$t-test.sh"
grep -qF -- 'tools/migrate/config-0.3-test.sh' <<< "$lm_code" && copied="$copied tools/migrate/config-0.3-test.sh"
[ -z "$copied" ] && ok "local-matrix.sh holds no copy of the docs and gates checks nor the negatives loop" \
  || { echo "FAIL: local-matrix.sh still runs directly:$copied"; rc=1; }
lm_calls=$(grep -F 'tools/ci/lint-gates.sh' <<< "$lm_code")
for g in docs gates negatives; do
  grep -qE -- "--group $g( |\$|')" <<< "$lm_calls" && ok "local-matrix.sh calls the group $g" \
    || { echo "FAIL: local-matrix.sh does not call lint-gates.sh --group $g"; rc=1; }
done
[ "$rc" = 0 ] && echo "lint-gates-test: all passed" || echo "lint-gates-test: FAILED" >&2
exit $rc
