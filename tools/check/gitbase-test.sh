#!/usr/bin/env bash
# Copyright 2026 The Kuicksilver Authors
# SPDX-License-Identifier: Apache-2.0
# Negative controls of tools/check/gitbase.py on a scratch repository: the base is the commit KSL_BASE names, else the
# merge base with origin/main, else with main (a CI checkout without a local main has one; a local main behind
# origin/main does not move it back); an empty KSL_BASE is no base, one that is no commit is refused with its reason;
# --all gives KSL_BASE's commit and both merge bases once each; --scan finds a merge base with main computed by hand in
# a shell script, a workflow and a Python gate, and leaves an ancestry test (--is-ancestor) and a *-test.sh alone.
# Usage: tools/check/gitbase-test.sh
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
rc=0
ok() { echo "ok: $1"; }
bad() { echo "FAIL: $1"; rc=1; }
r="$tmp/repo"; mkdir -p "$r"
g() { git -C "$r" -c user.name=t -c user.email=t@example.invalid -c commit.gpgsign=false "$@"; }
g init -q -b main; echo 1 > "$r/f"; g add -A; g commit -qm one; c1=$(g rev-parse HEAD)
echo 2 >> "$r/f"; g commit -qam two; c2=$(g rev-parse HEAD)
g checkout -qb topic; echo 3 >> "$r/f"; g commit -qam three; c3=$(g rev-parse HEAD)
base() { (cd "$r" && env -u KSL_BASE "$@" python3 -I "$here/gitbase.py" 2> "$tmp/err.txt"); }
all() { (cd "$r" && env -u KSL_BASE "$@" python3 -I "$here/gitbase.py" --all 2>/dev/null | tr '\n' ' ' | sed 's/ $//'); }

[ "$(base)" = "$c2" ] && ok "no origin/main: the merge base with main" || bad "main only: $(base)"
g update-ref refs/remotes/origin/main "$c1"
[ "$(base)" = "$c1" ] && ok "origin/main comes before main (a local main ahead of it does not move the base)" || bad "origin/main first: $(base)"
[ "$(all)" = "$c1 $c2" ] && ok "--all: both merge bases, origin/main's first" || bad "--all: $(all)"
g branch -qD main
[ "$(base)" = "$c1" ] && ok "negative_noLocalMain: a CI checkout (origin/main only) has a base" || bad "no local main: $(base)"
g branch -q main "$c2"
[ "$(base KSL_BASE="$c3")" = "$c3" ] && ok "KSL_BASE comes first" || bad "KSL_BASE: $(base KSL_BASE="$c3")"
[ "$(base KSL_BASE=main)" = "$c2" ] && ok "KSL_BASE may name a ref" || bad "KSL_BASE=main"
[ -z "$(base KSL_BASE=)" ] && grep -q "KSL_BASE is empty" "$tmp/err.txt" && ok "negative: an empty KSL_BASE is no base (CI: none), said so" || bad "empty KSL_BASE"
[ -z "$(base KSL_BASE=0000000000000000000000000000000000000000)" ] && grep -q "is no commit here" "$tmp/err.txt" \
  && ok "negative: a KSL_BASE that is no commit here is no base, said so" || bad "KSL_BASE no commit"
[ "$(all KSL_BASE="$c1")" = "$c1 $c2" ] && [ "$(all KSL_BASE="$c3")" = "$c3 $c1 $c2" ] && [ "$(all KSL_BASE=)" = "$c1 $c2" ] \
  && ok "--all: KSL_BASE's commit and both merge bases, each once" || bad "--all with KSL_BASE: $(all KSL_BASE="$c1") / $(all KSL_BASE="$c3")"
g update-ref -d refs/remotes/origin/main; g branch -qD main
[ -z "$(base)" ] && grep -q "no merge base" "$tmp/err.txt" && ok "negative: no main and no origin/main: no base, said so" || bad "no base"
(cd "$r" && python3 -I "$here/gitbase.py" --bogus > /dev/null 2>&1); [ $? = 2 ] && ok "negative: an unknown option is a usage error" || bad "usage"

# the gate
s="$tmp/scan"; mkdir -p "$s/tools/ci" "$s/tools/check" "$s/.github/workflows"; git -C "$s" init -q -b main
scan() { python3 -I "$here/gitbase.py" --scan "$s" > "$tmp/scan.txt" 2>&1; }
put() { printf '%s\n' "$2" > "$s/$1"; git -C "$s" add -A; }
put tools/ci/ok.sh 'git merge-base --is-ancestor "$c" HEAD; git merge-base "$ref" HEAD'
put tools/check/ok.py 'subprocess.run(["git", "merge-base", "--is-ancestor", sha, "origin/main"])'
put tools/ci/x-test.sh 'git merge-base HEAD main'
scan && ok "--scan: an ancestry test, a merge base with a given ref and a test script pass" || { bad "clean scan"; cat "$tmp/scan.txt"; }
for c in 'tools/ci/a.sh|base=$(git merge-base HEAD main)' 'tools/ci/b.sh|b=$(git merge-base origin/main HEAD 2>/dev/null)' \
  '.github/workflows/w.yml|          base=$(git merge-base HEAD origin/main 2>/dev/null || true)' \
  'tools/check/c.py|    base = git("merge-base", "HEAD", "main").stdout.strip()'; do
  f=${c%%|*}; put "$f" "${c#*|}"
  if ! scan && grep -q "^$f:1 | base |" "$tmp/scan.txt"; then ok "negative_scanBaseCopy: $f"; else bad "scan missed $f"; cat "$tmp/scan.txt"; fi
  git -C "$s" rm -qf "$f"
done
python3 -I "$here/gitbase.py" --scan > "$tmp/scan.txt" 2>&1 && ok "--scan: this repository computes the base in gitbase.py only" \
  || { bad "this repository"; cat "$tmp/scan.txt"; }

[ "$rc" = 0 ] && echo "gitbase-test: all passed" || echo "gitbase-test: FAILED" >&2
exit $rc
