#!/usr/bin/env bash
# Copyright 2026 The Kuicksilver Authors
# SPDX-License-Identifier: Apache-2.0
# Negative controls of tools/check/tracked-files.py on a scratch repository. Pass: text files, the home directories of
# the placeholder accounts (someone, builder), a fixture's home directory under $tmp, binary fuzz inputs under
# tools/fuzz/corpus/ and tools/fuzz/ksl/seeds/, an untracked .pyc. Fail, each named: a tracked .pyc, a file under
# __pycache__/, a .DS_Store, a binary file elsewhere under tools/, the macOS, Linux and Windows home directory of a
# real-looking account (also inside a binary file), and a configured private name (KSL_PRIVACY_NAMES).
# Usage: tracked-files-test.sh
set -uo pipefail
export PYTHONDONTWRITEBYTECODE=1
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
r="$tmp/repo"; rc=0
mkdir -p "$r/tools/check" "$r/tools/fuzz/corpus/t" "$r/tools/fuzz/ksl/seeds" "$r/docs"
git -C "$r" init -q
who="ali""ce"   # a real-looking account, spelled so that this file names none
printf 'see /Users/someone/src and /home/builder/w, made in "$tmp/home/x/"\n' > "$r/docs/ok.md"
printf '\x00\x01/Users/someone/\x02' > "$r/tools/fuzz/corpus/t/abc"
printf '\x00\x01\x02' > "$r/tools/fuzz/ksl/seeds/s1"
printf 'x' > "$r/tools/check/untracked.pyc"
git -C "$r" add docs tools/fuzz
expect() { # <0|1> <what> <pattern>
  KSL_PRIVACY_NAMES=Zorblaxian python3 -I "$here/tracked-files.py" "$r" > "$tmp/out.txt" 2>&1; local got=$?
  if [ "$got" = "$1" ] && grep -qF -- "$3" "$tmp/out.txt"; then echo "ok: $( [ "$1" = 1 ] && echo 'negative: ')$2"
  else echo "FAIL: $2 (exit $got, want $1 and '$3')"; sed 's/^/  | /' "$tmp/out.txt"; rc=1; fi
}
case_() { # <0|1> <what> <pattern> <path> <printf content>
  mkdir -p "$(dirname "$r/$4")"; printf "$5" > "$r/$4"; git -C "$r" add -f -- "$4"
  expect "$1" "$2" "$3"
  git -C "$r" rm -q --cached -- "$4"; rm "$r/$4"
}
expect 0 "placeholders, fixtures, binary fuzz inputs and untracked caches pass" "0 finding(s)"
case_ 1 "a tracked .pyc" "tools/check/__x.pyc | cache |" "tools/check/__x.pyc" 'x'
case_ 1 "a file under __pycache__/" "tools/check/__pycache__/k.cpython-313.pyc | cache |" "tools/check/__pycache__/k.cpython-313.pyc" 'x'
case_ 1 "a .DS_Store" "docs/.DS_Store | cache |" "docs/.DS_Store" 'x'
case_ 1 "a binary file under tools/" "tools/check/blob.bin | binary |" "tools/check/blob.bin" '\x00\x01\x02'
case_ 1 "a /Users/<name>/ path" "docs/a.md:2 | home path |" "docs/a.md" "one\\nlog in /Users/${who}/src/x\\n"
case_ 1 "a home path inside a binary fuzz input" "tools/fuzz/corpus/t/def:1 | home path |" "tools/fuzz/corpus/t/def" "\\x00/Users/${who}/x"
case_ 1 "a /home/<name>/ path" "docs/b.md:1 | home path |" "docs/b.md" "cd /home/${who}/w\\n"
case_ 1 "a C:\\Users\\<name>\\ path" "docs/c.md:1 | home path |" "docs/c.md" "from C:\\\\Users\\\\${who}\\\\src\\n"
case_ 1 "a configured private name" "docs/d.md:2 | local name |" "docs/d.md" 'a\nby zorblaxian\n'
case_ 1 "negative: a configured name inside a longer word (configured names match anywhere)" "docs/e.md:1 | local name |" "docs/e.md" 'Zorblaxians2\n'
[ "$rc" = 0 ] && echo "tracked-files-test: all passed" || echo "tracked-files-test: FAILED" >&2
exit $rc
