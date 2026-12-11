#!/usr/bin/env bash
# Copyright 2026 The Kuicksilver Authors
# SPDX-License-Identifier: Apache-2.0
# Negative controls of tools/check/test-reads.py, on scratch trees: a test reading a guide its module declares (the file
# or a directory above it) passes, as do a comment naming a guide and a read of tools/fuzz/; a read the module does not
# declare fails (File(dir, path), resolve, Path.of, a top-level UPPER.md, another module's declaration), as do a declared
# path that is gone, a declared module that is not there and a declaration file the pattern no longer reads. The
# repository's own tree passes. Usage: test-reads-test.sh
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
pass=0; fail=0
tree() { # <decl body>: a tree with two modules, docs/guide/a.md and the declaration file
  rm -rf "$tmp/t"; mkdir -p "$tmp/t/build-logic/src/main/kotlin" "$tmp/t/docs/guide" "$tmp/t/kuicksilver-a/src/jvmTest/kotlin" \
    "$tmp/t/kuicksilver-b/src/commonTest/kotlin" "$tmp/t/kuicksilver-a/src/jvmMain/kotlin"
  : > "$tmp/t/docs/guide/a.md"; : > "$tmp/t/README.md"
  printf 'val testReads: Map<String, List<String>> =\n    mapOf(\n%s\n    )\n' "$1" > "$tmp/t/build-logic/src/main/kotlin/TestReads.kt"
}
src() { printf '%s\n' "$2" > "$tmp/t/$1"; }
t() { # <label> <0|1> [pattern]
  local out rc; out=$(python3 -I "$here/test-reads.py" "$tmp/t" 2>&1); rc=$?
  if [ "$rc" = "$2" ] && { [ -z "${3:-}" ] || grep -qE -- "$3" <<< "$out"; }; then pass=$((pass+1)); echo "ok   $1"
  else fail=$((fail+1)); echo "FAIL $1: rc=$rc"; sed 's/^/     | /' <<< "$out"; fi
}
A='        ":kuicksilver-a" to listOf("docs/guide"),'
tree "$A"; src kuicksilver-a/src/jvmTest/kotlin/T.kt '    val g = roots.map { File(it, "docs/guide/a.md") }'
t "a declared directory covers a file under it" 0
tree '        ":kuicksilver-a" to listOf("docs/guide/a.md"),'; src kuicksilver-a/src/jvmTest/kotlin/T.kt '    File(root, "docs/guide/a.md").readText()'
t "a declared file covers itself" 0
tree "$A"; src kuicksilver-a/src/jvmTest/kotlin/T.kt $'    // reads File(it, "docs/other.md") in a comment\n    File(root, "tools/fuzz/campaign.sh")'
t "a comment and a tools/fuzz read are not counted" 0
tree "$A"; src kuicksilver-a/src/jvmMain/kotlin/M.kt '    File(root, "docs/other.md")'
t "main sources are not scanned" 0
tree ""; src kuicksilver-a/src/jvmTest/kotlin/T.kt '    val g = roots.map { File(it, "docs/guide/a.md") }'
t "negative_undeclaredRead" 1 'T.kt:1: reads docs/guide/a.md, which .* does not declare for :kuicksilver-a'
tree "$A"; src kuicksilver-b/src/commonTest/kotlin/T.kt '    root.resolve("docs/guide/a.md")'
t "negative_otherModulesDeclarationDoesNotCount" 1 'reads docs/guide/a.md, which .* for :kuicksilver-b'
tree "$A"; src kuicksilver-a/src/jvmTest/kotlin/T.kt '    Path.of(root, "docs/deployment.md")'
t "negative_readOutsideTheDeclaredDirectory" 1 'reads docs/deployment.md'
tree "$A"; src kuicksilver-a/src/jvmTest/kotlin/T.kt '    File(root, "README.md")'
t "negative_topLevelMarkdownRead" 1 'reads README.md'
tree '        ":kuicksilver-a" to listOf("docs/gone"),'
t "negative_declaredPathGone" 1 'declares docs/gone, which does not exist'
tree '        ":kuicksilver-c" to listOf("docs/guide"),'
t "negative_declaredModuleMissing" 1 ':kuicksilver-c is no module directory'
tree ""; printf 'val testReads = emptyMap<String, List<String>>()\n' > "$tmp/t/build-logic/src/main/kotlin/TestReads.kt"
t "negative_declarationsUnreadable" 1 'no entry read'
out=$(python3 -I "$here/test-reads.py" 2>&1); rc=$?
if [ "$rc" = 0 ]; then pass=$((pass+1)); echo "ok   the repository's tree"; else fail=$((fail+1)); echo "FAIL the repository's tree"; sed 's/^/     | /' <<< "$out"; fi
echo "passed $pass, failed $fail"
[ "$fail" = 0 ]
