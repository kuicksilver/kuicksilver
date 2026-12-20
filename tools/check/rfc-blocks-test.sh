#!/usr/bin/env bash
# Copyright 2026 The Kuicksilver Authors
# SPDX-License-Identifier: Apache-2.0
# Negative controls of tools/check/rfc-blocks.py on a scratch repository: a migrated note whose blocks, code paths, tests,
# Status line and generated views agree passes; each planted break fails with its kind: an unknown key, keys out of
# order, a value YAML would read otherwise, a block without its anchor, a level or status outside the set, a done
# requirement with an open item, an n-a one without a reason, a code file that is not tracked, a symbol the file does not
# have (a C macro is one: # is a comment only in shell, Python and TOML), a test that does not exist, a test class two modules declare named without its package, a test the prose names that no block lists, a Status line its blocks contradict, a
# Recorded status of ✅ alone on a partial section, a section of a migrated note without a block, a stale JSON, a hand-kept row of a migrated note and a missing region.
# Usage: rfc-blocks-test.sh
# shellcheck disable=SC2016   # the Markdown written below has backticks, not command substitutions
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
r="$tmp/repo"; rc=0
k="kuicksilver-x/src/commonTest/kotlin/x"; m="kuicksilver-x/src/commonMain/kotlin/x"
mkdir -p "$r/tools/check" "$r/tools/docs" "$r/tools/release" "$r/docs/spec/rfc" "$r/$k" "$r/$m"
cp "$here/rfc-blocks.py" "$here/rfc-tests.py" "$here/kotlin_scan.py" "$r/tools/check/"
cp "$here/../docs/rfc_blocks.py" "$r/tools/docs/"; cp "$here/../release/version.py" "$r/tools/release/"
git -C "$r" init -q
printf 'package x\n\nclass ATest {\n    @Test fun alpha() {}\n    @Test fun negative_beta() {}\n}\n' > "$r/$k/ATest.kt"
printf 'package x\n\n/** Codec: see encode, which a later release adds. */\nclass Codec {\n    fun decode() { val n = "x".length }\n}\n' > "$r/$m/Codec.kt"
printf '#define KSL_ABI_VERSION 3\n/* KSL_GONE: a later release */\nstatic const char *n = "KSL_NAME";\n' > "$r/$m/ksl.h"
cat > "$r/$m/Shapes.kt" <<'KT'
package x

class Outer(val size: Int) {
    companion object {
        fun create(): Outer = Outer(1)
        const val LIMIT = 3
    }
    inner class Part { fun go() {} }
    fun run() { val local = 1 }
}

class Inner { fun leave() {} }

enum class Color { RED, GREEN }

enum class Level(val n: Int) { LOW(1), HIGH(2) { override fun toString() = "h" }; fun f() {} }

enum class Mode {
    FAST,
    SLOW;
}

fun Outer.Companion.make(): Outer = create()
val Outer.twice: Int get() = size * 2
KT
block() { # <status> <since> <code> <test> <open> [extra key line]
  printf '<a id="r-one"></a>\n```yaml rfc-req\nclause: §1.2\nlevel: MUST\nreq: The decoder refuses a frame it cannot read.\n'
  printf 'status: %s\n%ssince: %s\ncode:\n  - %s\ntests:\n  - %s\nopen: %s\n```\n' "$1" "${6:-}" "$2" "$3" "$4" "$5"
}
note() { # <status mark> <block text> [prose tests line]
  { printf '# RFC 1 — Test\n\n## <a id="s1"></a>§1 — one\n\nStatus: %s since 0.3.0 · [summary](../rfc-compliance.md#x)\n\n' "$1"
    printf '**Summary.** The decoder refuses what it cannot read.\n\n%s\n\n%s\n' "$2" "${3:-- a frame it cannot read is refused: \`ATest.alpha\`}"; } > "$r/docs/spec/rfc/1.md"
}
good() { block done 0.3.0 "$m/Codec.kt:Codec.decode" ATest.alpha none; }
summary() { # [extra table row]
  printf '# Summary\n\n## X\n\n| RFC | Section / topic | Status | Since | Summary | Details |\n|---|---|---|---|---|---|\n%s\n\n<!-- rfc-blocks:begin rfc/1.md -->\n<!-- rfc-blocks:end -->\n' "${1:-}" \
    > "$r/docs/spec/rfc-compliance.md"
}
regen() { git -C "$r" add -A; python3 -I "$r/tools/docs/rfc_blocks.py" --write "$r" > /dev/null; git -C "$r" add -A; }
expect() { # <0|1> <what> <pattern>
  git -C "$r" add -A
  python3 -I "$r/tools/check/rfc-blocks.py" "$r" > "$tmp/out.txt" 2>&1; local got=$?
  if [ "$got" = "$1" ] && grep -qF -- "$3" "$tmp/out.txt"; then echo "ok: $2"
  else echo "FAIL: $2 (exit $got, want $1 and '$3')"; sed 's/^/  | /' "$tmp/out.txt"; rc=1; fi
}
summary; note ✅ "$(good)"; regen
expect 0 "a migrated note in agreement with its code, tests and views passes" "1 migrated notes, 1 requirements, 0 finding(s)"
grep -q '"id": "r-one"' "$r/docs/spec/rfc-compliance.json" && grep -q 'r-one \[done, since 0.3.0\]' "$r/llms-spec.txt" \
  && grep -qF '| RFC 1 | §1 — one | ✅ | 0.3.0 |' "$r/docs/spec/rfc-compliance.md" && echo "ok: the three views are written" \
  || { echo "FAIL: the three views are written"; rc=1; }

note ✅ "$(good | sed 's/^level: MUST$/level: MUST\nlevle: MUST/')"; regen
expect 1 "negative: an unknown key" "| format | unknown key 'levle'"
note ✅ "$(good | awk '/^level:/{l=$0; next} /^req:/{print; print l; next} {print}')"; regen
expect 1 "negative: keys out of order" "| format | keys out of order"
note ✅ "$(good | sed 's/^req: .*/req: The decoder: refuses a frame./')"; regen
expect 1 "negative: a value YAML would not read as text" "': ' or ' #' in a value"
note ✅ "$(good | sed '1d')"; regen
expect 1 "negative: a block without its anchor line" "needs its anchor line"
note ✅ "$(good | sed 's/^level: MUST$/level: none/')"; regen
expect 0 "level none: a statement of the RFC without a BCP 14 keyword" "0 finding(s)"
grep -q '"level": "none"' "$r/docs/spec/rfc-compliance.json" && echo "ok: level none in the JSON" || { echo "FAIL: level none in the JSON"; rc=1; }
note ✅ "$(good | sed 's/^level: MUST$/level: MUSTN/')"; regen
expect 1 "negative: a level outside the set" "level 'MUSTN' is none of"
mkdir -p "$r/build-logic/src/main/kotlin"; printf 'version = providers.gradleProperty("kuicksilver.version").getOrElse("0.3.0-SNAPSHOT")\n' > "$r/build-logic/src/main/kotlin/kuicksilver.kmp.gradle.kts"
note ✅ "$(block done 9.9.9 "$m/Codec.kt" ATest.alpha none)"; regen
expect 1 "negative: a since after the version being built" "since 9.9.9 is after the version being built (0.3.0"
f="$r/build-logic/src/main/kotlin/kuicksilver.kmp.gradle.kts"; cp "$f" "$tmp/plugin.kts"
printf 'version = "0.3.0"\n' > "$f"; note ✅ "$(good)"; regen
expect 1 "negative: a project version the gate cannot read (since would go unchecked)" "cannot read the project version"
cp "$tmp/plugin.kts" "$f"
note ✅ "$(good | sed 's/^req: .*/req: The decoder refuses a frame, see sec. 6.3 for details. it is done./')"; regen
expect 1 "negative: two sentences, the second lowercase" "req is one sentence ending with a full stop"
note ✅ "$(good | sed 's/^req: .*/req: The decoder refuses a frame as sec. 6.3 says, e.g. a short one./')"; regen
expect 0 "a req with sec. 6.3 and e.g. is one sentence" "0 finding(s)"
note ✅ "$(block finished 0.3.0 "$m/Codec.kt" ATest.alpha none)"; regen
expect 1 "negative: a status outside the set" "status 'finished' is none of"
note ✅ "$(block done 0.3.0 "$m/Codec.kt" ATest.alpha 'the 15 s timer')"; regen
expect 1 "negative: a done requirement with an open item" "a done requirement has open: none"
note ❌ "$(block n-a — "$m/Codec.kt" ATest.alpha none)"; regen
expect 1 "negative: an n-a requirement without a reason" "an n-a requirement says why under reason:"
note ✅ "$(block done 0.3.0 "$m/Gone.kt" ATest.alpha none)"; regen
expect 1 "negative: a code file that is not tracked" "| code | r-one: $m/Gone.kt is not a tracked file"
note ✅ "$(block done 0.3.0 "$m/Codec.kt:Codec.encode" ATest.alpha none)"; regen
expect 1 "negative: a symbol only a comment of the file names" "Codec.kt has no encode (outside comments and strings)"
note ✅ "$(block done 0.3.0 "$m/Codec.kt:Codec.decode.length" ATest.alpha none)"; regen
expect 1 "negative: A.b where b is a word of the file but no member of A" "Codec.kt declares no length in Codec.decode"
# A.b in Kotlin: a member inside A's own body (not a later class's, not a local of a member, not a nested class's)
for sym in Outer.Companion.create Outer.create Outer.LIMIT Outer.size Outer.Part.go Color.RED Color.GREEN Mode.SLOW Level.HIGH Level.n \
           Outer.Companion.make Outer.twice; do
  note ✅ "$(block done 0.3.0 "$m/Shapes.kt:$sym" ATest.alpha none)"; regen
  expect 0 "A.b: $sym is declared where it says" "0 finding(s)"
done
for bad in "Outer.leave:leave in Outer" "Outer.go:go in Outer" "Outer.local:local in Outer" "Color.FAST:FAST in Color"; do
  note ✅ "$(block done 0.3.0 "$m/Shapes.kt:${bad%%:*}" ATest.alpha none)"; regen
  expect 1 "negative: A.b: ${bad%%:*} is no member of its A" "Shapes.kt declares no ${bad#*:}"
done
note ✅ "$(block done 0.3.0 "$m/ksl.h:KSL_ABI_VERSION" ATest.alpha none)"; regen
expect 0 "a C macro is a symbol of its header (# is no comment in C)" "0 finding(s)"
note ✅ "$(block done 0.3.0 "$m/ksl.h:KSL_GONE" ATest.alpha none)"; regen
expect 1 "negative: a name only a C comment has" "ksl.h has no KSL_GONE (outside comments and strings)"
note ✅ "$(block done 0.3.0 "$m/ksl.h:KSL_NAME" ATest.alpha none)"; regen
expect 1 "negative: a name only a C string has" "ksl.h has no KSL_NAME (outside comments and strings)"
note ✅ "$(block done 0.3.0 "$m/Codec.kt" ATest.gamma none)"; regen
expect 1 "negative: a test that does not exist" "| test | r-one: ATest has no test gamma"
mkdir -p "$r/kuicksilver-y/src/commonTest/kotlin/y"
printf 'package y\n\nclass ATest {\n    @Test fun alpha() {}\n}\n' > "$r/kuicksilver-y/src/commonTest/kotlin/y/ATest.kt"
note ✅ "$(block done 0.3.0 "$m/Codec.kt" 'ATest.*' none)" '- refused: `ATest.alpha`'; regen
expect 1 "negative: a test class two modules declare, unqualified" "ATest.* is in 2 files"
note ✅ "$(block done 0.3.0 "$m/Codec.kt" 'x.ATest.*' none)" '- refused: `ATest.alpha`'; regen
expect 0 "a package-qualified test class picks its file (the prose may name it unqualified)" "0 finding(s)"
grep -q '"kuicksilver-x/src/commonTest/kotlin/x/ATest.kt"' "$r/docs/spec/rfc-compliance.json" && ! grep -q 'kotlin/y/ATest.kt' "$r/docs/spec/rfc-compliance.json" \
  && echo "ok: the JSON names the qualified file only" || { echo "FAIL: the JSON names the qualified file only"; rc=1; }
rm -r "$r/kuicksilver-y"
# two packages whose last directory is the same (http2/frame, http3/frame): the hint is the shortest qualifier that
# tells them apart, and that qualifier picks the file
for q in p q; do mkdir -p "$r/kuicksilver-x/src/commonTest/kotlin/x/$q/frame"
  printf 'package x.%s.frame\n\nclass BTest {\n    @Test fun alpha() {}\n}\n' "$q" > "$r/kuicksilver-x/src/commonTest/kotlin/x/$q/frame/BTest.kt"; done
note ✅ "$(block done 0.3.0 "$m/Codec.kt" 'BTest.*' none)" '- refused: `BTest.alpha`'; regen
expect 1 "negative: a class in two packages of one last name: the hint tells them apart" "(p.frame.BTest.* or q.frame.BTest.*)"
note ✅ "$(block done 0.3.0 "$m/Codec.kt" 'q.frame.BTest.*' none)" '- refused: `BTest.alpha`'; regen
expect 0 "a two-part package qualifier picks its file" "0 finding(s)"
rm -r "$r/kuicksilver-x/src/commonTest/kotlin/x/p" "$r/kuicksilver-x/src/commonTest/kotlin/x/q"
note ✅ "$(good)" '- `ATest.alpha`, `.negative_beta`'; regen
expect 1 "negative: a test the prose names that no block lists" "| mapping | #s1: the prose names ATest.negative_beta"
note ✅ "$(good)" $'- refused: `ATest.alpha`\n\n**Open items.**\n\n- the 15 s timer is not run'; regen
expect 1 "negative: a prose open item while every block says open: none" "its **Open items.** name an open item"
note ✅ "$(good)" $'- refused: `ATest.alpha`\n\n**Open items.** None.'; regen
expect 0 "an Open items paragraph of None passes" "0 finding(s)"
note ✅ "$(good)" '- `ATest.alpha`'; regen
expect 1 "negative: a prose bullet that only lists tests (the blocks list them)" "a prose bullet that only lists tests"
note ✅ "$(good)" '- a frame it cannot read is refused: `ATest.alpha`'; regen
expect 0 "a prose bullet that says what a test pins passes" "0 finding(s)"
part() { block partial 0.3.0 "$m/Codec.kt:Codec.decode" ATest.alpha 'the 15 s timer'; }
note 🔶 "$(part)" '- a frame it cannot read is refused: `ATest.alpha`

**Recorded status.** ✅ 0.2.0'; regen
expect 1 "negative: a partial section whose Recorded status reads as met" "its **Recorded status.** does not say 🔶"
note 🔶 "$(part)" '- a frame it cannot read is refused: `ATest.alpha`

**Recorded status.** ✅ 0.2.0; 🔶 from 0.3.0 (the 15 s timer)'; regen
expect 0 "a partial section whose Recorded status says 🔶 and what is open passes" "0 finding(s)"
note 🔶 "$(good)"; regen
expect 1 "negative: a Status line its blocks contradict" "Status 🔶 but its blocks make it ✅"
{ note ✅ "$(good)"; printf '\n## <a id="s2"></a>§2 — two\n\nStatus: ✅ since 0.3.0 · [summary](../rfc-compliance.md#x)\n' >> "$r/docs/spec/rfc/1.md"; }; regen
expect 1 "negative: a section of a migrated note without a block" "section #s2 of a migrated note has no requirement block"
note ✅ "$(good)"; regen
sed -i.bak 's/refuses a frame it cannot read/refuses every frame/' "$r/docs/spec/rfc/1.md"; rm -f "$r/docs/spec/rfc/1.md.bak"
expect 1 "negative: a view not regenerated after an edit" "docs/spec/rfc-compliance.json | stale"
note ✅ "$(good)"; summary '| RFC 1 | §1 — one | ✅ | 0.3.0 | Old. | [details](rfc/1.md#s1) |'; regen
expect 1 "negative: a hand-kept row of a migrated note" "a hand-kept row of the migrated rfc/1.md"
note ✅ "$(good)"; summary '| RFC 1 | §1 — one | ✅ | 0.3.0 | Old. | [details](rfc/1.md) |'; regen
expect 1 "negative: a hand-kept row of a migrated note linking it without an anchor" "a hand-kept row of the migrated rfc/1.md"
note ✅ "$(good)"; summary; printf -- '- [spec](llms-spec.txt): every requirement of the notes migrated so far (RFC 9000) with its clause\n' > "$r/llms.txt"
git -C "$r" add -A; expect 1 "negative: llms.txt names notes that are not the migrated ones" "llms.txt | stale"
printf -- '- [spec](llms-spec.txt): every requirement migrated so far\n' > "$r/llms.txt"; regen
expect 1 "negative: an llms.txt whose migrated-notes line was reworded" "llms.txt | stale | has no line"
printf -- '- [spec](llms-spec.txt): every requirement of the notes migrated so far (RFC 9000) with its clause\n' > "$r/llms.txt"
regen; grep -q 'migrated so far (RFC 1) with' "$r/llms.txt" && echo "ok: --write names the migrated notes in llms.txt" || { echo "FAIL: llms.txt notes"; rc=1; }
python3 -I - "$r/tools/docs/rfc_blocks.py" <<'PY' && echo "ok: llms.txt names notes by file stem, RFC before the numbered ones" || { echo "FAIL: llms.txt note names"; rc=1; }
import importlib.util, sys
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("rb", sys.argv[1]); rb = importlib.util.module_from_spec(spec); spec.loader.exec_module(rb)
got = rb.notes_label([{"file": f"docs/spec/rfc/{x}.md"} for x in ("1928-1929", "6761", "draft-ietf-ccwg-bbr", "spec-haproxy-proxy-protocol")])
assert got == "RFC 1928-1929, 6761, draft-ietf-ccwg-bbr, spec-haproxy-proxy-protocol", got
assert rb.notes_label([{"file": "docs/spec/rfc/draft-x.md"}]) == "draft-x"
PY
printf '# Summary\n' > "$r/docs/spec/rfc-compliance.md"; regen
expect 1 "negative: a migrated note without its region" "rfc/1.md is migrated: it needs exactly one"
[ "$rc" = 0 ] && echo "all passed"
exit "$rc"
