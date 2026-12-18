#!/usr/bin/env bash
# Copyright 2026 The Kuicksilver Authors
# SPDX-License-Identifier: Apache-2.0
# Negative controls of tools/check/bom-coverage.py: a BOM that constrains every published artifact (root and platform)
# passes; a platform artifact missing from the POM, a constraint on an artifact that is not published, a constraint at
# another version or outside io.kuicksilver, a duplicate (in the POM or the .module), a POM entry with a classifier, a .module
# that differs from the POM or lacks a variant, and a missing BOM fail.
# Usage: bom-coverage-test.sh
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
rc=0
v=9.9.9
expect() { # <0|1|2> <what> <dir> [version]
  python3 -I "$here/bom-coverage.py" "${@:3}" > "$tmp/out.txt" 2>&1; local got=$?
  if [ "$got" = "$1" ]; then echo "ok: $2"; else echo "FAIL: $2 (exit $got, want $1)"; sed 's/^/  | /' "$tmp/out.txt"; rc=1; fi
}
# <repo> <artifact...>: a POM of each artifact at $v
publish() { local r=$1 a; shift; for a in "$@"; do mkdir -p "$r/$a/$v"; printf '<project/>\n' > "$r/$a/$v/$a-$v.pom"; done; }
# <repo> <pom constraints "g:a:v"...> -- <module constraints "g:a:v"...>: the BOM's POM and .module
bom() {
  local r=$1; shift; local d="$r/kuicksilver-bom/$v"; mkdir -p "$d"
  python3 -I - "$d" "$v" "$@" <<'PY'
import json, os, sys
d, v, rest = sys.argv[1], sys.argv[2], sys.argv[3:]
cut = rest.index("--") if "--" in rest else len(rest)
pom, mod = rest[:cut], rest[cut + 1:]
deps = "".join(f"<dependency><groupId>{g}</groupId><artifactId>{a}</artifactId><version>{x}</version></dependency>"
               for g, a, x in (c.split(":") for c in pom))
with open(os.path.join(d, f"kuicksilver-bom-{v}.pom"), "w") as f:
    f.write('<project xmlns="http://maven.apache.org/POM/4.0.0"><artifactId>kuicksilver-bom</artifactId>'
            f"<dependencyManagement><dependencies>{deps}</dependencies></dependencyManagement></project>\n")
cs = [{"group": g, "module": a, "version": {"requires": x}} for g, a, x in (c.split(":") for c in mod)]
with open(os.path.join(d, f"kuicksilver-bom-{v}.module"), "w") as f:
    json.dump({"variants": [{"name": "apiElements", "dependencyConstraints": cs},
                            {"name": "runtimeElements", "dependencyConstraints": cs}]}, f)
PY
}
arts=(kuicksilver-quic kuicksilver-quic-jvm kuicksilver-quic-android kuicksilver-quic-iosarm64)
all=(); for a in "${arts[@]}"; do all+=("io.kuicksilver:$a:$v"); done

publish "$tmp/ok" "${arts[@]}"; bom "$tmp/ok" "${all[@]}" -- "${all[@]}"
expect 0 "every root and platform artifact constrained" "$tmp/ok"
expect 0 "the version named" "$tmp/ok" "$v"

publish "$tmp/root-only" "${arts[@]}"; bom "$tmp/root-only" "io.kuicksilver:kuicksilver-quic:$v" -- "${all[@]}"
expect 1 "negative: only the root artifact in the POM (the 0.3.0-rc BOM, audit F3)" "$tmp/root-only"

publish "$tmp/mod" "${arts[@]}"; bom "$tmp/mod" "${all[@]}" -- "io.kuicksilver:kuicksilver-quic:$v"
expect 1 "negative: the .module constrains fewer than the POM" "$tmp/mod"

publish "$tmp/extra" "${arts[@]}"; bom "$tmp/extra" "${all[@]}" "io.kuicksilver:kuicksilver-quic-mingwx64:$v" -- "${all[@]}"
expect 1 "negative: a constraint on an artifact that is not published" "$tmp/extra"

publish "$tmp/ver" "${arts[@]}"; bom "$tmp/ver" "${all[@]:0:3}" "io.kuicksilver:kuicksilver-quic-iosarm64:1.0.0" -- "${all[@]}"
expect 1 "negative: a constraint at another version" "$tmp/ver"

publish "$tmp/grp" "${arts[@]}"; bom "$tmp/grp" "${all[@]}" "org.example:kuicksilver-quic-jvm:$v" -- "${all[@]}"
expect 1 "negative: a constraint outside io.kuicksilver" "$tmp/grp"

publish "$tmp/dup" "${arts[@]}"; bom "$tmp/dup" "${all[@]}" "io.kuicksilver:kuicksilver-quic-jvm:$v" -- "${all[@]}"
expect 1 "negative: an artifact named twice" "$tmp/dup"

publish "$tmp/mdup" "${arts[@]}"; bom "$tmp/mdup" "${all[@]}" -- "${all[@]}" "io.kuicksilver:kuicksilver-quic-jvm:$v"
expect 1 "negative: an artifact named twice in the .module" "$tmp/mdup"

publish "$tmp/var" "${arts[@]}"; bom "$tmp/var" "${all[@]}" -- "${all[@]}"
python3 -I -c 'import json, sys; m = json.load(open(sys.argv[1])); m["variants"] = m["variants"][:1]; json.dump(m, open(sys.argv[1], "w"))' "$tmp/var/kuicksilver-bom/$v/kuicksilver-bom-$v.module"
expect 1 "negative: a .module without its runtimeElements variant" "$tmp/var"

publish "$tmp/cls" "${arts[@]}"; bom "$tmp/cls" "${all[@]}" -- "${all[@]}"
sed -i.bak 's|<artifactId>kuicksilver-quic-jvm</artifactId>|<artifactId>kuicksilver-quic-jvm</artifactId><classifier>sources</classifier>|' "$tmp/cls/kuicksilver-bom/$v/kuicksilver-bom-$v.pom"; rm -f "$tmp/cls/kuicksilver-bom/$v/"*.bak
expect 1 "negative: a POM entry with a classifier" "$tmp/cls"

publish "$tmp/nobom" "${arts[@]}"
expect 2 "usage: no BOM in the repository" "$tmp/nobom"

publish "$tmp/two" "${arts[@]}"; bom "$tmp/two" "${all[@]}" -- "${all[@]}"; mkdir -p "$tmp/two/kuicksilver-bom/1.0.0"
expect 2 "usage: two BOM versions and none named" "$tmp/two"

[ "$rc" = 0 ] && echo "all passed" || echo "FAILED"
exit "$rc"
