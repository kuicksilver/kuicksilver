#!/usr/bin/env bash
# Copyright 2026 The Kuicksilver Authors
# SPDX-License-Identifier: Apache-2.0
# Negative controls of tools/check/pin-metadata.py on a scratch Gradle cache, with real signatures: three keys made here
# with BouncyCastle (T trusted for group g, U trusted for nothing, I trusted for g but listed in <ignored-keys>).
# Pass: a .pom signed by T is pinned in its sorted place; a pgp-only entry signed by the key of its own <pgp> gets the
# SHA-256 beside it; an existing checksum, a jar, a .module without a cached .asc and a file the cache lacks stay as they
# were (the last two listed as left out); a second run changes nothing; --check passes when nothing is left. Fail, the
# metadata file untouched: a garbage .asc, a valid signature by U (not trusted), a valid signature by I (ignored), a
# signature by T over other bytes, an .asc with T's good signature and a failing one by U (Gradle fails on that), a
# cached copy whose SHA-256 is not the dry-run's, a copy not under the directory its SHA-1 names, two dry-runs that
# disagree; --check when a file would be pinned or is left out.
# Needs java and the BouncyCastle jars of the Gradle distribution (or KSL_BC_CLASSPATH); outside CI it skips without them.
# Usage: pin-metadata-test.sh
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
rc=0
if [ -z "${KSL_BC_CLASSPATH:-}" ]; then
  KSL_BC_CLASSPATH=$(python3 -I -c 'import importlib.util as u, sys
sys.dont_write_bytecode = True  # -I ignores PYTHONDONTWRITEBYTECODE; no tools/check/__pycache__
s = u.spec_from_file_location("pm", sys.argv[1]); m = u.module_from_spec(s); s.loader.exec_module(m)
print(m.bc_classpath(None))' "$here/pin-metadata.py" 2>/dev/null)
fi
JAVA="${JAVA_HOME:+$JAVA_HOME/bin/}java"
if [ -z "$KSL_BC_CLASSPATH" ] || ! command -v "$JAVA" > /dev/null; then
  [ "${CI:-}" = true ] && { echo "FAIL: no java or BouncyCastle jars (run Gradle once, or set KSL_BC_CLASSPATH)"; exit 1; }
  echo "pin-metadata-test: no java or BouncyCastle jars: skipped"; exit 77
fi
export KSL_BC_CLASSPATH

# a signer: <public key out> <file>...: a new RSA key, its armored public key, <file>.asc for each file; prints the fingerprint
cat > "$tmp/Sign.java" <<'EOF'
import java.io.*; import java.nio.file.*; import java.security.*; import java.util.Date;
import org.bouncycastle.bcpg.*; import org.bouncycastle.openpgp.*; import org.bouncycastle.openpgp.operator.jcajce.*;
import org.bouncycastle.util.encoders.Hex;
public class Sign { public static void main(String[] a) throws Exception {
  KeyPairGenerator g = KeyPairGenerator.getInstance("RSA"); g.initialize(2048);
  PGPKeyPair k = new JcaPGPKeyPair(PublicKeyPacket.VERSION_4, PGPPublicKey.RSA_GENERAL, g.generateKeyPair(), new Date());
  PGPKeyRingGenerator rg = new PGPKeyRingGenerator(PGPSignature.POSITIVE_CERTIFICATION, k, "t <t@example.invalid>",
    new JcaPGPDigestCalculatorProviderBuilder().build().get(HashAlgorithmTags.SHA1), null, null,
    new JcaPGPContentSignerBuilder(PGPPublicKey.RSA_GENERAL, HashAlgorithmTags.SHA256), null);
  try (ArmoredOutputStream o = new ArmoredOutputStream(new FileOutputStream(a[0]))) { rg.generatePublicKeyRing().encode(o); }
  for (int i = 1; i < a.length; i++) {
    PGPSignatureGenerator s = new PGPSignatureGenerator(new JcaPGPContentSignerBuilder(PGPPublicKey.RSA_GENERAL, HashAlgorithmTags.SHA256), k.getPublicKey());
    s.init(PGPSignature.BINARY_DOCUMENT, k.getPrivateKey()); s.update(Files.readAllBytes(Path.of(a[i])));
    try (ArmoredOutputStream o = new ArmoredOutputStream(new FileOutputStream(a[i] + ".asc"))) { s.generate().encode(o); }
  }
  System.out.println(Hex.toHexString(k.getPublicKey().getFingerprint()).toUpperCase());
}}
EOF
sha() { python3 -I -c 'import hashlib,sys; print(hashlib.new(sys.argv[1], open(sys.argv[2],"rb").read()).hexdigest())' "$@"; }
mkdir -p "$tmp/src"
printf '<project>a</project>' > "$tmp/src/a-1.pom"; printf '{"a":1}' > "$tmp/src/a-1.module"; printf 'jar' > "$tmp/src/a-1.jar"
printf '<project>p</project>' > "$tmp/src/p-1.pom"; printf '<project>c</project>' > "$tmp/src/c-1.pom"
for k in T U I; do mkdir -p "$tmp/$k"; cp "$tmp/src/a-1.pom" "$tmp/src/p-1.pom" "$tmp/$k/"; done
T=$("$JAVA" -cp "$KSL_BC_CLASSPATH" "$tmp/Sign.java" "$tmp/T.keys" "$tmp/T/a-1.pom" "$tmp/T/p-1.pom") || { echo "FAIL: signer"; exit 1; }
U=$("$JAVA" -cp "$KSL_BC_CLASSPATH" "$tmp/Sign.java" "$tmp/U.keys" "$tmp/U/a-1.pom" "$tmp/U/p-1.pom") || { echo "FAIL: signer"; exit 1; }
I=$("$JAVA" -cp "$KSL_BC_CLASSPATH" "$tmp/Sign.java" "$tmp/I.keys" "$tmp/I/a-1.pom") || { echo "FAIL: signer"; exit 1; }
cat "$tmp/T.keys" "$tmp/U.keys" "$tmp/I.keys" > "$tmp/verification-keyring.keys"
A=$(sha sha256 "$tmp/src/a-1.pom"); M=$(sha sha256 "$tmp/src/a-1.module"); P=$(sha sha256 "$tmp/src/p-1.pom"); C=$(sha sha256 "$tmp/src/c-1.pom")

c="$tmp/files-2.1"
unarmor() { # <out> <armored .asc>...: the signature packets of all of them, one after the other, in one binary .asc
  python3 -I -c 'import base64, sys
out = b""
for f in sys.argv[2:]:
    body = open(f).read().split("\n\n", 1)[1].split("-----END")[0]
    out += base64.b64decode("".join(l for l in body.splitlines() if l and not l.startswith("=")))
open(sys.argv[1], "wb").write(out)' "$@"
}
put() { # <group> <name> <file> <source>: the file in the cache (version 1), under the SHA-1 of its bytes
  local d; d="$c/$1/$2/1/$(sha sha1 "$4")"; mkdir -p "$d"; cp "$4" "$d/$3"
}
cache() { # <signer of a-1.pom: T, U, I or garbage>: a fresh cache
  rm -rf "$c"
  put g a a-1.pom "$tmp/src/a-1.pom"; put g a a-1.module "$tmp/src/a-1.module"; put g a a-1.jar "$tmp/src/a-1.jar"
  put q p p-1.pom "$tmp/src/p-1.pom"; put q p p-1.pom.asc "$tmp/U/p-1.pom.asc"
  put g c c-1.pom "$tmp/src/c-1.pom"
  case $1 in
    garbage) printf 'sig' > "$tmp/garbage.asc"; put g a a-1.pom.asc "$tmp/garbage.asc" ;;
    other) put g a a-1.pom.asc "$tmp/T/p-1.pom.asc" ;; # T's signature of p-1.pom's bytes
    mixed) unarmor "$tmp/mixed.asc" "$tmp/T/a-1.pom.asc" "$tmp/U/p-1.pom.asc"; put g a a-1.pom.asc "$tmp/mixed.asc" ;;
    *) put g a a-1.pom.asc "$tmp/$1/a-1.pom.asc" ;;
  esac
}
n=$'\n'
# the fixture's lines, without a trailing newline (command substitution drops it): join them with $n
art() { printf '         <artifact name="%s">\n%s\n         </artifact>' "$1" "$2"; }
sum() { printf '            <sha256 value="%s" origin="Generated by Gradle"/>' "$1"; }
pin() { printf '            <sha256 value="%s" origin="Gradle cache, PGP signature verified" reason="Metadata: kept when its signature cannot be fetched"/>' "$1"; }
pgp() { printf '            <pgp value="%s"/>' "$1"; }
comp() { printf '      <component group="%s" name="%s" version="1">\n%s\n      </component>' "$1" "$2" "$3"; }
meta() { # <components, joined with $n>
  printf '<?xml version="1.0" encoding="UTF-8"?>\n<verification-metadata xmlns="https://schema.gradle.org/dependency-verification">\n'
  printf '   <configuration>\n      <verify-metadata>true</verify-metadata>\n      <verify-signatures>true</verify-signatures>\n'
  printf '      <ignored-keys>\n         <ignored-key id="%s" reason="test"/>\n      </ignored-keys>\n' "${I: -16}"
  printf '      <trusted-keys>\n         <trusted-key id="%s" group="g"/>\n         <trusted-key id="%s" group="^g$" regex="true"/>\n      </trusted-keys>\n' "$T" "$I"
  printf '   </configuration>\n   <components>\n%s\n   </components>\n</verification-metadata>\n' "$1"
}
meta "$(comp g c "$(art c-1.pom "$(sum "$C")")")$n$(comp q p "$(art p-1.pom "$(pgp "$U")")")" > "$tmp/before.xml"
meta "$(comp g a "$(art a-1.jar "$(sum "$C")")$n$(art a-1.module "$(sum "$M")")$n$(art a-1.pom "$(sum "$A")")")$n$(comp g b "$(art b-1.pom "$(sum "$A")")")$n$(comp g c "$(art c-1.pom "$(sum "$C")")")" > "$tmp/dry.xml"
expect() { # <0|1> <what> <pattern> <args>...
  local want=$1 what=$2 pattern=$3; shift 3
  python3 -I "$here/pin-metadata.py" --cache "$c" "$@" > "$tmp/out.txt" 2>&1; local got=$?
  if [ "$got" = "$want" ] && grep -qF -- "$pattern" "$tmp/out.txt"; then echo "ok: $( [ "$want" = 1 ] && echo 'negative: ')$what"
  else echo "FAIL: $what (exit $got, want $want and '$pattern')"; sed 's/^/  | /' "$tmp/out.txt"; rc=1; fi
}
same() { # <what> <file>
  if cmp -s "$tmp/verification-metadata.xml" "$2"; then echo "ok: $1"; else echo "FAIL: $1"; diff "$2" "$tmp/verification-metadata.xml" | sed 's/^/  | /'; rc=1; fi
}
M_="$tmp/verification-metadata.xml"

cache T; cp "$tmp/before.xml" "$M_"
expect 0 "a .pom signed by a trusted key is pinned" "pinned: g:a:1 a-1.pom" "$M_" "$tmp/dry.xml"
grep -qF "pinned: q:p:1 p-1.pom" "$tmp/out.txt" && echo "ok: a pgp-only entry signed by its own <pgp> key is pinned" || { echo "FAIL: pgp-only entry"; rc=1; }
grep -qF "left out: g:a:1 a-1.module: signed (its group is trusted by key) but its .asc is not in the Gradle cache" "$tmp/out.txt" &&
  grep -qF "left out: g:b:1 b-1.pom: not in the Gradle cache" "$tmp/out.txt" && echo "ok: the file without .asc and the uncached one are listed" ||
  { echo "FAIL: left-out report"; sed 's/^/  | /' "$tmp/out.txt"; rc=1; }
meta "$(comp g a "$(art a-1.pom "$(pin "$A")")")$n$(comp g c "$(art c-1.pom "$(sum "$C")")")$n$(comp q p "$(art p-1.pom "$(pgp "$U")$n$(pin "$P")")")" > "$tmp/want.xml"
same "the new entry in its sorted place, the SHA-256 beside the <pgp>, the rest unchanged" "$tmp/want.xml"
expect 0 "a second run pins nothing" "0 pinned" "$M_" "$tmp/dry.xml"
same "a second run leaves the file as it was" "$tmp/want.xml"
expect 1 "--check with files left out" "--check: 0 to pin, 2 left out" --check "$M_" "$tmp/dry.xml"
meta "$(comp g a "$(art a-1.pom "$(sum "$A")")")" > "$tmp/dry-a.xml"
expect 0 "--check when nothing is left" "--check: 0 to pin, 0 left out" --check "$M_" "$tmp/dry-a.xml"
cp "$tmp/before.xml" "$M_"
expect 1 "--check when a file would be pinned" "would pin: g:a:1 a-1.pom" --check "$M_" "$tmp/dry-a.xml"
same "--check writes nothing" "$tmp/before.xml"

for bad in garbage U I other mixed; do
  cache "$bad"; cp "$tmp/before.xml" "$M_"
  case $bad in garbage) what="a garbage .asc"; pat="a-1.pom.asc: NOSIG" ;; U) what="a valid signature by an untrusted key"; pat="not trusted for this file" ;;
    I) what="a valid signature by an ignored key"; pat="not trusted for this file (or ignored)" ;;
    other) what="a trusted key's signature of other bytes"; pat="a-1.pom.asc: BAD" ;;
    mixed) what="a good trusted signature beside a failing one"; pat="a-1.pom.asc: BAD" ;; esac
  expect 1 "$what" "$pat" "$M_" "$tmp/dry-a.xml"
  same "nothing written after $what" "$tmp/before.xml"
done

cache T; cp "$tmp/before.xml" "$M_"
meta "$(comp g a "$(art a-1.pom "$(sum "$C")")")" > "$tmp/dry-wrong.xml"
expect 1 "a cached copy that is not the dry-run's file" "is not the file the dry-run hashed" "$M_" "$tmp/dry-wrong.xml"
same "nothing written after a mismatch" "$tmp/before.xml"
expect 1 "two dry-runs that disagree" "the dry-runs disagree" "$M_" "$tmp/dry.xml" "$tmp/dry-wrong.xml"
d=$(dirname "$c"/g/a/1/*/a-1.pom); mv "$d" "$(dirname "$d")/0000000000000000000000000000000000000000"
expect 1 "a copy not under its SHA-1" "is not the file the dry-run hashed" "$M_" "$tmp/dry-a.xml"
same "nothing written after a misplaced copy" "$tmp/before.xml"
exit $rc
