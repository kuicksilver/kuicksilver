#!/usr/bin/env bash
# Copyright 2026 The Kuicksilver Authors
# SPDX-License-Identifier: Apache-2.0
# Negative controls of tools/check/keep-rules-doc.py on a scratch repository. Pass: a page whose proguard blocks hold
# every shipped rule once, with other layout and comments, and states the counts in words or digits; a consumer-rules.pro
# that is not tracked, or deeper than a module's root, counts for nothing. Fail, each named: a shipped rule the page lacks
# (a new Android 7 block), a rule of the page no module ships (one member changed there), a rule listed twice, a count
# that is wrong (the Android 7 blocks, the kuicksilver-native blocks), a count phrase the page dropped.
# Usage: keep-rules-doc-test.sh
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
r="$tmp/repo"; rc=0
mkdir -p "$r/docs/guide" "$r/kuicksilver-native" "$r/kuicksilver-quic" "$r/kuicksilver-x/sub"
git -C "$r" init -q
cat > "$r/kuicksilver-native/consumer-rules.pro" <<'EOF'
# JNI names
-keep,includedescriptorclasses class io.kuicksilver.native.KslNative {
    native <methods>;
}
-keep class io.kuicksilver.native.PacketBuffer {
    java.nio.ByteBuffer buffer;
}
EOF
cat > "$r/kuicksilver-quic/consumer-rules.pro" <<'EOF'
# Android 7
-keepclassmembers,allowobfuscation,allowshrinking class io.kuicksilver.quic.A {
    private void perform(...);   # kept, not inlined
}
EOF
printf -- '-keep class io.kuicksilver.Deep { *; }\n' > "$r/kuicksilver-x/sub/consumer-rules.pro"
page() { # <native count> <art7 count> <native block> <art7 block>
  cat > "$r/docs/guide/troubleshooting.md" <<EOF
# Troubleshooting

As of 0.3.0 they are the $1 blocks below (\`kuicksilver-native\`: the JNI names), and $2 blocks that keep helpers out of
R8's inlining:

\`\`\`proguard
$3
\`\`\`

The $2 Android 7 blocks:

\`\`\`proguard
$4
\`\`\`
EOF
  git -C "$r" add -A
}
NATIVE='-keep,includedescriptorclasses class io.kuicksilver.native.KslNative {
    native <methods>;
}
-keep class io.kuicksilver.native.PacketBuffer {
    java.nio.ByteBuffer buffer;
}'
ART7='-keepclassmembers,allowobfuscation,allowshrinking class io.kuicksilver.quic.A {
    private void perform(...);
}'
expect() { # <0|1> <what> <pattern>
  python3 -I "$here/keep-rules-doc.py" "$r" > "$tmp/out.txt" 2>&1; local got=$?
  if [ "$got" = "$1" ] && grep -qF -- "$3" "$tmp/out.txt"; then echo "ok: $( [ "$1" = 1 ] && echo 'negative: ')$2"
  else echo "FAIL: $2 (exit $got, want $1 and '$3')"; sed 's/^/  | /' "$tmp/out.txt"; rc=1; fi
}
page two one "$NATIVE" "$ART7"
expect 0 "every shipped rule once, counts in words; a nested consumer-rules.pro is no module's" "3 shipped rule(s), 3 on the page, 0 finding(s)"
page 2 1 "$NATIVE" '-keepclassmembers,allowobfuscation,allowshrinking   class io.kuicksilver.quic.A {
        private void perform(...);    # the page may comment
}'
expect 0 "other spacing and comments on the page, counts in digits" "0 finding(s)"
printf -- '-keep class io.kuicksilver.Untracked { *; }\n' > "$r/kuicksilver-quic/../consumer-rules.pro"
expect 0 "an untracked consumer-rules.pro counts for nothing" "0 finding(s)"
rm "$r/consumer-rules.pro"
cat >> "$r/kuicksilver-quic/consumer-rules.pro" <<'EOF'
-keepclassmembers,allowobfuscation,allowshrinking class io.kuicksilver.quic.B {
    private void helper(...);
}
EOF
git -C "$r" add -A
expect 1 "a new Android 7 block the page lacks" "kuicksilver-quic/consumer-rules.pro:5 | missing | no \`\`\`proguard block of docs/guide/troubleshooting.md lists this rule"
expect 1 "and the page's Android 7 count is then wrong" "'1 blocks that keep helpers out of R8's inlining' says 1, but there are 2"
expect 1 "the second count phrase too" "'The 1 Android 7 blocks' says 1, but there are 2"
cat > "$r/kuicksilver-quic/consumer-rules.pro" <<'EOF'
-keepclassmembers,allowobfuscation,allowshrinking class io.kuicksilver.quic.A {
    private void perform(...);
}
EOF
page two one "$NATIVE" '-keepclassmembers,allowobfuscation,allowshrinking class io.kuicksilver.quic.A {
    private void performOld(...);
}'
expect 1 "a rule of the page that no module ships (a member renamed there)" "docs/guide/troubleshooting.md:18 | not shipped | no consumer-rules.pro holds this rule"
expect 1 "and the shipped one is missing from the page" "kuicksilver-quic/consumer-rules.pro:1 | missing |"
page two one "$NATIVE" "$ART7
$ART7"
expect 1 "a rule listed twice" "docs/guide/troubleshooting.md:21 | twice | the page lists this rule already at line 18"
page three one "$NATIVE" "$ART7"
expect 1 "a wrong count of the kuicksilver-native blocks" "'the three blocks below (\`kuicksilver-native\`' says 3, but there are 2"
page two one "$NATIVE" "$ART7"
sed -i.bak 's/The one Android 7 blocks:/The Android 7 rules:/' "$r/docs/guide/troubleshooting.md"; rm -f "$r/docs/guide/troubleshooting.md.bak"
expect 1 "a count phrase the page dropped" "| count | the page no longer says"
# a rule whose `{` opens on the next line keeps its members
cat > "$r/kuicksilver-quic/consumer-rules.pro" <<'EOF'
-keepclassmembers,allowobfuscation,allowshrinking class io.kuicksilver.quic.A
{
    private void perform(...);
}
EOF
page two one "$NATIVE" "$ART7"
expect 0 "a shipped rule with its brace on the next line matches the page's one-line form" "0 finding(s)"
cat > "$r/kuicksilver-quic/consumer-rules.pro" <<'EOF'
-keepclassmembers,allowobfuscation,allowshrinking class io.kuicksilver.quic.A
{
    private void performRenamed(...);
}
EOF
git -C "$r" add -A
expect 1 "a member renamed in a rule whose brace is on the next line" "kuicksilver-quic/consumer-rules.pro:1 | missing |"
printf '%s\n' '-keepclassmembers,allowobfuscation,allowshrinking class io.kuicksilver.quic.A {' '    private void perform(...);' '}' \
  > "$r/kuicksilver-quic/consumer-rules.pro"
page two one "$NATIVE" "$ART7"
printf '\nAgain: the two Android 7 blocks above.\n' >> "$r/docs/guide/troubleshooting.md"; git -C "$r" add -A
expect 1 "a second occurrence of a count phrase with an old count" "'the two Android 7 blocks' says 2, but there are 1"
[ "$rc" = 0 ] && echo "keep-rules-doc-test: all passed" || echo "keep-rules-doc-test: FAILED" >&2
exit $rc
