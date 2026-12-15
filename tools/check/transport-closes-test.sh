#!/usr/bin/env bash
# Copyright 2026 The Kuicksilver Authors
# SPDX-License-Identifier: Apache-2.0
# Negative controls of tools/check/transport-closes.py on a scratch repository. Pass: main code without transport closes
# (a comment, a string, another channel's close, a cancel of a transport channel, the designated helpers, test sources, a
# module outside the checked ones); a judged site. Fail, each named with its call and function: an unjudged flushAndClose
# of rawOut, a safe-call close of writeChannel, `writeChannel.load()?.let { it.close() }`, connection.output.close(cause),
# a flush of transportOut across lines, a flushAndClose of outputChannel, `output.flush()` in the HTTP/2 runtime and
# `response.close()` in the server's HTTP/1.1 pipeline (not in another file), a flush of tls.output, `inner` in the
# pipeline and `scope.output` in TcpListener (not `inner` elsewhere); a second site in a judged function; a site
# moved to another function (and the old entry is stale); an entry without a reason, with an unknown call or verdict, a
# count of 0, without a well-formed code hash, or twice for one function and call; an edit to the code of a judged
# function (a comment, whitespace, a string's text or code outside it changes nothing). A JVM main set counts.
# Usage: transport-closes-test.sh
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
r="$tmp/repo"; rc=0
m="kuicksilver-ktor-network/src/commonMain/kotlin/x"
h="kuicksilver-http2/src/commonMain/kotlin/io/kuicksilver/http2/runtime"
mkdir -p "$r/tools/check" "$r/$m" "$r/$h" "$r/kuicksilver-ktor-network/src/commonTest/kotlin/x" \
  "$r/kuicksilver-ktor-network/src/jvmCommonMain/kotlin/x" "$r/kuicksilver-quic/src/commonMain/kotlin/x"
git -C "$r" init -q
cat > "$r/$m/Ok.kt" <<'EOF'
package x

// rawOut.flushAndClose() in a comment
suspend fun ok(rawOut: io.ktor.utils.io.ByteWriteChannel, response: io.ktor.utils.io.ByteWriteChannel, output: io.ktor.utils.io.ByteWriteChannel) {
    println("rawOut.close() is a word here")
    response.flushAndClose()
    output.flush()
    rawOut.cancel(null)
    myRawOut.close()
}
EOF
printf 'suspend fun t(rawOut: io.ktor.utils.io.ByteWriteChannel) = rawOut.flushAndClose()\n' > "$r/kuicksilver-ktor-network/src/commonTest/kotlin/x/T.kt"
printf 'suspend fun q(rawOut: io.ktor.utils.io.ByteWriteChannel) = rawOut.flushAndClose()\n' > "$r/kuicksilver-quic/src/commonMain/kotlin/x/Q.kt"
git -C "$r" add -A
expect() { # <0|1> <what> <pattern>
  python3 -I "$here/transport-closes.py" "$r" > "$tmp/out.txt" 2>&1; local got=$?
  if [ "$got" = "$1" ] && grep -qF -- "$3" "$tmp/out.txt"; then echo "ok: $( [ "$1" = 1 ] && echo 'negative: ')$2"
  else echo "FAIL: $2 (exit $got, want $1 and '$3')"; sed 's/^/  | /' "$tmp/out.txt"; rc=1; fi
}
case_() { # <0|1> <what> <pattern> <path> <content>
  printf '%s\n' "$5" > "$r/$4"; git -C "$r" add -A
  expect "$1" "$2" "$3"
  git -C "$r" rm -q --cached "$4"; rm "$r/$4"
}
expect 0 "comments, strings, other channels, cancels, other modules and tests pass" "0 site(s), 0 judged, 0 finding(s)"
A="$m/A.kt"
case_ 1 "an unjudged flushAndClose of rawOut" "$A:2 | flushAndClose in f |" "$A" \
'suspend fun f(rawOut: io.ktor.utils.io.ByteWriteChannel) {
    rawOut.flushAndClose()
}'
case_ 1 "a safe-call close of writeChannel" "$A:3 | close in f |" "$A" \
'class S(val writeChannel: io.ktor.utils.io.ByteChannel?) {
    fun f() {
        writeChannel?.close()
    }
}'
case_ 1 "a close inside let on the loaded writeChannel" "$A:3 | close in f |" "$A" \
'class S(val writeChannel: kotlin.concurrent.atomics.AtomicReference<io.ktor.utils.io.ByteChannel?>) {
    fun f() {
        writeChannel.load()?.let { runCatching { it.close() } }
    }
}'
case_ 1 "connection.output.close(cause)" "$A:2 | close in f |" "$A" \
'fun f(connection: C, failure: Throwable?) {
    connection.output.close(failure)
}'
case_ 1 "a flush of transportOut across lines" "$A:2 | flush in f |" "$A" \
'suspend fun f(transportOut: io.ktor.utils.io.ByteWriteChannel) {
    transportOut
        .flush()
}'
case_ 1 "a flushAndClose of outputChannel" "$A:2 | flushAndClose in f |" "$A" \
'suspend fun f(outputChannel: io.ktor.utils.io.ByteChannel) {
    outputChannel.flushAndClose()
}'
P="kuicksilver-ktor-server/src/commonMain/kotlin/io/kuicksilver/ktor/server/h1"
mkdir -p "$r/$P"
case_ 1 "response.close() in the server's HTTP/1.1 pipeline" "$P/ServerPipeline.kt:2 | close in startH1Pipeline |" "$P/ServerPipeline.kt" \
'fun startH1Pipeline(response: io.ktor.utils.io.ByteChannel) {
    response.close()
}'
case_ 1 "a flush of tls.output" "$A:2 | flush in f |" "$A" \
'suspend fun f(tls: T) {
    tls.output.flush()
}'
case_ 1 "inner.flushAndClose() in the server's HTTP/1.1 pipeline" "$P/ServerPipeline.kt:2 | flushAndClose in g |" "$P/ServerPipeline.kt" \
'suspend fun g(inner: io.ktor.utils.io.ByteChannel) {
    inner.flushAndClose()
}'
T="kuicksilver-ktor-server/src/commonMain/kotlin/io/kuicksilver/ktor/server"
case_ 1 "scope.output.flushAndClose() in TcpListener" "$T/TcpListener.kt:2 | flushAndClose in h |" "$T/TcpListener.kt" \
'suspend fun h(scope: S) {
    scope.output.flushAndClose()
}'
case_ 1 "output.flushAndClose() in H1Response" "$P/H1Response.kt:2 | flushAndClose in r |" "$P/H1Response.kt" \
'suspend fun r(output: io.ktor.utils.io.ByteWriteChannel) {
    output.flushAndClose()
}'
case_ 0 "inner.flushAndClose() elsewhere is another channel" "0 site(s), 0 judged, 0 finding(s)" "$P/Other.kt" \
'suspend fun g(inner: io.ktor.utils.io.ByteChannel) {
    inner.flushAndClose()
}'
case_ 0 "response.close() elsewhere is another channel" "0 site(s), 0 judged, 0 finding(s)" "$P/Other.kt" \
'fun other(response: io.ktor.utils.io.ByteChannel) {
    response.close()
}'
case_ 1 "output.flush() in the HTTP/2 runtime" "$h/H2Runtime.kt:2 | flush in writeLoop |" "$h/H2Runtime.kt" \
'suspend fun writeLoop(output: io.ktor.utils.io.ByteWriteChannel) {
    output.flush()
}'
B='suspend fun f(rawOut: io.ktor.utils.io.ByteWriteChannel) {
    rawOut.flushAndClose()
}'
# the judged code of f in B: its body, whitespace runs one space (computed here independently of the script)
H=$(python3 -I -c 'import hashlib; print("sha256:" + hashlib.sha256(b"{ rawOut.flushAndClose() }").hexdigest()[:12])')
printf '%s | f | flushAndClose | 1 | %s | after-writer | the writer was joined before\n' "$A" "$H" > "$r/tools/check/transport-closes.allow"
case_ 0 "a judged site passes" "1 site(s), 1 judged, 0 finding(s)" "$A" "$B"
case_ 0 "a comment and whitespace in the judged function change nothing" "1 site(s), 1 judged, 0 finding(s)" "$A" \
'suspend fun f(rawOut: io.ktor.utils.io.ByteWriteChannel) {
    // a comment the judgement does not depend on

        rawOut.flushAndClose() /* and another */
}'
case_ 0 "code outside the judged function changes nothing" "1 site(s), 1 judged, 0 finding(s)" "$A" \
"$B
fun other() = 2"
# a string's text is no code (blanked with its quotes); a template's code is
HS=$(python3 -I -c 'import hashlib; print("sha256:" + hashlib.sha256(b"{ println( ) rawOut.flushAndClose() }").hexdigest()[:12])')
printf '%s | f | flushAndClose | 1 | %s | after-writer | the writer was joined before\n' "$A" "$HS" > "$r/tools/check/transport-closes.allow"
case_ 0 "a string's text changes nothing" "1 site(s), 1 judged, 0 finding(s)" "$A" \
'suspend fun f(rawOut: io.ktor.utils.io.ByteWriteChannel) {
    println("another text than the judged one")
    rawOut.flushAndClose()
}'
case_ 1 "negative: code in a string template is hashed" "the code changed since tools/check/transport-closes.allow:1 judged it ($HS, now sha256:" "$A" \
'suspend fun f(rawOut: io.ktor.utils.io.ByteWriteChannel) {
    println("${launch { rawOut.writeByte(0) }}")
    rawOut.flushAndClose()
}'
printf '%s | f | flushAndClose | 1 | %s | after-writer | the writer was joined before\n' "$A" "$H" > "$r/tools/check/transport-closes.allow"
case_ 1 "negative: an edit to the judged function fails until it is judged again" "| flushAndClose in f | the code changed since tools/check/transport-closes.allow:1 judged it ($H, now sha256:" "$A" \
'suspend fun f(rawOut: io.ktor.utils.io.ByteWriteChannel) {
    launch { rawOut.writeByte(0) }
    rawOut.flushAndClose()
}'
case_ 1 "a second site in a judged function" "$A:3 | flushAndClose in f | 2 sites (lines 2, 3), tools/check/transport-closes.allow:1 judged 1" "$A" \
'suspend fun f(rawOut: io.ktor.utils.io.ByteWriteChannel) {
    rawOut.flushAndClose()
    rawOut.flushAndClose()
}'
case_ 1 "a site in another function needs its own entry" "$A:2 | flushAndClose in g |" "$A" \
'suspend fun g(rawOut: io.ktor.utils.io.ByteWriteChannel) {
    rawOut.flushAndClose()
}'
case_ 1 "the entry of a site that moved is stale" "| stale | $A has 0 flushAndClose site(s) in f, the entry judges 1" "$A" \
'suspend fun g(rawOut: io.ktor.utils.io.ByteWriteChannel) {
    rawOut.flushAndClose()
}'
bad_entry() { # <what> <pattern> <entry>
  printf '%s\n' "$3" > "$r/tools/check/transport-closes.allow"
  case_ 1 "$1" "$2" "$A" "$B"
}
bad_entry "an entry without a reason" "| allow | the entry needs" "$A | f | flushAndClose | 1 | $H | after-writer |"
bad_entry "an entry with an unknown verdict" "verdict 'fine' is none of" "$A | f | flushAndClose | 1 | $H | fine | the writer was joined before"
bad_entry "an entry with an unknown call" "call 'shutdown' is none of" "$A | f | shutdown | 1 | $H | after-writer | the writer was joined before"
bad_entry "an entry with a count of 0" "| allow | the entry needs" "$A | f | flushAndClose | 0 | $H | after-writer | the writer was joined before"
bad_entry "an entry without the code hash (the old form)" "| allow | the entry needs" "$A | f | flushAndClose | 1 | after-writer | the writer was joined before"
bad_entry "an entry with a malformed code hash" "| allow | the entry needs" "$A | f | flushAndClose | 1 | sha256:XYZ | after-writer | the writer was joined before"
printf '%s | f | flushAndClose | 1 | %s | after-writer | the writer was joined before\n%s | f | flushAndClose | 1 | %s | drain-lock | the same site judged a second time\n' "$A" "$H" "$A" "$H" > "$r/tools/check/transport-closes.allow"
case_ 1 "two entries for one function and call" "a second entry for $A | f | flushAndClose (the first at line 1)" "$A" "$B"
rm "$r/tools/check/transport-closes.allow"
case_ 1 "a JVM main set counts too" "kuicksilver-ktor-network/src/jvmCommonMain/kotlin/x/J.kt:2 | close in j |" "kuicksilver-ktor-network/src/jvmCommonMain/kotlin/x/J.kt" \
'fun j(tcpOut: io.ktor.utils.io.ByteChannel) {
    tcpOut.close()
}'
[ "$rc" = 0 ] && echo "transport-closes-test: all passed" || echo "transport-closes-test: FAILED" >&2
exit $rc
