#!/usr/bin/env python3
# Copyright 2026 The Kuicksilver Authors
# SPDX-License-Identifier: Apache-2.0
"""Every close, flushAndClose and flush of a transport's write channel in the main sources is judged once: is the
channel's writer the caller, or has it ended? ktor-io 3.6.1's close(), flushAndClose() and flush() move a ByteChannel's
write buffer without a lock, and its writer fills that buffer without one, so a call from another coroutine while the
writer writes changes one kotlinx-io Buffer from two threads; on the JVM and Android a pooled segment can then reach
another connection (CHANGELOG [Unreleased], Security). Such a call must be looked at for this before it is merged, so each
one needs an entry in tools/check/transport-closes.allow:

  <path> | <function> | <call> | <count> | <code> | <verdict> | <reason>

path and function: the file and the innermost named function around the site (`<init>` for a class body or property
initializer, `<top>` for a top-level one; a lambda counts as the function that holds it); call: close, flushAndClose or
flush; count: the sites of that call in that function (one more fails until it is judged and the count raised); code:
`sha256:` and the first 12 hex digits of the SHA-256 of the judged code, so an edit to a judged function fails until it
is judged again (the bodies of the functions of that name that hold a site of that call, comments and string contents
left out and every run of whitespace one space, each body once, in the order of the file; for `<init>` and `<top>`, the
lines of the sites instead; as in deadline-sites.py); the finding names the hash of the code as it is now; reason: at
least three words. A transport's write channel is a receiver named rawOut, transportOut, tcpOut, writeChannel,
attachedChannel, outputChannel or tls.output (TlsConnection's plaintext output, inside it and through its owners, which its
writer pump reads) or connection.output in the modules below; `output` in the HTTP/2 runtime (H2Runtime.kt) and the
client's HTTP/1.1 pool (H1Pool.kt), where it is the transport; `output` and `inner` in SocketTls.kt; `response`, `output`
and `inner` in the server's HTTP/1.1 pipeline (ServerPipeline.kt: the handler's response channel that the pipeline's
writer reads, the connection's output, the counted response's channel); `output` and `scope.output` in TcpListener.kt (a
handler's response output); `output` in H1Response.kt (the call's response output). By name only: a channel under
another name is not seen. `close(cause)` counts too: ktor's extension flushes and closes for a null cause.
Verdicts:
  writer-owned   the call runs in the channel's writer coroutine itself (sequential with its writes)
  after-writer   the channel's writer has ended (joined, completed, or never started) when the call runs
  drain-lock     the call runs under the lock every writer of the channel writes under (TlsConnection's drain lock)
  cancel-cause   the call passes a cause that is never null: ktor's close(cause) is then a cancel, which moves nothing
A site that may run beside a live writer has no verdict: it is fixed (stop the writer first, close from the writer, or end
the channel with cancel(...), which touches neither buffer).
An entry naming a site that is gone (fewer sites than its count) is a finding too, and so is an entry whose code hash is
not the one of the code it judges. Comments and string literals are left out, the code of a string template (`${...}`) is not. Not seen: a transport channel under another name, a call through a helper (closeFromSocketClose, closeFromSocketAbort
and closeTransportOutput are the designated ones), Java sources and build scripts.
Usage: transport-closes.py [root]   (exit 1 on any finding)
"""
import os
import re
import sys

sys.dont_write_bytecode = True  # no __pycache__ in the tree
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import kotlin_scan as ks  # noqa: E402

ALLOW = "tools/check/transport-closes.allow"
CALLS = ("close", "flushAndClose", "flush")
VERDICTS = ("writer-owned", "after-writer", "drain-lock", "cancel-cause")
MODULES = ("kuicksilver-ktor-network", "kuicksilver-ktor-server", "kuicksilver-ktor-client", "kuicksilver-tls",
           "kuicksilver-http2")
MAIN_KT = re.compile(r"^(?:.+/)?src/(?:[A-Za-z0-9]*Main|main)/.*\.kt$")
NAMES = r"rawOut|transportOut|tcpOut|writeChannel|attachedChannel|outputChannel|tls\s*\.\s*output|connection\s*\.\s*output"
# a receiver, optionally `.load()` (an AtomicReference) and a safe call, then the call
SITE = re.compile(r"(?<![\w$.])(?:" + NAMES + r")(?:\s*\.\s*load\s*\(\s*\))?\s*(?:\?|!!)?\s*\.\s*(close|flushAndClose|flush)\s*\(")
# per file: a name that is a transport's write channel (or a channel a pipeline's writer reads beside its writer) there
LOCAL_NAMES = {"kuicksilver-http2/src/commonMain/kotlin/io/kuicksilver/http2/runtime/H2Runtime.kt": ("output",),
               "kuicksilver-ktor-client/src/commonMain/kotlin/io/kuicksilver/ktor/client/h1/H1Pool.kt": ("output",),
               "kuicksilver-ktor-network/src/commonMain/kotlin/io/kuicksilver/ktor/network/SocketTls.kt": ("output", "inner"),
               "kuicksilver-ktor-server/src/commonMain/kotlin/io/kuicksilver/ktor/server/h1/ServerPipeline.kt":
                   ("response", "output", "inner"),
               "kuicksilver-ktor-server/src/commonMain/kotlin/io/kuicksilver/ktor/server/TcpListener.kt": ("output", r"scope\s*\.\s*output"),
               "kuicksilver-ktor-server/src/commonMain/kotlin/io/kuicksilver/ktor/server/h1/H1Response.kt": ("output",)}


def local_site(names):
    return re.compile(r"(?<![\w$.])(?:" + "|".join(names) + r")\s*(?:\?|!!)?\s*\.\s*(close|flushAndClose|flush)\s*\(")
# `x?.let { it.close() }` and the like: the receiver is named just before the lambda, which may nest others
LET = re.compile(r"(?<![\w$.])(?:" + NAMES + r")(?:\s*\.\s*load\s*\(\s*\))?\s*\??\s*\.\s*(?:let|also)\s*\{")
IT_CALL = re.compile(r"(?<![\w$.])it\s*(?:\?|!!)?\s*\.\s*(close|flushAndClose|flush)\s*\(")


def enclosing(code, bodies, index, pos):
    """(name, judged code) of the innermost named function around pos: its body; for `<init>` and `<top>`, the site's
    line."""
    inner = None
    for name, start, end in bodies:
        if start <= pos < end and (inner is None or start >= inner[1]):
            inner = (name, start, end)
    if inner:
        return inner[0], code[inner[1]:inner[2]]
    stack = ks.stack_at(index, pos)
    kind = "<init>" if any(f.kind in ("class", "object", "companion", "anon", "interface") for f in stack) else "<top>"
    return kind, ks.line_at(code, pos)


def sites_of(path, text):
    """[(line, call, function, judged code)] of one Kotlin source."""
    code = ks.blank(text, templates=True)  # code inside a string template is code: it counts and is hashed
    found = [(m.start(), m.group(1)) for m in SITE.finditer(code)]
    for m in LET.finditer(code):
        body = code[m.end():ks._skip_group(code, m.end() - 1) - 1]
        found += [(m.start(), c.group(1)) for c in IT_CALL.finditer(body)]
    if path in LOCAL_NAMES:
        found += [(m.start(), m.group(1)) for m in local_site(LOCAL_NAMES[path]).finditer(code)]
    if not found:
        return []
    bodies = ks.function_bodies(code)
    index = ks.scopes(code)
    return [(code.count("\n", 0, pos) + 1, call) + enclosing(code, bodies, index, pos) for pos, call in sorted(set(found))]


def main(argv):
    root = os.path.abspath(argv[0] if argv else os.path.join(os.path.dirname(__file__), "..", ".."))
    allow, findings, sites, pieces = {}, [], {}, {}
    path = os.path.join(root, ALLOW)
    if os.path.exists(path):
        with open(path, encoding="utf-8") as fh:
            for i, line in enumerate(fh, 1):
                if line.startswith("#") or not line.strip():
                    continue
                parts = [p.strip() for p in line.rstrip("\n").split("|", 6)]
                if len(parts) < 7 or not parts[3].isdigit() or int(parts[3]) < 1 or len(parts[6].split()) < 3 \
                        or not re.fullmatch(r"sha256:[0-9a-f]{12}", parts[4]):
                    findings.append(f"{ALLOW}:{i} | allow | the entry needs "
                                    "`<path> | <function> | <call> | <count> | sha256:<12 hex> | <verdict> | <reason>`")
                    continue
                if parts[2] not in CALLS:
                    findings.append(f"{ALLOW}:{i} | allow | call '{parts[2]}' is none of {', '.join(CALLS)}")
                if parts[5] not in VERDICTS:
                    findings.append(f"{ALLOW}:{i} | allow | verdict '{parts[5]}' is none of {', '.join(VERDICTS)}")
                key = (parts[0], parts[1], parts[2])
                if key in allow:
                    findings.append(f"{ALLOW}:{i} | allow | a second entry for {' | '.join(key)} "
                                    f"(the first at line {allow[key][1]}): one entry per function and call")
                allow[key] = (int(parts[3]), i, parts[4])
    for f in ks.tracked(root):
        if not MAIN_KT.match(f) or not f.startswith(tuple(m + "/" for m in MODULES)):
            continue
        for line, call, fn, piece in sites_of(f, ks.read(root, f)):
            sites.setdefault((f, fn, call), []).append(line)
            pieces.setdefault((f, fn, call), []).append(piece)
    for (f, fn, call), lines in sorted(sites.items()):
        n, at, judged_code = allow.get((f, fn, call), (0, None, None))
        now = ks.code_hash(pieces[(f, fn, call)])
        if n and judged_code != now:
            findings.append(f"{f}:{lines[0]} | {call} in {fn} | the code changed since {ALLOW}:{at} judged it "
                            f"({judged_code}, now {now}): judge its {call} site(s) again and write {now}")
        if len(lines) > n:
            if n:
                findings.append(f"{f}:{lines[-1]} | {call} in {fn} | {len(lines)} sites (lines "
                                f"{', '.join(map(str, lines))}), {ALLOW}:{at} judged {n}: judge the new one and raise "
                                "the count")
            else:
                for ln in lines:
                    findings.append(f"{f}:{ln} | {call} in {fn} | an unjudged {call} of a transport's write channel: "
                                    f"can its writer be writing right now? Name it in {ALLOW} with a verdict "
                                    f"({', '.join(VERDICTS)})")
    for (f, fn, call), (n, at, _) in sorted(allow.items(), key=lambda x: x[1][1]):
        have = len(sites.get((f, fn, call), []))
        if have < n:
            findings.append(f"{ALLOW}:{at} | stale | {f} has {have} {call} site(s) in {fn}, the entry judges {n}: "
                            "lower the count (or remove the entry)")
    total = sum(len(v) for v in sites.values())
    judged = sum(min(len(v), allow.get(k, (0, 0, None))[0]) for k, v in sites.items())
    for x in findings:
        print(x)
    print(f"transport-closes: {total} site(s), {judged} judged, {len(findings)} finding(s)", file=sys.stderr)
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
