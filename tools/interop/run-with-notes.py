#!/usr/bin/env python3
# Copyright 2026 The Kuicksilver Authors
# SPDX-License-Identifier: Apache-2.0
"""Runs the QUIC Interop Runner's run.py with its own arguments, and keeps what its result file does not say.

Usage, in the runner's checkout: run-with-notes.py <arguments of run.py, with -j FILE.json>
Writes FILE.notes.txt beside the result file, a line per fact, its fields separated by tabs:
  <case>  exit127  <client|server|unknown>   who ended with 127, which the runner reports as "unsupported" for the pair without
                                             saying whose it is, and keeps no log of; a line for each of the two that did
  <case>  nokeylog                           the runner said "unsupported" itself: neither side left a key log it can read, so it
                                             could not judge the case
  <case>  silent   client                    of such a case: the client sent no QUIC packet at all, so there was nothing to log
  <case>  again    <client|server> <n> <of>  what our endpoint printed at the end of a datagram case: of <of> files asked for
                                             by datagram, <n> requests more were sent, or came (WebTransportFiles.datagramNote)
The runner is not changed: its InteropRunner is wrapped before run.py starts. A runner without the wrapped methods is an
error, not a run without notes.
"""
import logging
import os
import re
import runpy
import sys

ANSI = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
PRINTED = re.compile(r"^(client|server|sim)\s*\| ?(.*)")   # compose: what a container printed
EXITED = re.compile(r"^(client|server|sim) exited with code 127\s*$")
NO_KEYLOG = "Can't check test result. SSLKEYLOG required."   # what the runner logs as it returns UNSUPPORTED for that
AGAIN = re.compile(r"datagram requests: (\d{1,9}) files, (\d{1,9}) (?:sent|came) again\s*$")


def notes(case, lines, unsupported):
    """The notes of one case, from the lines of its compose output."""
    who, again = [], []
    for raw in lines:
        line = ANSI.sub("", raw.decode("utf-8", "replace") if isinstance(raw, bytes) else str(raw))
        printed = PRINTED.match(line)
        if printed:
            side, text = printed.groups()
            m = AGAIN.search(text)
            if m and side != "sim":
                again.append((case, "again", side, m[2], m[1]))
            # the runner counts these words of a container's own output too
            if "exited with code 127" in text or "exit status 127" in text:
                who.append(side)
        elif EXITED.match(line):
            who.append(EXITED.match(line)[1])
    sides = [s for s in ("client", "server") if s in who] or ["unknown"]
    return ([(case, "exit127", s) for s in sides] if unsupported else []) + again


class KeylogWatch(logging.Handler):
    """Sees whether the runner missed a key log. Not a peer's output with these words: that is one long debug record."""
    missed = False

    def emit(self, record):
        self.missed = self.missed or record.msg == NO_KEYLOG


def silent(test):
    """Whether the capture at the client's side holds no QUIC packet. False when that cannot be told."""
    try:
        return not test._client_trace().get_raw_packets()
    except Exception as e:
        logging.info("The client's capture cannot be read: %r", e)
        return False


def install(runner, path):
    """Wraps the class, so that each case leaves its notes in the file."""
    run_testcase, is_unsupported = runner._run_testcase, runner._is_unsupported
    current = [None]   # the compliance probes, outside a case, ask _is_unsupported too

    def wrapped_run(self, server, client, test):
        current[0], watch, quiet = test.name(), KeylogWatch(), []

        def watched(*args, **kwargs):
            t = test(*args, **kwargs); check = t.check

            def checked():   # the runner deletes the captures of a case it calls unsupported, so they are looked at here
                result = check()
                if watch.missed and silent(t):
                    quiet.append(True)
                return result
            t.check = checked
            return t
        logging.getLogger().addHandler(watch)
        try:
            status = run_testcase(self, server, client, watched)
        finally:
            current[0] = None
            logging.getLogger().removeHandler(watch)
        if watch.missed and getattr(status, "value", None) == "unsupported":
            with open(path, "a", encoding="utf-8") as f:
                f.write(f"{test.name()}\tnokeylog\n" + (f"{test.name()}\tsilent\tclient\n" if quiet else ""))
        return status

    def wrapped_unsupported(self, lines):
        result = is_unsupported(self, lines)
        if current[0] is not None:
            with open(path, "a", encoding="utf-8") as f:
                f.writelines("\t".join(n) + "\n" for n in notes(current[0], lines, result))
        return result

    runner._run_testcase, runner._is_unsupported = wrapped_run, wrapped_unsupported


def main(args):
    out = args[args.index("-j") + 1] if "-j" in args[:-1] else ""
    if not out.endswith(".json"):
        print(__doc__, file=sys.stderr); return 2
    path = os.path.abspath(out[:-len(".json")] + ".notes.txt")
    open(path, "w").close()   # a role run again after a crash starts anew
    sys.path.insert(0, os.getcwd())
    from interop import InteropRunner
    install(InteropRunner, path)
    sys.argv = ["run.py"] + args
    runpy.run_path("run.py", run_name="__main__")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
