#!/usr/bin/env python3
"""Run one human CLI command on a pseudo-terminal and answer its prompts.

  terminal.py [--answer REGEX=TEXT | --secret REGEX=TEXT]... [--timeout S] -- COMMAND [ARGS...]

The disposable rehearsal's one-time operator steps (wallet create,
session-key-new, session-key-add) need a private terminal: the command must
be the foreground process of its controlling terminal. Each --answer types
TEXT and a newline once the output so far matches REGEX after the previous
answer; answers are used in order, and a pair whose REGEX does not match
before the next prompt arrives fails the run. --secret is an answer that never
appears in the transcript (the terminal hides password input, and the
transcript replaces its text with "<secret>"). The transcript goes to stdout (the command's
own output, JSON lines included); the command's exit status is the exit status.
"""
import argparse
import os
import pty
import re
import select
import sys
import time


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--answer", action="append", default=[], type=lambda v: ("answer", v))
    parser.add_argument("--secret", action="append", dest="answer", type=lambda v: ("secret", v))
    parser.add_argument("--timeout", type=float, default=600)
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    command = args.command[1:] if args.command[:1] == ["--"] else args.command
    if not command:
        parser.error("no command")
    answers = []
    secrets = []
    for kind, pair in args.answer:
        pattern, sep, text = pair.partition("=")
        if not sep:
            parser.error("--answer and --secret are REGEX=TEXT")
        answers.append((re.compile(pattern), text))
        if kind == "secret" and text:
            secrets.append(text.encode())
    pid, fd = pty.fork()
    if pid == 0:
        os.execvp(command[0], command)
    seen = b""
    since = 0
    deadline = time.time() + args.timeout
    while True:
        if time.time() > deadline:
            os.kill(pid, 15)
            sys.stderr.write("\nterminal.py: timed out\n")
            break
        ready, _, _ = select.select([fd], [], [], 0.2)
        if ready:
            try:
                chunk = os.read(fd, 4096)
            except OSError:
                chunk = b""
            if not chunk:
                break
            seen += chunk
        if answers:
            pattern, text = answers[0]
            if pattern.search(seen[since:].decode("utf-8", "replace")):
                # Let the prompt finish switching the terminal mode.
                time.sleep(1.0)
                os.write(fd, text.encode() + b"\r")
                answers.pop(0)
                since = len(seen)
                seen += b"\n"
                since = len(seen)
    _, status = os.waitpid(pid, 0)
    transcript = seen
    for secret in secrets:
        transcript = transcript.replace(secret, b"<secret>")
    sys.stdout.write(transcript.decode("utf-8", "replace").replace("\r", ""))
    sys.stdout.write("\n")
    if answers:
        sys.stderr.write("terminal.py: prompt not seen: %s\n" % answers[0][0].pattern)
        return 1
    return os.waitstatus_to_exitcode(status) if hasattr(os, "waitstatus_to_exitcode") else status >> 8


if __name__ == "__main__":
    sys.exit(main())
