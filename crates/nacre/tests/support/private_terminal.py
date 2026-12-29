"""Run a command with its own controlling terminal and separate output streams."""

import errno
import json
import os
import pty
import select
import signal
import sys
import tempfile
import termios
import time

INPUT_BYTES = 4096
TRANSCRIPT_BYTES = 16384
APPROVAL_READY_SECONDS = 60
WAIT_SECONDS = 10


class Refused(Exception):
    pass


def exchange(terminal, pid, prompt, answer, deadline, allow_refusal):
    transcript = bytearray()
    sent = False
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0 or not select.select([terminal], [], [], remaining)[0]:
            raise Refused("timeout")
        try:
            chunk = os.read(terminal, min(4096, TRANSCRIPT_BYTES - len(transcript) + 1))
        except OSError as error:
            if error.errno != errno.EIO:
                raise
            break
        if not chunk:
            break
        transcript += chunk
        if len(transcript) > TRANSCRIPT_BYTES:
            raise Refused("transcript-too-long")
        if not sent and prompt in transcript:
            pending = memoryview(answer)
            while pending:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or not select.select([], [terminal], [], remaining)[1]:
                    raise Refused("timeout")
                try:
                    pending = pending[os.write(terminal, pending):]
                except BlockingIOError:
                    continue
            sent = True
            if allow_refusal:
                deadline = time.monotonic() + WAIT_SECONDS

    if not sent and not allow_refusal:
        raise Refused("prompt-missing")
    while time.monotonic() < deadline:
        exited, result = os.waitpid(pid, os.WNOHANG)
        if exited:
            return result, transcript
        time.sleep(0.01)
    raise Refused("timeout")


def run(prompt, append_newline, command, allow_refusal):
    answer = sys.stdin.buffer.read(INPUT_BYTES + 1)
    if len(answer) > INPUT_BYTES:
        raise Refused("input-too-long")
    if append_newline:
        answer += b"\n"
    ready_seconds = APPROVAL_READY_SECONDS if allow_refusal else WAIT_SECONDS
    deadline = time.monotonic() + ready_seconds
    with tempfile.TemporaryFile() as stdout, tempfile.TemporaryFile() as stderr:
        pid, terminal = pty.fork()
        if pid == 0:
            try:
                attrs = termios.tcgetattr(0)
                attrs[3] &= ~(termios.ECHO | termios.ECHONL)
                termios.tcsetattr(0, termios.TCSANOW, attrs)
                os.dup2(stdout.fileno(), 1)
                os.dup2(stderr.fileno(), 2)
                os.execvp(command[0], command)
            except OSError:
                os._exit(127)

        status = None
        try:
            os.set_blocking(terminal, False)
            status, transcript = exchange(terminal, pid, prompt, answer, deadline, allow_refusal)
        finally:
            os.close(terminal)
            if status is None:
                try:
                    os.kill(pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                os.waitpid(pid, 0)

        if os.waitstatus_to_exitcode(status) == 0 and prompt not in transcript:
            raise Refused("prompt-missing")
        stdout.seek(0)
        stderr.seek(0)
        return {
            "exit": os.waitstatus_to_exitcode(status),
            "stdout": stdout.read().decode(),
            "stderr": stderr.read().decode(),
            "terminal": transcript.decode(),
        }


try:
    args = sys.argv[1:]
    exact = args[0] == "--exact-input"
    args = args[int(exact):]
    allow_refusal = args[0] == "--allow-refusal"
    prompt, *command = args[int(allow_refusal):]
    outcome = run(prompt.encode(), not exact, command, allow_refusal)
except Refused as error:
    outcome = {"error": str(error)}
except UnicodeError:
    outcome = {"error": "invalid-utf8"}
except OSError:
    outcome = {"error": "unavailable"}
print(json.dumps(outcome))
