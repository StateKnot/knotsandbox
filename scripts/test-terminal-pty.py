"""Exercise sandbox-runner in a disposable Linux container with an empty /workspace."""
import errno
import fcntl
import json
import os
import pty
import select
import signal
import struct
import subprocess
import sys
import termios
import time
import uuid


def window(fd, rows, cols):
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))


def read_until(fd, expected):
    deadline = time.monotonic() + 3
    received = bytearray()
    while expected not in received:
        left = deadline - time.monotonic()
        if left <= 0 or len(received) > 8192 or not select.select([fd], [], [], left)[0]:
            raise RuntimeError("terminal did not produce the expected bounded response")
        try:
            data = os.read(fd, 1024)
        except OSError as e:
            if e.errno != errno.EIO:
                raise
            data = b""
        if not data:
            raise RuntimeError("terminal exited before the expected response")
        received.extend(data)
    return received


def run(binary):
    if not __debug__ or os.getuid() != 1000 or os.getgid() != 1000:
        raise RuntimeError("use an isolated container with UID:GID 1000:1000")
    args = [binary, "terminal", "--session-id", str(uuid.uuid4()),
            "--dispatch-attempt-id", str(uuid.uuid4())]
    pid, fd = pty.fork()
    if pid == 0:
        os.chdir("/")
        os.execve(binary, args, {"ENV": "/tmp/not-a-profile", "PTY_TEST_MARKER": "unexpected"})
    try:
        window(fd, 31, 101)
        os.write(fd, b"printf 'ready-%s-%s-%s-%s\\n' \"$PWD\" \"$TERM\" \"$PTY_TEST_MARKER\" \"$ENV\"; stty size\n")
        reply = read_until(fd, b"31 101\r\n")
        assert b"ready-/workspace-xterm-256color--\r\n" in reply
        window(fd, 42, 113)
        os.write(fd, b"stty size\n")
        read_until(fd, b"42 113\r\n")
        os.write(fd, b"exit 17\n")
        child, status = os.waitpid(pid, 0)
        pid = None
        assert child > 0 and os.waitstatus_to_exitcode(status) == 17
    finally:
        os.close(fd)
        if pid:
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            os.waitpid(pid, 0)
    print("TTY_WORKSPACE_ENV_RESIZE_EXIT_OK", flush=True)
    result = subprocess.run(args, input=b"exit 0\n", capture_output=True, timeout=3)
    assert result.returncode == 70 and not result.stdout
    print("NON_TTY_REJECTED", flush=True)


def gateway_probe():
    """One resize and two fixed inputs for the isolated v5 loopback test."""
    if not __debug__ or os.getuid() != 1000 or os.getgid() != 1000:
        raise RuntimeError("use a disposable workload container")
    binary = "/usr/local/bin/sandbox-runner"
    pid, fd = pty.fork()
    if pid == 0:
        os.execv(binary, [binary, "terminal", "--session-id", str(uuid.UUID(sys.argv[2])),
                          "--dispatch-attempt-id", str(uuid.UUID(sys.argv[3]))])
    try:
        size = json.loads(sys.stdin.buffer.readline(128))
        window(fd, size["Height"], size["Width"])
        command = sys.stdin.buffer.readline(128)
        assert command == b"printf 'cwd=%s\\n' \"$PWD\"; stty size\n"
        os.write(fd, command)
        reply = read_until(fd, b"42 113\r\n")
        sys.stdout.buffer.write(struct.pack(">I", len(reply)) + reply)
        sys.stdout.buffer.flush()
        command = sys.stdin.buffer.readline(32)
        assert command == b"exit 17\n"
        os.write(fd, command)
        _, status = os.waitpid(pid, 0)
        pid = None
        return os.waitstatus_to_exitcode(status)
    finally:
        os.close(fd)
        if pid:
            os.kill(pid, signal.SIGKILL)
            os.waitpid(pid, 0)


if __name__ == "__main__":
    signal.alarm(10)
    if sys.argv[1] == "--gateway-probe":
        sys.exit(gateway_probe())
    run(os.path.abspath(sys.argv[1]))
