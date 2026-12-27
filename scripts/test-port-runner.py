"""Run in an offline, non-root Linux fixture. No external endpoints or credentials."""
import os
import socket
import subprocess
import sys
import time
import uuid


def args(port, ttl_ms=5000):
    return [sys.argv[1], "port", "--session-id", str(uuid.uuid4()),
            "--dispatch-attempt-id", str(uuid.uuid4()), "--port", str(port),
            "--expires-at-ms", str(time.time_ns() // 1_000_000 + ttl_ms)]


def check():
    assert os.geteuid() == os.getegid() == 1000
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        listener.settimeout(3)
        port = listener.getsockname()[1]
        for invalid in ("0", "80", "65536", "+8080", "08080", "localhost:8080", "http://host"):
            result = subprocess.run(args(invalid), input=b"", capture_output=True, timeout=3)
            assert result.returncode == 64 and not result.stdout and invalid.encode() not in result.stderr
        expired = subprocess.run(args(port, -1), input=b"", capture_output=True, timeout=3)
        assert expired.returncode == 70 and not expired.stdout and not expired.stderr
        with subprocess.Popen(args(port), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE) as child:
            try:
                with listener.accept()[0] as stream:
                    stream.settimeout(3)
                    payload = bytes(range(256)) * 16
                    child.stdin.write(payload)
                    child.stdin.flush()
                    assert stream.recv(len(payload), socket.MSG_WAITALL) == payload
                    stream.sendall(b"reply\x00")
                    assert child.stdout.read(6) == b"reply\x00"
                    child.stdin.close()
                    assert stream.recv(1) == b""
                    stream.sendall(b"after-eof")
                    stream.shutdown(socket.SHUT_WR)
                    assert child.wait(timeout=3) == 0
                    assert child.stdout.read() == b"after-eof" and not child.stderr.read()
            finally:
                if child.poll() is None:
                    child.kill()
        with subprocess.Popen(args(port, 1200), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE) as child:
            try:
                with listener.accept()[0] as stream:
                    stream.settimeout(3)
                    assert child.wait(timeout=3) == 70 and stream.recv(1) == b""
                    assert not child.stderr.read() and not child.stdout.read()
            finally:
                if child.poll() is None:
                    child.kill()
    print("PASS fixed IPv4 loopback, strict arguments, duplex bytes, half-close and deadline")


if __name__ == "__main__":
    check()
