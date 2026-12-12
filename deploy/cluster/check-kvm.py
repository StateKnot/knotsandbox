#!/usr/bin/env python3
"""Prove the installer can create and release an empty KVM VM on this host."""
import errno
import fcntl
import json
import os
import platform
import signal
import stat
import sys


DEVICE = "/dev/kvm"
KVM_GET_API_VERSION = 0xAE00
KVM_CREATE_VM = 0xAE01
KVM_API_VERSION = 12


def check_kvm():
    if sys.platform != "linux" or platform.machine() != "x86_64":
        return {"status": "FAIL", "stage": "host", "reason": "LINUX_X86_64_REQUIRED"}

    stage = "device"
    try:
        path = os.lstat(DEVICE)
        if not stat.S_ISCHR(path.st_mode) or path.st_rdev != os.makedev(10, 232):
            return {"status": "FAIL", "stage": stage, "reason": "KVM_DEVICE_IDENTITY"}

        stage = "open"
        kvm = os.open(DEVICE, os.O_RDWR | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            stage = "device"
            opened = os.fstat(kvm)
            if (not stat.S_ISCHR(opened.st_mode)
                    or (opened.st_dev, opened.st_ino, opened.st_rdev)
                    != (path.st_dev, path.st_ino, path.st_rdev)):
                return {"status": "FAIL", "stage": stage, "reason": "KVM_DEVICE_CHANGED"}

            stage = "api_version"
            version = fcntl.ioctl(kvm, KVM_GET_API_VERSION, 0)
            if version != KVM_API_VERSION:
                return {"status": "FAIL", "stage": stage, "reason": "KVM_API_VERSION", "api_version": version}

            # The kernel allocates a VM fd with no vCPU or guest memory.
            stage = "create_vm"
            vm = fcntl.ioctl(kvm, KVM_CREATE_VM, 0)
            stage = "release_vm"
            os.close(vm)
        finally:
            os.close(kvm)
    except OSError as error:
        return {"status": "FAIL", "stage": stage, "errno": error.errno}

    return {"status": "PASS", "stage": "released", "api_version": version}


def deadline(_signum, _frame):
    raise TimeoutError(errno.ETIMEDOUT, "KVM host probe timed out")


if __name__ == "__main__":
    signal.signal(signal.SIGALRM, deadline)
    signal.alarm(5)
    try:
        result = check_kvm()
    finally:
        signal.alarm(0)
    print(json.dumps(result))
    raise SystemExit(0 if result["status"] == "PASS" else 1)
