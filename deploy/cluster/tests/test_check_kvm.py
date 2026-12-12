import errno
import importlib.util
import os
from pathlib import Path
import stat
from types import SimpleNamespace
import unittest
from unittest.mock import call, patch


spec = importlib.util.spec_from_file_location(
    "check_kvm", Path(__file__).resolve().parents[1] / "check-kvm.py"
)
kvm = importlib.util.module_from_spec(spec)
spec.loader.exec_module(kvm)


class KvmPreflightTest(unittest.TestCase):
    def setUp(self):
        self.device = SimpleNamespace(st_mode=stat.S_IFCHR | 0o660, st_dev=3, st_ino=40,
                                      st_rdev=os.makedev(10, 232))
        self.enterContext(patch.object(kvm.sys, "platform", "linux"))
        self.enterContext(patch.object(kvm.platform, "machine", return_value="x86_64"))
        self.path = self.enterContext(patch.object(kvm.os, "lstat", return_value=self.device))
        self.open = self.enterContext(patch.object(kvm.os, "open", return_value=8))
        self.stat = self.enterContext(patch.object(kvm.os, "fstat", return_value=self.device))
        self.close = self.enterContext(patch.object(kvm.os, "close"))
        self.ioctl = self.enterContext(patch.object(kvm.fcntl, "ioctl"))

    def test_path_and_opened_device_must_match(self):
        self.path.return_value = SimpleNamespace(st_mode=stat.S_IFLNK)
        self.assertEqual(kvm.check_kvm()["reason"], "KVM_DEVICE_IDENTITY")
        self.open.assert_not_called()
        self.path.return_value = self.device
        self.stat.return_value = SimpleNamespace(**{**vars(self.device), "st_ino": 41})
        self.assertEqual(kvm.check_kvm()["reason"], "KVM_DEVICE_CHANGED")
        self.ioctl.assert_not_called()
        self.close.assert_called_once_with(8)

    def test_existing_device_does_not_hide_access_denial(self):
        self.open.side_effect = PermissionError(errno.EACCES, "denied")
        self.assertEqual(kvm.check_kvm(), {"status": "FAIL", "stage": "open", "errno": errno.EACCES})
        self.ioctl.assert_not_called()
        self.close.assert_not_called()

    def test_unsupported_api_refuses_before_creating_a_vm(self):
        self.ioctl.return_value = 11
        self.assertEqual(kvm.check_kvm()["reason"], "KVM_API_VERSION")
        self.ioctl.assert_called_once_with(8, 0xAE00, 0)
        self.close.assert_called_once_with(8)

    def test_api_success_does_not_hide_vm_creation_failure(self):
        self.ioctl.side_effect = [12, OSError(errno.EPERM, "denied")]
        self.assertEqual(kvm.check_kvm(), {"status": "FAIL", "stage": "create_vm", "errno": errno.EPERM})
        self.close.assert_called_once_with(8)

    def test_empty_vm_is_released_before_reporting_pass(self):
        self.ioctl.side_effect = [12, 9]
        self.assertEqual(kvm.check_kvm(), {"status": "PASS", "stage": "released", "api_version": 12})
        self.assertEqual(self.ioctl.call_args_list, [call(8, 0xAE00, 0), call(8, 0xAE01, 0)])
        self.assertEqual(self.close.call_args_list, [call(9), call(8)])
