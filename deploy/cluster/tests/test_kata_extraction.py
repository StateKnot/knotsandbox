import json
from pathlib import Path
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest

import yaml


PLAYBOOK = Path(__file__).resolve().parents[1] / "kata-files.yaml"


@unittest.skipUnless(sys.platform == "linux", "exercise the installer on its GNU tar platform")
class KataExtractionTest(unittest.TestCase):
    def test_install_preserves_shared_parent_permissions(self):
        tasks = yaml.safe_load(PLAYBOOK.read_text())[0]["tasks"]
        (options,) = [task["ansible.builtin.unarchive"] for task in tasks
                      if "ansible.builtin.unarchive" in task]
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            package = work / "package"
            image_dir = package / "opt/kata/share"
            image_dir.mkdir(parents=True)
            (image_dir / "kernel-1").write_bytes(b"guest kernel")
            (image_dir / "kernel").symlink_to("kernel-1")
            # The official archive contains explicit ./ and ./opt/ entries.
            for parent in (package, package / "opt"):
                parent.chmod(0o755)
            archive = work / "kata.tar.gz"
            with tarfile.open(archive, "w:gz") as stream:
                stream.add(package, arcname=".")

            root = work / "destination"
            opt = root / "opt"
            opt.mkdir(parents=True)
            root.chmod(0o710)
            opt.chmod(0o750)
            args = dict(options, src=str(archive), dest=str(root),
                        creates=str(root / options["creates"].lstrip("/")))
            result = subprocess.run(
                [sys.executable, "-m", "ansible.modules.unarchive"],
                input=json.dumps({"ANSIBLE_MODULE_ARGS": args}),
                text=True, capture_output=True, timeout=30,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            installed = opt / "kata/share/kernel"
            self.assertEqual(installed.readlink(), Path("kernel-1"))
            self.assertEqual(installed.read_bytes(), b"guest kernel")
            self.assertEqual((stat.S_IMODE(root.stat().st_mode), stat.S_IMODE(opt.stat().st_mode)),
                             (0o710, 0o750))
