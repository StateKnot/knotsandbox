"""Run the installation gate with local inventory hosts and a disposable kubectl."""
import json
import os
import shlex
import shutil
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import yaml


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import cluster


def preflight_arguments(root, command):
    """Exercise the CLI through its first Ansible call without SSH or cloud access."""
    archive = root / "fixture-kata"
    archive.write_bytes(b"offline installation test")
    lock = {"artifacts": {"kata-go": {"filename": archive.name, "sha256": cluster.digest(archive)}}}
    known_hosts = root / "known_hosts"
    known_hosts.touch()
    snapshot = {"binding": None, "settings": {"ssh_known_hosts_file": str(known_hosts)}}
    argv = ["cluster.py", "--cache", str(root), command, "--deployment", str(root), "--execute"]

    class CapturedPreflight(Exception):
        pass

    with (patch.object(sys, "argv", argv), patch.object(cluster, "LOCK", lock),
          patch.object(cluster, "load_installation", return_value=snapshot), patch("render.render"),
          patch.object(cluster, "ansible", side_effect=CapturedPreflight) as call):
        try:
            cluster.main()
        except CapturedPreflight:
            pass
    call.assert_called_once()
    _, _, play, arguments = call.call_args.args
    if play != ROOT / "preflight.yaml":
        raise AssertionError(f"unexpected initial host operation: {play}")
    return arguments


class BootstrapRuntimePreflightTest(unittest.TestCase):
    def test_preflight_uses_all_hosts_and_the_live_collection(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            gate = yaml.safe_load((ROOT / "bootstrap-runtime-preflight.yaml").read_text())
            for task in gate:
                if "ansible.builtin.stat" in task:
                    task["ansible.builtin.stat"]["path"] = "{{ fixture_host }}" + task["ansible.builtin.stat"]["path"]
            (root / "bootstrap-runtime-preflight.yaml").write_text(yaml.safe_dump(gate))
            kubectl = root / "kubectl"
            kubectl.write_text(
                "#!/bin/sh\n"
                'test "$*" = "--kubeconfig=/etc/kubernetes/admin.conf --request-timeout=15s get runtimeclasses -o json" || exit 6\n'
                'printf "%s\\n" "$FIXTURE_EXEC_HOST" >> "$0.calls"\n'
                'test -f "$0.reply" || exit 1\n'
                'cat "$0.reply"\n'
            )
            kubectl.chmod(0o700)
            read_tasks = yaml.safe_load((ROOT / "require-empty-runtime-classes.yaml").read_text())
            for task in read_tasks:
                if "ansible.builtin.command" in task:
                    task["ansible.builtin.command"]["argv"][0] = str(kubectl)
            (root / "require-empty-runtime-classes.yaml").write_text(yaml.safe_dump(read_tasks))
            preflight = yaml.safe_load((ROOT / "preflight.yaml").read_text())[0]
            preflight["tasks"] = [task for task in preflight["tasks"] if "ansible.builtin.import_tasks" in task]
            preflight.update(become=False, gather_facts=False)
            cluster_dir = root / "cluster"
            cluster_dir.mkdir()
            (cluster_dir / "require-empty-runtime-classes.yaml").write_text(yaml.safe_dump(read_tasks))
            nodeguard_dir = root / "nodeguard"
            nodeguard_dir.mkdir()
            nodeguard_source = yaml.safe_load((ROOT.parent / "nodeguard/install.yaml").read_text())[0]
            nodeguard = {"hosts": nodeguard_source["hosts"], "gather_facts": False,
                         "tasks": [task for task in nodeguard_source["pre_tasks"] if "ansible.builtin.import_tasks" in task]}
            nodeguard_play = nodeguard_dir / "play.yaml"
            nodeguard_play.write_text(yaml.safe_dump([nodeguard]))
            play = root / "play.yaml"
            play.write_text(yaml.safe_dump([preflight]))
            hosts = ("first", "second", "worker")
            # Local aliases share a machine. Stamp the real interpreter selected
            # by Ansible so a missing or misdirected delegate cannot pass.
            inventory_hosts = {}
            for host in hosts:
                interpreter = root / ("python-" + host)
                interpreter.write_text(f'#!/bin/sh\nexport FIXTURE_EXEC_HOST={host}\nexec {shlex.quote(sys.executable)} "$@"\n')
                interpreter.chmod(0o700)
                inventory_hosts[host] = {"fixture_host": str(root / host), "ansible_python_interpreter": str(interpreter)}
            groups = {
                "kube_control_plane": {"hosts": {host: inventory_hosts[host] for host in hosts[:2]}},
                "kata": {"hosts": {"worker": inventory_hosts["worker"]}},
            }
            inventory = {"all": {"vars": {"ansible_connection": "local"},
                                 "children": {"k8s_cluster": {"children": groups}}}}
            inv = root / "inventory.yaml"
            inv.write_text(yaml.safe_dump(inventory, sort_keys=False))
            empty = {"apiVersion": "v1", "kind": "List", "items": []}
            installed = ("second", "/var/lib/kubelet/config.yaml")
            command_args = {name: preflight_arguments(root, name) for name in ("install-control-plane", "upgrade")}
            command_args["nodeguard"] = []
            cases = [
                ("new install", "install-control-plane", None, None, True, False),
                ("empty cluster on rerun", "install-control-plane", installed, empty, True, True),
                ("second control plane partial", "install-control-plane",
                 ("second", "/etc/kubernetes/manifests/kube-apiserver.yaml"), None, False, True),
                ("partially configured kubelet on worker", "install-control-plane",
                 ("worker", "/etc/kubernetes/kubelet-config.yaml"), None, False, True),
                ("worker with node credentials", "install-control-plane",
                 ("worker", "/etc/kubernetes/kubelet.conf"), empty, True, True),
                ("nodeguard installation with typed empty list", "nodeguard", None,
                 {"apiVersion": "node.k8s.io/v1", "kind": "RuntimeClassList", "items": []}, True, True),
                ("nodeguard cannot read RuntimeClasses", "nodeguard", None, None, False, True),
                ("unreachable API on upgrade", "upgrade", None, None, False, True),
                ("active runtime", "upgrade", None, dict(empty, items=[{"metadata": {"name": "kata-qemu"}}]), False, True),
                ("object instead of items array", "upgrade", None, dict(empty, items={}), False, True),
                ("unrelated Kubernetes list", "upgrade", None, dict(empty, kind="PodList"), False, True),
                ("malformed output", "upgrade", None, "invalid JSON", False, True),
                ("Nodeguard created only config directory", "install-control-plane",
                 ("worker", "/etc/sandbox-nodeguard"), empty, False, False),
                ("Nodeguard data directory present as dangling link", "upgrade",
                 ("worker", "/var/lib/sandbox-nodeguard"), empty, False, False),
                ("enrolled worker", "install-control-plane",
                 ("worker", "/var/lib/sandbox-nodeguard/initialized.json"), empty, False, False),
                ("partial Nodeguard install", "upgrade",
                 ("worker", "/etc/sandbox-nodeguard/config.json"), empty, False, False),
            ]
            env = {**os.environ, "ANSIBLE_HOME": str(root / "home"), "ANSIBLE_LOCAL_TEMP": str(root / "local"),
                   "ANSIBLE_REMOTE_TEMP": str(root / "remote"), "ANSIBLE_PIPELINING": "true", "ANSIBLE_NOCOLOR": "1"}
            for name, command, footprint, response, allowed, should_query in cases:
                with self.subTest(name=name):
                    marker = None
                    if footprint:
                        host, path = footprint
                        marker = root / host / path.lstrip("/")
                        marker.parent.mkdir(parents=True, exist_ok=True)
                        if path == "/etc/sandbox-nodeguard":
                            marker.mkdir()
                        elif path == "/var/lib/sandbox-nodeguard":
                            marker.symlink_to("absent-test-directory")
                        else:
                            marker.touch()
                    reply = Path(str(kubectl) + ".reply")
                    calls = Path(str(kubectl) + ".calls")
                    if response is not None:
                        reply.write_text(response if isinstance(response, str) else json.dumps(response))
                    try:
                        result = subprocess.run([sys.executable, "-m", "ansible.cli.playbook", "-i", str(inv),
                            str(nodeguard_play if command == "nodeguard" else play), *command_args[command]],
                            text=True, capture_output=True, env=env, timeout=60)
                        self.assertEqual(result.returncode, 0 if allowed else 2, result.stdout + result.stderr)
                        self.assertEqual(calls.read_text() if calls.exists() else "", "first\n" if should_query else "")
                    finally:
                        if marker:
                            shutil.rmtree(root / host)
                        reply.unlink(missing_ok=True)
                        calls.unlink(missing_ok=True)
