#!/usr/bin/env python3
"""Exercise the installer binary tasks in a disposable root-owned Linux tree.

Run as container root with ansible-playbook and PyYAML available. Use --assets
to check a particular checkout and --workspace to retain fixtures for UID probes.
"""
import argparse
import configparser
import hashlib
import json
import os
import shlex
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml


def in_node(root, path):
    value = Path(path)
    if not value.is_absolute() or '..' in value.parts:
        raise ValueError(f'expected absolute node path: {path}')
    return root / value.relative_to('/')


def binary_tasks(assets, root):
    play = yaml.safe_load((assets / 'install.yaml').read_text())[0]
    pre = play['pre_tasks']
    selected = []
    for index, task in enumerate(pre):
        if task.get('register') == 'guard_opt':
            selected.extend(pre[index:index + 2])
    tasks = play['tasks']
    verify = next(i for i, task in enumerate(tasks) if task.get('register') == 'guard_binary')
    selected.extend(tasks[:verify + 2])
    guest_check = tasks[verify + 2]
    assert guest_check['ansible.builtin.command']['argv'][1:] == ['--check-kata-guest']
    selected.append(guest_check)
    initialize = next(task for task in tasks if '--initialize-journal' in
                      task.get('ansible.builtin.command', {}).get('argv', []))
    selected.append(initialize)
    # Relocate only node paths. Module options, modes, identities, checksums,
    # assertions and install order are the same ones used in the production play.
    for task in selected:
        if 'loop' in task:
            task['loop'] = [str(in_node(root, path)) for path in task['loop']]
        for module, field in [('file', 'path'), ('copy', 'dest'), ('stat', 'path')]:
            args = task.get(f'ansible.builtin.{module}')
            if args and args[field] != '{{ item }}':
                args[field] = str(in_node(root, args[field]))
    for command in (guest_check, initialize):
        argv = command['ansible.builtin.command']['argv']
        argv[0] = str(in_node(root, argv[0]))
    return selected


def identity(path):
    info = path.stat()
    return info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)


def check_case(assets, workspace, case):
    root = workspace / case
    root.mkdir(mode=0o755)
    shared = root / 'usr/local/libexec'
    private = root / 'opt/sandbox-nodeguard'
    binary = private / 'sandbox-nodeguard'
    helper = shared / 'other-helper'
    source = workspace / 'nodeguard-fixture'
    has_helper = case in ('existing', 'linked-private', 'linked-binary')
    for parent in ['etc', 'var/lib', 'usr/local']:
        (root / parent).mkdir(parents=True)
    if case != 'missing-opt':
        private.parent.mkdir()
    if case == 'writable-opt':
        private.parent.chmod(0o775)
    if has_helper:
        shared.mkdir(mode=0o755)
        helper.write_text('#!/bin/sh\necho helper-ok\n')
        helper.chmod(0o755)
        original = (identity(shared), identity(helper), helper.read_bytes())
        assert subprocess.check_output([helper], text=True).strip() == 'helper-ok'
    if case == 'linked-private':
        private.symlink_to(shared, target_is_directory=True)
    if case in ('linked-binary', 'different-release', 'interrupted'):
        private.mkdir(mode=0o700)
        if case == 'linked-binary':
            binary.symlink_to(shared, target_is_directory=True)
        else:
            binary.write_bytes(source.read_bytes() if case == 'interrupted' else b'previous release')
            binary.chmod(0o700)

    selected = binary_tasks(assets, root)
    play = [{'hosts': 'localhost', 'gather_facts': False, 'tasks': selected, 'vars': {
        'ansible_python_interpreter': sys.executable,
        'sandbox_nodeguard_settings': {'binary_file': str(source),
                                      'binary_sha256': hashlib.sha256(source.read_bytes()).hexdigest()},
    }}]
    playbook = root / 'install.json'
    playbook.write_text(json.dumps(play))
    run = subprocess.run(['ansible-playbook', '-i', 'localhost,', '-c', 'local', str(playbook)],
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    if has_helper:
        assert helper.is_file(), f'{case}: installer removed shared helper'
        assert (identity(shared), identity(helper), helper.read_bytes()) == original, (
            f'{case}: installer changed shared helper or parent: {identity(shared)}, {identity(helper)}')
        assert subprocess.check_output([helper], text=True).strip() == 'helper-ok'
    else:
        assert not shared.exists(), f'{case}: installer created shared libexec'
    if case == 'guest-drift':
        assert run.returncode != 0 and (private / 'guest-checked').exists(), run.stdout
        assert not (private / 'initialized-path').exists(), run.stdout
        return
    if case not in ('existing', 'absent', 'interrupted'):
        assert run.returncode != 0, f'{case}: installation succeeded'
        assert not (root / 'etc/sandbox-nodeguard').exists(), run.stdout
        if case in ('linked-private', 'linked-binary'):
            link = private if case == 'linked-private' else binary
            assert link.is_symlink() and link.readlink() == shared and list(shared.iterdir()) == [helper], run.stdout
        elif case == 'missing-opt':
            assert not private.parent.exists(), run.stdout
        elif case == 'different-release':
            assert binary.read_bytes() == b'previous release' and identity(binary) == (0, 0, 0o700), run.stdout
        else:
            assert identity(private.parent) == (0, 0, 0o775) and not private.exists(), run.stdout
        return
    assert run.returncode == 0, run.stdout
    unit = configparser.ConfigParser(interpolation=None)
    unit.read(assets / 'sandbox-nodeguard.service')
    executable, *options = shlex.split(unit['Service']['ExecStart'])
    assert binary == in_node(root, executable) and binary.read_bytes() == source.read_bytes()
    assert (private / 'guest-checked').exists()
    assert (private / 'initialized-path').read_text().strip() == str(binary)
    assert identity(binary) == (0, 0, 0o700) and identity(private) == (0, 0, 0o700)
    assert options == ['--config', '/etc/sandbox-nodeguard/config.json']
    assert subprocess.check_output([binary, *options], text=True).strip() == 'service-ok'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--assets', type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument('--workspace', type=Path, help='retain fixtures in a new directory')
    args = parser.parse_args()
    if sys.platform != 'linux' or os.geteuid() != 0:
        parser.error('requires disposable Linux container root')
    with tempfile.TemporaryDirectory(prefix='nodeguard-install-') as temporary:
        workspace = Path(temporary) if args.workspace is None else args.workspace.resolve()
        if args.workspace:
            workspace.mkdir(mode=0o755)
        workspace.chmod(0o755)
        (workspace / 'nodeguard-fixture').write_text(
            '#!/bin/sh\ncase "$1" in\n'
            '--check-kata-guest) touch "${0%/*}/guest-checked"; case "$0" in */guest-drift/*) exit 61;; esac;;\n'
            '--initialize-journal) echo "$0" > "${0%/*}/initialized-path";;\n'
            '--config) echo service-ok;;\n*) exit 2;;\nesac\n')
        for case in ['existing', 'absent', 'interrupted', 'guest-drift', 'different-release',
                     'linked-private', 'linked-binary', 'missing-opt', 'writable-opt']:
            check_case(args.assets.resolve(), workspace, case)
            print(f'PASS {case}', flush=True)


if __name__ == '__main__':
    main()
