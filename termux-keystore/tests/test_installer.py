"""Offline tests for the host installer and its Termux-side transaction."""
import base64
import contextlib
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shlex
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


INSTALLER = Path(__file__).resolve().parents[1] / 'install-zephyr-lan.py'
ROOT = INSTALLER.parents[1]
BASELINE = 'e445af2a85ece21c7f5d9312af325082951c30fa'
SOURCES = {'zephyr_wifi.py': 'termux-client/zephyr_wifi.py', 'zephyr-lan': 'termux-keystore/zephyr-lan.py'}
MODES = {'zephyr_wifi.py': 0o600, 'zephyr-lan': 0o700}


def load_installer():
    spec = importlib.util.spec_from_file_location('install_zephyr_lan', INSTALLER)
    assert spec is not None and spec.loader is not None
    installer = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(installer)
    return installer


def sha256(content):
    return hashlib.sha256(content).hexdigest()


def create_file(path, mode, content):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    with os.fdopen(fd, 'wb') as stream:
        stream.write(content)
        if stat.S_IMODE(os.fstat(stream.fileno()).st_mode) != mode:
            os.fchmod(stream.fileno(), mode)


class InstallerCliTests(unittest.TestCase):
    def test_upgrade_has_discoverable_cli(self):
        help_text = subprocess.check_output([sys.executable, '-B', str(INSTALLER), '--help'], text=True)
        self.assertIn('--upgrade', help_text)
        self.assertIn('rerun', help_text)
        self.assertIn('without enrollment', help_text)

    def test_upgrade_rejects_enrollment_options_before_any_adb_call(self):
        for opts in (['--stage-only'], ['--host', '192.0.2.1']):
            with self.subTest(opts=opts):
                installer = load_installer()
                with (patch.object(sys, 'argv', [str(INSTALLER), 'phone', '--upgrade', *opts]),
                      patch.object(installer.subprocess, 'run') as adb,
                      contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as failure):
                    installer.main()
                self.assertEqual(failure.exception.code, 2)
                adb.assert_not_called()

    def test_host_rejects_missing_installed_receipt(self):
        installer = load_installer()
        with self.assertRaisesRegex(SystemExit, 'Missing verified Wi-Fi upgrade readback'):
            installer.upgrade_wifi(lambda argv, data, timeout: [])


# Termux-side installation uses POSIX file ownership, modes, flock and rename.
@unittest.skipUnless(os.name == 'posix', 'Termux transaction tests require POSIX filesystem semantics')
class InstallerTransactionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.previous = {name: subprocess.check_output(['git', 'show', f'{BASELINE}:{relative}'], cwd=ROOT)
                        for name, relative in SOURCES.items()}
        cls.candidate = {name: (ROOT / relative).read_bytes() for name, relative in SOURCES.items()}

    def setUp(self):
        scratch = tempfile.TemporaryDirectory(prefix='zephyr-installer-test-')
        self.addCleanup(scratch.cleanup)
        root = Path(scratch.name)
        self.home = root / 'home'
        self.prefix = root / 'usr'
        self.private = self.home / '.local/lib/zephyr-lan'
        self.launcher = self.prefix / 'bin/zephyr-lan'
        self.module = self.prefix / 'share/zephyr-termux/zephyr_wifi.py'
        self.files = {'zephyr_wifi.py': self.module, 'zephyr-lan': self.launcher}
        self.backup = self.private / 'wifi-upgrade-e445af2.json'
        self.private.mkdir(parents=True, mode=0o700)
        self.launcher.parent.mkdir(parents=True)
        self.module.parent.mkdir(parents=True)
        self.install_fixture(self.previous)
        profile = self.home / '.config/zephyr-lan/profile.json'
        profile.parent.mkdir(parents=True, mode=0o700)
        self.preserved = {
            profile: b'{"version":1,"host":"192.0.2.22","interface":"wlan0","sealed":"'+b'A'*80+b'"}\n',
            profile.parent / '.install-lock': b'',
            self.home / '.config/zephyr-wifi.conf': b'unrelated runtime settings\n',
            self.private / 'zephyr-lan-key.jar': b'unchanged test helper bytes\n',
            self.module.with_name('zephyr_aesgcm.py'): b'unchanged AES module bytes\n',
        }
        for path, data in self.preserved.items():
            create_file(path, 0o400 if path.suffix == '.jar' else 0o600, data)
        self.preserved_stats = {path: (path.stat().st_ino, path.stat().st_mtime_ns, path.stat().st_mode)
                                for path in self.preserved}
        self.installer = load_installer()

    def install_fixture(self, versions):
        for name, content in versions.items():
            path = self.files[name]
            path.unlink(missing_ok=True)
            create_file(path, MODES[name], content)

    def assert_installed(self, versions):
        for name, content in versions.items():
            self.assertEqual(self.files[name].read_bytes(), content)
            self.assertEqual(stat.S_IMODE(self.files[name].stat().st_mode), MODES[name])

    def assert_preserved(self):
        for path, content in self.preserved.items():
            self.assertEqual(path.read_bytes(), content)
            st = path.stat()
            self.assertEqual((st.st_ino, st.st_mtime_ns, st.st_mode), self.preserved_stats[path])

    def assert_backup(self):
        self.assertEqual(stat.S_IMODE(self.backup.stat().st_mode), 0o600)
        record = json.loads(self.backup.read_bytes())
        self.assertEqual({name: base64.b64decode(data) for name, data in record['previous'].items()}, self.previous)
        self.assertEqual(record['candidate'], {name: sha256(content) for name, content in self.candidate.items()})

    def run_transaction(self, *, candidate=None, inject=''):
        # Executed by the local Python, not adb. Optional POSIX fault injection runs only in this subprocess.
        data = {name: [base64.b64encode(content).decode('ascii'), sha256(content)]
                for name, content in (candidate if candidate is not None else self.candidate).items()}
        return subprocess.run([sys.executable, '-B', '-c', inject + self.installer.UPGRADE, str(self.home), str(self.prefix)],
                              input=json.dumps(data).encode('ascii'), capture_output=True, timeout=15)

    def assert_verified(self, result):
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        self.assertEqual(result.stdout.decode().splitlines(), [f'{name} {sha256(data)}' for name, data in self.candidate.items()])

    def launcher_environment(self):
        return {**os.environ, 'HOME': str(self.home), 'PYTHONPATH': str(self.module.parent)}

    def test_cli_upgrades_real_baseline_and_is_idempotent(self):
        # Substitute only the ADB transport. Execute the real host CLI and its real transaction.
        serial = self.installer.DEVICES['phone'][1]
        real_run = subprocess.run

        def fake_adb(argv, *, input, capture_output, timeout):
            self.assertEqual(argv[:5], ['adb', '-s', self.installer.DEVICES['phone'][0], 'shell', '-T'])
            self.assertTrue(capture_output)
            command = argv[5]
            if command == 'getprop ro.serialno':
                return subprocess.CompletedProcess(argv, 0, (serial+'\n').encode(), b'')
            if command == 'getprop ro.build.version.sdk':
                return subprocess.CompletedProcess(argv, 0, b'35\n', b'')
            parsed = shlex.split(command)
            self.assertEqual(parsed[:9], ['run-as', 'com.termux', 'env', 'HOME='+self.installer.HOME,
                                          'PREFIX='+self.installer.PREFIX, 'PATH='+self.installer.PREFIX+'/bin:/system/bin',
                                          self.installer.PREFIX+'/bin/python3', '-B', '-c'])
            self.assertEqual(parsed[10:], [self.installer.HOME, self.installer.PREFIX])
            return real_run([sys.executable, '-B', '-c', parsed[9], str(self.home), str(self.prefix)],
                            input=input, capture_output=True, timeout=timeout)

        out = io.StringIO()
        with (patch.object(self.installer.subprocess, 'run', side_effect=fake_adb) as adb,
              patch.object(sys, 'argv', [str(INSTALLER), 'phone', '--upgrade']), contextlib.redirect_stdout(out)):
            self.installer.main()
            self.assert_installed(self.candidate)
            self.assert_backup()
            tracked = (*self.files.values(), self.backup)
            fingerprints = {p: (p.stat().st_ino, p.stat().st_mtime_ns) for p in tracked}
            self.installer.main()
            self.assertEqual(adb.call_count, 6)
            self.assertEqual({p: (p.stat().st_ino, p.stat().st_mtime_ns) for p in tracked}, fingerprints)

        self.assertEqual(out.getvalue().splitlines(), [f'phone: verified installed {name} {sha256(data)}'
                                                       for name, data in self.candidate.items()]*2)
        self.assertTrue(self.launcher.read_bytes().startswith(b'#!/data/data/com.termux/files/usr/bin/python3\n'))
        # Preload the temporary module before the launcher puts its real installed
        # directory on sys.path. Otherwise this fixture can read live Termux files.
        probe = ('import runpy, sys, zephyr_wifi; '
                 'sys.argv = sys.argv[1:]; runpy.run_path(sys.argv[0], run_name="__main__")')
        launcher_help = subprocess.check_output([sys.executable, '-B', '-c', probe, str(self.launcher), '--help'],
                                                env=self.launcher_environment(), timeout=10)
        self.assertIn(b'--mode', launcher_help)
        self.assert_preserved()

    def test_unknown_live_bytes_refused_without_overwriting_either_file(self):
        for name in self.files:
            with self.subTest(name=name):
                drift = self.previous | {name: b'# unknown local edit\n'}
                self.install_fixture(drift)
                result = self.run_transaction()
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(f'Unrecognized installed bytes for {name}'.encode(), result.stderr)
                self.assert_installed(drift)
                self.assertFalse(self.backup.exists())
                self.assert_preserved()

    def test_malformed_live_modes_and_shebang_fail_before_backup(self):
        self.launcher.unlink()
        create_file(self.launcher, 0o600, self.previous['zephyr-lan'])
        result = self.run_transaction()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b'Unexpected file type, owner, mode or size', result.stderr)
        self.install_fixture(self.previous)
        launcher = self.candidate['zephyr-lan'].replace(b'#!/data/data/com.termux/files/usr/bin/python3', b'#!/bin/python')
        result = self.run_transaction(candidate=self.candidate | {'zephyr-lan': launcher})
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b'Termux Python shebang', result.stderr)
        self.assert_installed(self.previous)
        self.assertFalse(self.backup.exists())

    def test_candidate_outside_installed_size_bounds_never_reaches_live_path(self):
        for content in (b'', b'#' * (1024 * 1024 + 1)):
            with self.subTest(size=len(content)):
                result = self.run_transaction(candidate=self.candidate | {'zephyr_wifi.py': content})
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(b'Unexpected candidate size', result.stderr)
                self.assert_installed(self.previous)
                self.assertFalse(self.backup.exists())

    def test_unjournaled_mixed_versions_are_refused_in_both_directions(self):
        for name in self.files:
            with self.subTest(name=name):
                mixed = self.previous | {name: self.candidate[name]}
                self.install_fixture(mixed)
                result = self.run_transaction()
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(b'Unsafe mixed Wi-Fi versions', result.stderr)
                self.assert_installed(mixed)
                self.assertFalse(self.backup.exists())

    def test_an_upgrade_lock_blocks_another_writer(self):
        fcntl = importlib.import_module('fcntl')

        fd = os.open(self.private, os.O_RDONLY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            result = self.run_transaction()
        finally:
            os.close(fd)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b'Another Wi-Fi upgrade is running', result.stderr)
        self.assert_installed(self.previous)
        self.assertFalse(self.backup.exists())

    def test_retry_completes_real_partial_upgrade_without_rewriting_module(self):
        result = self.run_transaction(inject='''
import os
from pathlib import Path
transaction_replace = os.replace
def stop_before_launcher(source, destination):
    if Path(destination).name == 'zephyr-lan':
        assert Path(destination).is_file()
        os._exit(71)
    transaction_replace(source, destination)
os.replace = stop_before_launcher
''')
        self.assertEqual(result.returncode, 71, result.stderr.decode())
        self.assert_backup()
        partial = self.previous | {'zephyr_wifi.py': self.candidate['zephyr_wifi.py']}
        self.assert_installed(partial)
        module_inode = self.module.stat().st_ino

        other = self.candidate | {'zephyr-lan': self.candidate['zephyr-lan']+b'\n# another release\n'}
        refused = self.run_transaction(candidate=other)
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn(b'rerun with the original release bytes', refused.stderr)
        self.assert_installed(partial)

        self.assert_verified(self.run_transaction())
        self.assert_installed(self.candidate)
        self.assertEqual(self.module.stat().st_ino, module_inode)
        self.assert_preserved()

    def test_old_launcher_remains_a_legacy_client_in_the_mixed_state(self):
        self.install_fixture({'zephyr_wifi.py': self.candidate['zephyr_wifi.py']})
        # Run the real old launcher and new session code without Android, TLS keys, or a board.
        script = r'''
import runpy, sys
import zephyr_wifi  # Load from the fixture PYTHONPATH before running the installed entry point.
from contextlib import nullcontext
from types import SimpleNamespace
from unittest.mock import patch

sys.argv = sys.argv[1:]
main = runpy.run_path(sys.argv[0])['main']
launcher = main.__globals__
wifi = launcher['zephyr_wifi']
launcher['live_interface'] = lambda interface, host: (interface, '192.0.2.1/24')
launcher['keytool'] = lambda operation, sealed: bytes(32)
sent = []
prompts = iter([b'esp-', b'idf> ', b'zephyr> ', b'\r\nesp-idf> '])
tls = SimpleNamespace(version=lambda: 'TLSv1.2', cipher=lambda: (wifi.CIPHER,), sendall=sent.append,
                      recv=lambda size: next(prompts))
wifi.connect = lambda args: nullcontext(None)
wifi.tls_context = lambda psk, identity: SimpleNamespace(wrap_socket=lambda sock: nullcontext(tls))
with (patch.object(sys.stdin, 'isatty', return_value=True), patch.object(sys.stdout, 'isatty', return_value=True),
      patch('builtins.input', side_effect=['board ping mixed', EOFError]) as inputs):
    assert main() == 0, sent
    assert [call.args for call in inputs.call_args_list] == [('esp-idf> ',), ('esp-idf> ',)]
assert sent == [b'board ping mixed\n'], sent
'''
        result = subprocess.run([sys.executable, '-B', '-c', script, str(self.launcher)],
                                capture_output=True, env=self.launcher_environment(), timeout=15)
        self.assertEqual(result.returncode, 0, result.stderr.decode())

    def test_failed_module_readback_never_publishes_new_launcher(self):
        result = self.run_transaction(inject='''
import os
from pathlib import Path
transaction_replace = os.replace
def corrupt_published_module(source, destination):
    transaction_replace(source, destination)
    if Path(destination).name == 'zephyr_wifi.py':
        Path(destination).write_bytes(b'not the candidate')
os.replace = corrupt_published_module
''')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b'Wi-Fi upgrade readback failed', result.stderr)
        self.assertEqual(result.stdout, b'')
        self.assertEqual(self.launcher.read_bytes(), self.previous['zephyr-lan'])
        self.assert_backup()
        self.assert_preserved()

    def test_same_new_install_without_backup_is_left_alone(self):
        self.install_fixture(self.candidate)
        original = {name: path.stat().st_ino for name, path in self.files.items()}
        self.assert_verified(self.run_transaction())
        self.assert_installed(self.candidate)
        self.assertEqual({name: path.stat().st_ino for name, path in self.files.items()}, original)
        self.assertFalse(self.backup.exists())


if __name__ == '__main__':
    unittest.main()
