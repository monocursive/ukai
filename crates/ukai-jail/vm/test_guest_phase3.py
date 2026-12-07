"""Unit tests for Phase 3 guest.py features: PolicyCarry, VsockProxyForwarder,
attempt config.toml staging, --isolate overlay export, and PTY helpers."""

import base64
import json
import os
import pwd
import socket
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

import guest


class PolicyCarryCommandTests(unittest.TestCase):
    def test_run_command_renders_phase3_policy_carry(self):
        policy = {
            'observe': 'on',
            'workspace_mode': 'isolated',
            'cwd': 'sub/dir',
            'deny_read': ['secrets', '.env'],
            'read_only': ['docs'],
            'protected_coverage': 'existing_and_root',
            'limits': [
                {'key': 'mem', 'value': '268435456', 'required': True},
                {'key': 'pids', 'value': '16', 'required': True},
                {'key': 'cpu', 'value': '50', 'required': True},
            ],
            'env': [['LANG', 'en_US.UTF-8'], ['TERM', 'xterm-256color']],
            'commands': {'deny': ['rm -rf /'], 'forbid': ['sudo']},
            'toolchains': ['rust'],
        }
        cmd = guest.run_command(
            'agent',
            [b'/bin/sh', b'-c', b'echo hi'],
            3600,
            workspace='/mnt/workspace',
            evidence='/run/ukai-vm/evidence',
            allow_hosts=['api.example.com'],
            policy=policy,
            pty={'rows': 40, 'cols': 120},
        )
        self.assertIn(b'wall=3600s', cmd)
        self.assertNotIn(b'mem=512MiB', cmd)
        self.assertNotIn(b'pids=64', cmd)
        self.assertIn(b'mem=268435456', cmd)
        self.assertIn(b'pids=16', cmd)
        self.assertIn(b'cpu=50', cmd)
        self.assertIn(b'--isolate', cmd)
        self.assertIn(b'--observe', cmd)
        self.assertIn(b'on', cmd)
        self.assertIn(b'--deny-read', cmd)
        self.assertIn(b'secrets', cmd)
        self.assertIn(b'--ro', cmd)
        self.assertIn(b'docs', cmd)
        self.assertIn(b'--toolchain', cmd)
        self.assertIn(b'rust', cmd)
        self.assertIn(b'--terminal', cmd)
        self.assertIn(b'auto', cmd)
        self.assertIn(b'--allow-host', cmd)
        self.assertIn(b'api.example.com', cmd)

    def test_run_command_build_isolated_adds_rw_workspace(self):
        cmd = guest.run_command(
            'build',
            [b'/bin/true'],
            60,
            workspace='/mnt/workspace',
            evidence='/run/ukai-vm/evidence',
            policy={'workspace_mode': 'isolated', 'limits': [{'key': 'mem', 'value': '512MiB', 'required': True}]},
        )
        self.assertIn(b'--isolate', cmd)
        self.assertIn(b'--rw', cmd)
        self.assertIn(b'/mnt/workspace', cmd)
        self.assertIn(b'--terminal', cmd)
        self.assertIn(b'detach', cmd)

    def test_validate_run_and_phase3_extensions(self):
        argv = [base64.b64encode(b'/bin/true').decode()]
        # Legacy request without policy still enforces 300s ceiling.
        with self.assertRaises(guest.Refusal):
            guest.validate_run({'profile': 'tool', 'wall_seconds': 301, 'argv': argv}, True)
        # With policy, 24h wall is accepted.
        profile, wall, _, _, _ = guest.validate_run(
            {'profile': 'tool', 'wall_seconds': 86400, 'argv': argv, 'policy': {}}, True
        )
        self.assertEqual((profile, wall), ('tool', 86400))
        # Build on live share without isolate refuses; with isolate passes.
        with self.assertRaises(guest.Refusal):
            guest.validate_run({'profile': 'build', 'wall_seconds': 30, 'argv': argv}, True)
        guest.validate_run(
            {'profile': 'build', 'wall_seconds': 30, 'argv': argv, 'policy': {'workspace_mode': 'isolated'}},
            True,
        )

        # Reject private key in ca_pem
        with self.assertRaises(guest.Refusal):
            guest.validate_phase3_extensions(
                {
                    'host_proxy': {
                        'vsock_port': 1025,
                        'ca_pem': '-----BEGIN CERTIFICATE-----\n-----BEGIN PRIVATE KEY-----',
                    }
                },
                'agent',
                None,
            )
        # Reject non-vault placeholder
        with self.assertRaises(guest.Refusal):
            guest.validate_phase3_extensions(
                {'host_proxy': {'vsock_port': 1025, 'env': [['API_KEY', 'sk-raw-secret']]}},
                'agent',
                None,
            )
        # Reject leaked host socket_path
        with self.assertRaises(guest.Refusal):
            guest.validate_phase3_extensions(
                {'host_proxy': {'vsock_port': 1025, 'socket_path': '/tmp/host.sock'}},
                'agent',
                None,
            )
        # Reject LD_PRELOAD in carried env
        with self.assertRaises(guest.Refusal):
            guest.validate_phase3_extensions(
                {'policy': {'env': [['LD_PRELOAD', '/tmp/evil.so']]}},
                'tool',
                None,
            )
        # Reject traversal in deny_read
        with self.assertRaises(guest.Refusal):
            guest.validate_phase3_extensions(
                {'policy': {'deny_read': ['../outside']}},
                'tool',
                None,
            )
        # Reject out-of-bounds PTY size
        with self.assertRaises(guest.Refusal):
            guest.validate_phase3_extensions({'pty': {'rows': 0, 'cols': 80}}, 'tool', None)


class AttemptConfigAndOverlayTests(unittest.TestCase):
    def test_stage_attempt_config_writes_jail_sections_and_clears(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg_dir = Path(tmp) / 'config'
            account = pwd.getpwuid(os.getuid())
            with mock.patch.object(guest, 'CONFIG_DIR', cfg_dir), \
                 mock.patch.object(guest, 'SECRETS', str(Path(tmp) / 'creds')), \
                 mock.patch.object(guest, 'HOST_PROXY_ROOT', str(Path(tmp) / 'hp')):
                guest._stage_attempt_config(
                    {
                        'protected_coverage': 'existing_and_root',
                        'commands': {'deny': ['git push --force'], 'forbid': ['rm -rf /']},
                    },
                    account,
                )
                cfg = cfg_dir / 'config.toml'
                self.assertTrue(cfg.is_file())
                text = cfg.read_text()
                self.assertIn('[jail.filesystem]', text)
                self.assertIn('protected_coverage = "existing_and_root"', text)
                self.assertIn('[jail.commands]', text)
                self.assertIn('git push --force', text)
                guest.clear_attempt_files()
                self.assertFalse(cfg.exists())

    def test_overlay_export_returns_manifest_patch_and_upper_regular_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            attempt_id = 'att_00000000-0000-4000-8000-000000000001'
            attempt_dir = Path(tmp) / 'attempts' / attempt_id
            upper_sub = attempt_dir / 'overlay' / 'upper' / 'src'
            upper_sub.mkdir(parents=True)
            (attempt_dir / 'overlay.json').write_text('{"schema":"ukai.jail.overlay/1"}')
            (attempt_dir / 'overlay.patch').write_text('--- a/f\n+++ b/f\n')
            script = upper_sub / 'run.sh'
            script.write_bytes(b'#!/bin/sh\necho ok\n')
            os.chmod(script, 0o755)
            # Symlink inside upper must be skipped safely, never dereferenced.
            os.symlink('/etc/hosts', attempt_dir / 'overlay' / 'upper' / 'link')

            receipt_bytes = json.dumps({'attempt_id': attempt_id}).encode()
            exported = guest.overlay_export(receipt_bytes, tmp)
            by_path = {p: (exe, data) for p, exe, data in exported}
            self.assertIn('overlay.json', by_path)
            self.assertIn('overlay.patch', by_path)
            self.assertIn('upper/src/run.sh', by_path)
            self.assertTrue(by_path['upper/src/run.sh'][0])
            self.assertNotIn('upper/link', by_path)


class VsockProxyForwarderTests(unittest.TestCase):
    def test_vsock_proxy_forwarder_relays_stream_and_stages_public_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            upstream_path = Path(tmp) / 'upstream.sock'
            upstream = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            upstream.bind(str(upstream_path))
            upstream.listen(4)

            def echo_once():
                conn, _ = upstream.accept()
                try:
                    data = conn.recv(4096)
                    conn.sendall(b'ECHO:' + data)
                finally:
                    conn.close()

            worker = threading.Thread(target=echo_once, daemon=True)
            worker.start()

            hp_dir = Path(tmp) / 'hp'
            account = pwd.getpwuid(os.getuid())
            spec = {
                'vsock_port': 1025,
                'ca_pem': '-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n',
                'env': [['UKAI_VAULT_API', 'vault:att_1:api']],
            }
            with mock.patch.object(guest, 'HOST_PROXY_ROOT', str(hp_dir)), \
                 mock.patch.dict(os.environ, {'UKAI_VM_TEST_PROXY_UPSTREAM': str(upstream_path)}):
                fwd = guest.VsockProxyForwarder(spec, account)
                try:
                    self.assertTrue(fwd.ca_path.is_file())
                    self.assertIn('BEGIN CERTIFICATE', fwd.ca_path.read_text())
                    self.assertEqual(
                        json.loads(fwd.placeholders_path.read_text()),
                        [['UKAI_VAULT_API', 'vault:att_1:api']],
                    )
                    client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                    client.settimeout(3.0)
                    client.connect(str(fwd.socket_path))
                    client.sendall(b'CONNECT api.example.com:443 HTTP/1.1\r\n\r\n')
                    client.shutdown(socket.SHUT_WR)
                    reply = client.recv(4096)
                    client.close()
                    self.assertEqual(reply, b'ECHO:CONNECT api.example.com:443 HTTP/1.1\r\n\r\n')
                finally:
                    fwd.stop()
                    upstream.close()
            worker.join(timeout=2.0)


if __name__ == '__main__':
    unittest.main()
