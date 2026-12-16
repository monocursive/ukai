"""Offline checks for the separately opted-in hosted provider tests."""

import json
import tempfile
import tomllib
import unittest
from pathlib import Path
from unittest.mock import patch

from hosted_agents import hosted_profile, read_credential
from native import Refused


class HostedTests(unittest.TestCase):
    def test_openai_responses_only_for_opencode(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            source = root / 'never-a-real-key'
            with self.assertRaises(Refused):
                hosted_profile(root, 'claude', source, 'synthetic', 'openai')
            host, args = hosted_profile(root, 'opencode', source, 'synthetic', 'openai')
            profile = tomllib.loads((root / 'cfg/launch/opencode.toml').read_text())
            self.assertEqual(host, 'api.openai.com')
            self.assertEqual(profile['network']['allow'], [host])
            cred = profile['credentials']['local']
            self.assertEqual(cred['env'], 'OPENAI_API_KEY')
            self.assertEqual(cred['hosts'], ['https://' + host])
            self.assertEqual(cred['paths'], ['/v1/responses'])
            self.assertEqual(cred['header'], {'name': 'authorization', 'prefix': 'Bearer '})
            self.assertFalse(cred['allow_plaintext'])
            self.assertIn('openai/gpt-5.4-mini', args)
            self.assertNotIn(str(source), json.dumps(args))

    def test_unsupported_client_cannot_reach_a_provider(self):
        with tempfile.TemporaryDirectory() as d, self.assertRaises(Refused):
            hosted_profile(Path(d), 'codex', Path(d) / 'unused', 'synthetic task')

    def test_api_origin_and_path_are_fixed(self):
        for name in ('claude', 'opencode'):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as d:
                root = Path(d)
                source = root / 'not-an-actual-secret'
                host, args = hosted_profile(root, name, source, 'synthetic task')
                profile = tomllib.loads((root / 'cfg/launch' / (name + '.toml')).read_text())
                expected = 'api.anthropic.com'
                self.assertEqual(host, expected)
                self.assertEqual(profile['network']['allow'], [expected])
                self.assertEqual(profile['state'], 'attempt')
                self.assertEqual(profile['credentials']['local']['source'], str(source))
                cred = profile['credentials']['local']
                self.assertFalse(cred['allow_plaintext'])
                self.assertEqual(cred['hosts'], ['https://' + expected])
                self.assertEqual(cred['paths'], ['/v1/messages'])
                self.assertNotIn(str(source), json.dumps(args))
                self.assertFalse(source.exists())

    def test_only_a_private_named_credential(self):
        with tempfile.TemporaryDirectory() as d, patch.object(Path, 'home', return_value=Path(d)):
            path = Path(d) / '.config/ukai/credentials/test'
            path.parent.mkdir(parents=True)
            path.write_text('inventory-fixture-value')
            path.chmod(0o644)
            with self.assertRaises(Refused):
                read_credential('test')
            with self.assertRaises(Refused):
                read_credential('../test')
            path.chmod(0o600)
            path.with_name('alias').symlink_to(path)
            with self.assertRaises(OSError):
                read_credential('alias')
            self.assertEqual(read_credential('test'), (path, 'inventory-fixture-value'))
