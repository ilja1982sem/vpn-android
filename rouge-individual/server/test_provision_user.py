import json
import os
import tempfile
import unittest
from contextlib import closing, ExitStack
from pathlib import Path
from unittest.mock import patch, Mock
import provision_user as pu
import release_control as rc
from activation import schema, confirmed
from gateway import authorize
from registry import connect, create, lookup
from xray_sync import candidate


class ProvisionTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.root = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        for name in ('base', 'downloads', 'sign'):
            (self.root / name).mkdir()
        self.db = self.root / 'db.sqlite'
        self.config = self.root / 'config.json'
        self.legacy = {'id': '00000000-0000-4000-8000-000000000099', 'email': 'legacy'}
        self.tag = 'rouge-vless-live'
        self.patches = {
            'BASE': self.root / 'base', 'DOWNLOADS': self.root / 'downloads',
            'SIGN': self.root / 'sign', 'DB': self.db, 'XRAY': self.config,
            'live_probe': Mock(), 'wait_for_download_health': Mock(),
            'web_permissions': Mock(),
        }
        for k, v in self.patches.items():
            self.stack.enter_context(patch.object(rc, k, v))
        (rc.BASE / 'activated').write_text('{}')
        (rc.SIGN / 'android.pass').write_text('synthetic-password')
        self.original = {'inbounds': [{'protocol': 'vless', 'tag': self.tag, 'port': 443,
                                      'settings': {'clients': [self.legacy]}}]}
        self.config.write_text(json.dumps(self.original))
        with closing(connect(self.db)) as db:
            self.old_id, self.old_token = create(db, 'Existing user')
        self.deploys = []
        self.mock_deploy(rc, self.tag)
        self.deploys.clear()
        self.stack.enter_context(patch.object(pu, 'verify_release',
            return_value=(rc.BASE/'signed-template.apk', '2.3.22', '0.3.15')))
        self.stack.enter_context(patch.object(pu, 'db_ownership'))
        self.stack.enter_context(patch.object(pu, 'apply_registry', side_effect=self.mock_deploy))
        self.stack.enter_context(patch('deploy.inspect_process'))
        self.stack.enter_context(patch('deploy.service_state'))
        self.signer = self.stack.enter_context(patch('personalize_android.publish_release',
                                                   side_effect=self.mock_sign))

    def mock_deploy(self, controller, tag):
        self.deploys.append(tag)
        with closing(connect(self.db)) as db, db:
            schema(db)
            rows = list(db.execute('SELECT * FROM users ORDER BY id'))
            config = candidate(json.loads(self.config.read_text()), rows, tag)
            self.config.write_text(json.dumps(config))
            db.execute('DELETE FROM deployed')
            db.execute('DELETE FROM deployment_gate')
            db.executemany('INSERT INTO deployed(user_id,vpn_uuid) VALUES (?,?)',
                           [(row['id'],row['vpn_uuid']) for row in rows if row['revoked'] is None])
            db.execute('INSERT INTO deployment_gate VALUES (1,?)', ('f'*32,))

    def mock_sign(self, template, stage, identifier, key, keystore, alias):
        self.assertIn('ROUGE_KS_PASS', os.environ)
        for name in (f'android-{identifier}.apk', f'android-{identifier}-22.apk',
                     f'android-{identifier}-latest.json'):
            (stage / name).write_bytes(b'synthetic')

    def test_issue_real_routes_and_preserve_existing(self):
        receipt = pu.provision(rc, 'Новый клиент')
        result = json.loads(receipt.read_text())
        self.assertEqual(result['id'], 'RV0002')
        self.assertEqual(receipt.stat().st_mode & 0o777, 0o600)
        self.assertEqual(len(self.deploys), 1)
        token = result['android'].split('/')[-2]
        self.assertEqual(result['windows'].split('/')[-2], token)
        with closing(connect(self.db)) as db:
            row = lookup(db, token)
            self.assertTrue(confirmed(db, row))
            self.assertNotEqual(token, self.old_token)
            self.assertEqual(authorize(db, '/install/'+token+'/android', 'HEAD')[0], 'android-2.apk')
            self.assertEqual(authorize(db, '/install/'+token+'/windows', 'HEAD')[0], 'windows.exe')
            self.assertTrue(confirmed(db, lookup(db, self.old_token)))
        self.assertIn(self.legacy, pu.live_clients(json.loads(self.config.read_text()))[1])
        self.assertNotIn('ROUGE_KS_PASS', os.environ)

    def test_duplicate_label_does_not_change_live_state(self):
        with self.assertRaises(ValueError):
            pu.provision(rc, 'Existing user')
        self.assertEqual(self.deploys, [])
        self.signer.assert_not_called()

    def test_signing_failure_never_deploys_or_issues_links(self):
        self.signer.side_effect = RuntimeError('Signing failed')
        with self.assertRaises(RuntimeError):
            pu.provision(rc, 'New')
        self.assertEqual(self.deploys, [])
        self.assertEqual(list((rc.BASE/'issued').iterdir()), [])
        with closing(connect(self.db)) as db:
            self.assertIsNotNone(db.execute('SELECT revoked FROM users WHERE id=2').fetchone()[0])
            self.assertTrue(confirmed(db, lookup(db, self.old_token)))

    def test_health_failure_revokes_only_new_identity_and_rolls_back(self):
        rc.wait_for_download_health.side_effect = RuntimeError('Bad new link')
        with self.assertRaises(RuntimeError):
            pu.provision(rc, 'New')
        self.assertEqual(self.deploys, [self.tag, self.tag])
        self.assertEqual(list(rc.DOWNLOADS.iterdir()), [])
        self.assertEqual(list((rc.BASE/'issued').iterdir()), [])
        with closing(connect(self.db)) as db:
            self.assertIsNotNone(db.execute('SELECT revoked FROM users WHERE id=2').fetchone()[0])
            self.assertTrue(confirmed(db, lookup(db, self.old_token)))
        clients = pu.live_clients(json.loads(self.config.read_text()))[1]
        self.assertEqual(len(clients), 2)
        self.assertIn(self.legacy, clients)

    def test_invalid_label(self):
        for label in ('', ' ', 'x'*121, 'test\nname'):
            with self.subTest(label=label), self.assertRaises(ValueError):
                pu.validate_label(label)


if __name__ == '__main__':
    unittest.main()
