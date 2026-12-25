import json
import sqlite3
import tempfile
import unittest
import uuid
from pathlib import Path
from unittest.mock import patch

from activation import activate, schema
from deploy import apply, one_config_argument, verify_running, wait_for_running
from registry import connect, create, now
from xray_sync import ADOPT_TAG

GEN = 'a' * 32

def fake_deploy(db, path):
    path.write_text(json.dumps({'inbounds': [
        {'tag': 'vpn', 'protocol': 'vless', 'settings': {'clients': [{'id': str(uuid.uuid4())}]}}
    ]}))
    apply(db, path, 'vpn', lambda p: json.loads(p.read_text()), lambda expected: GEN)

class Deploy(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.path = self.root / 'config.json'
        self.db = connect(self.root / 'db')
        self.addCleanup(self.db.close)
        self.i, self.token = create(self.db, 'one')
        self.j, self.other = create(self.db, 'two')
        self.legacy = {'id': str(uuid.uuid4()), 'level': 1}
        self.path.write_text(json.dumps({'inbounds': [
            {'tag': 'vpn', 'protocol': 'vless', 'settings': {'clients': [self.legacy]}}
        ]}))

    def apply(self, restart, validate=lambda p: json.loads(p.read_text())):
        apply(self.db, self.path, 'vpn', validate, restart)

    def test_apply_and_rollback(self):
        self.apply(lambda expected: GEN)
        self.assertEqual(self.db.execute('SELECT count(*) FROM deployed').fetchone()[0], 2)
        old = self.path.read_bytes()
        with self.db:
            self.db.execute('UPDATE users SET revoked=? WHERE id=?', (now(), self.i))
        calls = []
        def fail_once(expected):
            calls.append(expected)
            # A different DB connection sees the durable closed gate before any restart.
            with sqlite3.connect(self.root / 'db') as check:
                self.assertEqual(check.execute('SELECT count(*) FROM deployment_gate').fetchone()[0], 0)
            if len(calls) == 1:
                raise RuntimeError('restart failed')
            return GEN
        with self.assertRaises(RuntimeError):
            self.apply(fail_once)
        self.assertEqual(len(calls), 2)
        self.assertEqual(self.path.read_bytes(), old)
        self.assertIsNone(activate(self.db, self.other, 'windows'))
        self.apply(lambda expected: GEN)
        self.assertEqual(self.db.execute('SELECT user_id FROM deployed').fetchone()[0], self.j)
        self.assertEqual(json.loads(self.path.read_text())['inbounds'][0]['settings']['clients'][0], self.legacy)
        self.assertIsNotNone(activate(self.db, self.other, 'windows'))

    def test_untagged_migration_rollback_restores_exact_legacy_file(self):
        original=json.loads(self.path.read_text())
        inbound=original['inbounds'][0]
        del inbound['tag']
        inbound['port']=443
        self.path.write_text(json.dumps(original))
        old=self.path.read_bytes()
        attempts=[]
        def fail_once(expected):
            attempts.append(expected)
            if len(attempts)==1:
                raise RuntimeError('restart failed')
            return GEN
        with self.assertRaises(RuntimeError):
            apply(self.db,self.path,ADOPT_TAG,lambda p: json.loads(p.read_text()),fail_once,adopt_untagged=True)
        self.assertEqual(self.path.read_bytes(),old)
        self.assertEqual(attempts[-1],old)
        apply(self.db,self.path,ADOPT_TAG,lambda p: json.loads(p.read_text()),lambda _: GEN,adopt_untagged=True)
        migrated=json.loads(self.path.read_text())['inbounds'][0]
        self.assertEqual(migrated['tag'],ADOPT_TAG)
        self.assertEqual(migrated['settings']['clients'][0],self.legacy)

    def test_identical_config_still_requires_verified_restart(self):
        self.apply(lambda expected: GEN)
        calls = []
        self.apply(lambda expected: calls.append(expected) or GEN)
        self.assertEqual(calls, [self.path.read_bytes()])
        with self.assertRaises(RuntimeError):
            self.apply(lambda expected: None)
        self.assertEqual(self.db.execute('SELECT count(*) FROM deployment_gate').fetchone()[0], 0)
        self.assertIsNone(activate(self.db, self.token, 'windows'))

    def test_validation_failure_does_not_replace_or_invalidate_running_config(self):
        self.apply(lambda expected: GEN)
        old = self.path.read_bytes()
        def bad(_):
            raise ValueError('invalid candidate')
        def never(_):
            self.fail('unexpected restart')
        with self.assertRaises(ValueError):
            self.apply(never, bad)
        self.assertEqual(self.path.read_bytes(), old)
        self.assertIsNotNone(activate(self.db, self.token, 'windows'))

    def test_manual_old_rows_are_not_verified(self):
        schema(self.db)
        with self.db:
            self.db.execute('INSERT INTO deployed SELECT id,vpn_uuid FROM users')
        self.assertIsNone(activate(self.db, self.token, 'windows'))

    def test_single_explicit_config_path_required(self):
        for args in (['xray', 'run', '-config', str(self.path)],
                     ['xray', '-c', self.path.name], ['xray', 'run', '--config='+str(self.path)]):
            self.assertEqual(one_config_argument(args, self.root), self.path.resolve())
        for args in (['xray', 'run'], ['xray', 'run', '-confdir', str(self.root)],
                     ['xray','run','-c',str(self.path),'-c',str(self.path)],
                     ['xray','run','-c',str(self.path),'-confdir',str(self.root)]):
            with self.assertRaises(RuntimeError):
                one_config_argument(args, self.root)

    def test_readiness_checks_new_generation_and_stable_config(self):
        expected = self.path.read_bytes()
        state = {'ActiveState':'active','SubState':'running','MainPID':'42','InvocationID':GEN}
        with patch('deploy.service_state', return_value=state), patch('deploy.inspect_process', return_value=GEN):
            self.assertEqual(verify_running(self.path, '/fake/xray', expected, 'b'*32), GEN)
            with self.assertRaises(RuntimeError):
                verify_running(self.path, '/fake/xray', expected, GEN)
            with self.assertRaises(RuntimeError):
                verify_running(self.path, '/fake/xray', b'{}', 'b'*32)
        with patch('deploy.service_state', side_effect=[state, dict(state, MainPID='43')]), patch('deploy.inspect_process', return_value=GEN):
            with self.assertRaises(RuntimeError):
                verify_running(self.path, '/fake/xray', expected, 'b'*32)

    def test_restart_waits_for_xray_exec_and_stats_readiness(self):
        expected = self.path.read_bytes()
        before = 'b'*32
        with patch('deploy.verify_running', side_effect=[
                RuntimeError('Unexpected Xray executable'),
                FileNotFoundError('process changed'),
                RuntimeError('Stats not ready'),
                GEN]) as verify, patch('deploy.time.sleep') as sleep:
            self.assertEqual(wait_for_running(self.path, '/fake/xray', expected, before), GEN)
            self.assertEqual(verify.call_count, 4)
            self.assertEqual(sleep.call_count, 3)

    def test_restart_refuses_persistent_wrong_executable(self):
        expected = self.path.read_bytes()
        with patch('deploy.verify_running', side_effect=RuntimeError('Unexpected Xray executable')), \
                patch('deploy.time.monotonic', side_effect=[0, 0, 1, 21]), patch('deploy.time.sleep'):
            with self.assertRaisesRegex(RuntimeError,'Xray did not become ready'):
                wait_for_running(self.path, '/fake/xray', expected, 'b'*32, timeout=20)

    def test_restart_refuses_changed_config_without_retry(self):
        expected = self.path.read_bytes()
        self.path.write_bytes(b'{}')
        with patch('deploy.verify_running') as verify:
            with self.assertRaisesRegex(RuntimeError,'Xray config changed'):
                wait_for_running(self.path, '/fake/xray', expected, 'b'*32)
            verify.assert_not_called()

    def test_stats_api_required_for_candidate(self):
        self.apply(lambda expected: GEN)
        expected = self.path.read_bytes()
        state = {'ActiveState':'active','SubState':'running','MainPID':'42','InvocationID':GEN}
        with patch('deploy.service_state', return_value=state), patch('deploy.inspect_process', return_value=GEN), patch('deploy.subprocess.check_output', return_value=b'[]'):
            with self.assertRaises(RuntimeError):
                verify_running(self.path, '/fake/xray', expected, 'b'*32)
        with patch('deploy.service_state', return_value=state), patch('deploy.inspect_process', return_value=GEN), patch('deploy.subprocess.check_output', return_value=b'{"stat":[]}') as probe:
            self.assertEqual(verify_running(self.path, '/fake/xray', expected, 'b'*32), GEN)
            self.assertIn('--server=127.0.0.1:10085', probe.call_args.args[0])

if __name__ == '__main__':
    unittest.main()
