"""Optional actual Xray authorization test; all listeners and targets are loopback-only."""
import contextlib
import http.client
import json
import os
import socket
import subprocess
import tempfile
import threading
import time
import unittest
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from xray_sync import candidate

XRAY = os.environ.get('ROUGE_TEST_XRAY')

def port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]

class Echo(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b'local-acceptance')
    def log_message(self, *_):
        pass

@unittest.skipUnless(XRAY, 'set ROUGE_TEST_XRAY to a staging Xray binary')
class LoopbackXray(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.target = ThreadingHTTPServer(('127.0.0.1', 0), Echo)
        worker = threading.Thread(target=self.target.serve_forever, daemon=True)
        worker.start()
        self.addCleanup(self.target.server_close)
        self.addCleanup(self.target.shutdown)
        self.target_url = f'http://127.0.0.1:{self.target.server_port}/check'
        self.vpn_port = port()
        self.shared = str(uuid.uuid4())
        self.rows = [{'id': i, 'vpn_uuid': str(uuid.uuid4()), 'revoked': None} for i in (1, 2)]
        self.config = {
            'log': {'loglevel': 'warning'},
            'inbounds': [{'tag': 'vpn', 'listen': '127.0.0.1', 'port': self.vpn_port,
                          'protocol': 'vless', 'settings': {'decryption': 'none',
                          'clients': [{'id': self.shared, 'email': 'legacy'}]}}],
            'outbounds': [{'protocol': 'freedom', 'tag': 'direct'}]
        }

    @contextlib.contextmanager
    def run_xray(self, name, config, listen_port):
        path = self.root / (name + '.json')
        path.write_text(json.dumps(config))
        subprocess.run([XRAY, 'run', '-test', '-config', str(path)], check=True,
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=15)
        log = self.root / (name + '.log')
        with log.open('wb') as output:
            process = subprocess.Popen([XRAY, 'run', '-config', str(path)], stdout=output,
                                       stderr=subprocess.STDOUT)
            try:
                for _ in range(100):
                    if process.poll() is not None:
                        self.fail('Xray exited: '+log.read_text(errors='replace')[-1000:])
                    try:
                        with socket.create_connection(('127.0.0.1', listen_port), timeout=.2):
                            break
                    except OSError:
                        time.sleep(.05)
                else:
                    self.fail('Loopback Xray listener did not start')
                yield
            finally:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)

    def access(self, key):
        proxy_port = port()
        client = {
            'log': {'loglevel': 'warning'},
            'inbounds': [{'listen': '127.0.0.1', 'port': proxy_port,
                          'protocol': 'http', 'settings': {}}],
            'outbounds': [{'protocol': 'vless', 'settings': {'vnext': [
                {'address': '127.0.0.1', 'port': self.vpn_port,
                 'users': [{'id': key, 'encryption': 'none'}]}
            ]}}]
        }
        with self.run_xray('client', client, proxy_port):
            connection = http.client.HTTPConnection('127.0.0.1', proxy_port, timeout=3)
            try:
                connection.request('GET', self.target_url)
                response = connection.getresponse()
                return response.status == 200 and response.read() == b'local-acceptance'
            except (OSError, http.client.HTTPException):
                return False
            finally:
                connection.close()

    def test_shared_and_personal_authentication_and_revocation(self):
        configured = candidate(self.config, self.rows, 'vpn')
        with self.run_xray('server', configured, self.vpn_port):
            self.assertTrue(self.access(self.shared))
            self.assertTrue(self.access(self.rows[0]['vpn_uuid']))
            self.assertTrue(self.access(self.rows[1]['vpn_uuid']))
            stats = subprocess.check_output([XRAY, 'api', 'statsquery',
              '--server=127.0.0.1:10085', '-pattern', 'user>>>rouge-rv-'], timeout=10)
            counters = json.loads(stats).get('stat', [])
            self.assertTrue(any(x.get('name','').startswith('user>>>rouge-rv-1>>>traffic>>>') and int(x.get('value',0))>0 for x in counters))
        self.rows[0]['revoked'] = 'now'
        modified = candidate(configured, self.rows, 'vpn')
        with self.run_xray('server-revoked', modified, self.vpn_port):
            self.assertFalse(self.access(self.rows[0]['vpn_uuid']))
            self.assertTrue(self.access(self.rows[1]['vpn_uuid']))
            self.assertTrue(self.access(self.shared))
