import unittest
from release_control import apply_nginx_include

class ReleaseControlTests(unittest.TestCase):
    def test_insert_only_into_existing_https_server(self):
        old=b'server {\n listen 8443 ssl;\n location /legacy/ { root /var/www/legacy; }\n}\n'
        new=apply_nginx_include(old)
        self.assertIn(b'include /etc/nginx/rouge-individual-locations.conf;',new)
        self.assertEqual(new.replace(b'\n include /etc/nginx/rouge-individual-locations.conf;',b''),old)
    def test_refuse_ambiguous_or_existing_locations(self):
        for old in (b'server { listen 80; }',b'listen 8443 ssl;\nlisten 8443 ssl;\n',
                    b'listen 8443 ssl;\ninclude rouge-individual-locations.conf;\n'):
            with self.subTest(old=old),self.assertRaises(RuntimeError): apply_nginx_include(old)
