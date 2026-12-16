"""Adapter contract with a local synthetic HTTPS tunnel and no external network."""
import base64
from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import socket
import ssl
import subprocess as sp
import tempfile
import unittest
from unittest.mock import patch

import ukai_vault


def headers(stream):
    data = b''
    while not data.endswith(b'\r\n\r\n'):
        byte = stream.recv(1)
        if not byte or len(data) >= 8192:
            raise ConnectionError('missing bounded HTTP headers')
        data += byte
    return data


class Adapter(unittest.TestCase):
    def test_https_connect_only_sends_broker_auth_to_proxy(self):
        with tempfile.TemporaryDirectory(dir='/tmp') as tmp:
            root = Path(tmp)
            cert, key = root / 'cert.pem', root / 'key.pem'
            config = root / 'cert.conf'
            config.write_text('[req]\ndistinguished_name=dn\nx509_extensions=ext\n'
                              '[dn]\n[ext]\nsubjectAltName=DNS:provider.invalid\n'
                              'basicConstraints=critical,CA:TRUE\nkeyUsage=critical,digitalSignature,keyCertSign\n')
            sp.run(['openssl', 'req', '-new', '-x509', '-nodes', '-days', '1',
                    '-newkey', 'rsa:2048', '-subj', '/CN=provider.invalid',
                    '-config', config, '-keyout', key, '-out', cert], check=True,
                   timeout=15, capture_output=True)
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(cert, key)
            login = 'fixture:transport'
            path = str(root / 'proxy')
            with socket.socket(socket.AF_UNIX) as server:
                server.settimeout(4)
                server.bind(path)
                server.listen(1)

                def respond():
                    stream, _ = server.accept()
                    with stream:
                        stream.settimeout(4)
                        tunnel = headers(stream)
                        self.assertTrue(tunnel.startswith(b'CONNECT provider.invalid:443 '))
                        self.assertIn(b'Proxy-Authorization: Basic ' + base64.b64encode(login.encode()), tunnel)
                        stream.sendall(b'HTTP/1.1 200 Connection established\r\n\r\n')
                        with ctx.wrap_socket(stream, server_side=True) as tls:
                            request = headers(tls)
                            self.assertTrue(request.startswith(b'GET /v1/test?q=1 '))
                            self.assertIn(b'Host: provider.invalid\r\n', request)
                            self.assertNotIn(b'Proxy-Authorization:', request)
                            self.assertIn(b'x-api-key: vault:synthetic\r\n', request)
                            tls.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok')

                with ThreadPoolExecutor(max_workers=1) as pool, patch.dict(os.environ, {
                        'UKAI_VAULT_AUTH': login, 'UKAI_VAULT_SOCKET': path, 'SSL_CERT_FILE': str(cert)}):
                    worker = pool.submit(respond)
                    try:
                        status, _, data = ukai_vault.request('GET', 'https://provider.invalid/v1/test?q=1',
                                                            headers={'x-api-key': 'vault:synthetic'}, timeout=4)
                    finally:
                        worker.result(timeout=6)
                    self.assertEqual((status, data), (200, b'ok'))

    def test_no_header_override_or_extra_tool_input(self):
        for name in ['host', 'PROXY-Authorization']:
            with self.assertRaises(ValueError):
                ukai_vault.request('GET', 'https://provider.invalid', headers={name: 'other'})
        for value in ['test\nedit', 'run --flag', '', 'a' * 49]:
            with self.assertRaises(ValueError):
                ukai_vault.tool(value)


if __name__ == '__main__':
    unittest.main()
