"""Standard library adapter for a single-image Ukai agent. No TCP fallback."""
import base64
import http.client
import json
import os
import re
import socket
import ssl
import urllib.parse


def _socket(name, timeout):
    stream = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        stream.settimeout(timeout)
        stream.connect(os.environ[name])
        return stream
    except BaseException:
        stream.close()
        raise


class _Broker(http.client.HTTPConnection):
    def connect(self):
        self.sock = _socket('UKAI_VAULT_SOCKET', self.timeout)
        if self._tunnel_host:
            self._tunnel()
            context = ssl.create_default_context(cafile=os.environ['SSL_CERT_FILE'])
            self.sock = context.wrap_socket(self.sock, server_hostname=self._tunnel_host)


def request(method, url, *, headers=None, body=None, timeout=30):
    """Return (status, response headers, bytes). Does not follow redirects."""
    target = urllib.parse.urlsplit(url)
    if (target.scheme not in ('http', 'https') or not target.hostname or target.username is not None
            or target.fragment or any(ord(c) < 33 for c in url)):
        raise ValueError('Expected absolute HTTP(S) URL without userinfo or fragment')
    supplied = dict(headers or {})
    if any(key.lower() in ('proxy-authorization', 'host') for key in supplied):
        raise ValueError('Host and proxy authentication are managed by Ukai')
    auth = 'Basic ' + base64.b64encode(os.environ['UKAI_VAULT_AUTH'].encode()).decode('ascii')
    if target.scheme == 'https':
        client = _Broker("localhost", timeout=timeout)
        supplied["Host"] = target.netloc
        client.set_tunnel(target.hostname, target.port or 443,
                          headers={'Host': target.netloc, 'Proxy-Authorization': auth})
        path = urllib.parse.urlunsplit(('', '', target.path or '/', target.query, ''))
    else:
        client = _Broker('localhost', timeout=timeout)
        supplied['Proxy-Authorization'] = auth
        path = url
    try:
        client.request(method, path, body=body, headers=supplied)
        with client.getresponse() as response:
            return response.status, response.getheaders(), response.read()
    finally:
        client.close()


def tool(name, *, timeout=75):
    """Run a preapproved name and return its bounded result or denial."""
    if not re.fullmatch('[a-zA-Z0-9_-]{1,48}', name):
        raise ValueError('Invalid tool name')
    with _socket('UKAI_TOOL_SOCKET', timeout) as client:
        client.sendall(name.encode('ascii') + b'\n')
        with client.makefile('rb') as reply:
            line = reply.readline(512 * 1024)
            if not line.endswith(b'\n'):
                raise ConnectionError('Incomplete tool response')
            return json.loads(line)
