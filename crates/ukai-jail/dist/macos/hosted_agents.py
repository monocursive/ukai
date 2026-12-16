#!/usr/bin/env python3
"""Opt-in, billable native test for one stock CLI on synthetic code."""

import argparse
import json
import os
import re
import socket
import stat
import subprocess as sp
import tempfile
from pathlib import Path

from shell_agents import prepare, verify_run
from stock_agents import options, require, write_profile


def hosted_profile(root, name, source, prompt):
    require(name in ('claude', 'opencode'), 'unsupported native agent')
    host = 'api.anthropic.com'
    url = 'https://' + host
    extras, args = options(name, url, prompt, True, shell=True)
    if name == 'claude':
        args[args.index('--model') + 1] = 'claude-haiku-4-5-20251001'
        args[-1:-1] = ['--max-budget-usd', '0.40']
    else:
        args[args.index('-m') + 1] = 'anthropic/claude-haiku-4-5-20251001'
    return host, write_profile(root, name, url, extras, args, True, [host], source=source)


def check(root, app, name, credential):
    binary = app / 'Contents/MacOS/ukai'
    sp.run(['/usr/bin/codesign', '--verify', '--strict', app], check=True)
    source, key = read_credential(credential)
    run_direct(root, binary, name, source, key)


def read_credential(credential):
    require(
        re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9_-]{0,80}', credential),
        'invalid credential ID',
    )
    source = Path.home() / '.config/ukai/credentials' / credential
    with os.fdopen(os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)) as f:
        info = os.fstat(f.fileno())
        require(
            stat.S_ISREG(info.st_mode)
            and info.st_uid == os.getuid()
            and stat.S_IMODE(info.st_mode) == 0o600
            and 16 < info.st_size <= 4096,
            'expected a private Ukai credential',
        )
        key = f.read().strip()
    require(bool(key), 'missing key')
    return source, key


def run_direct(root, binary, name, source, key):
    kind = 'inventory'
    # Keep a real listener available to distinguish a sandbox denial from ECONNREFUSED.
    with socket.socket() as listener:
        listener.bind(('127.0.0.1', 0))
        listener.listen(1)
        port = listener.getsockname()[1]
        work, env, prompt = prepare(root, name, kind, port)
        host, cmd = hosted_profile(root, name, source, prompt)
        r = sp.run(
            [
                binary,
                name,
                '--strict-proxy',
                '--isolate',
                '--agent-shell',
                '--shell-toolchain',
                'node',
                '--vault-ttl',
                '120',
                '--vault-uses',
                '5',
                '--',
                *cmd,
            ],
            cwd=work,
            env=env,
            text=True,
            capture_output=True,
            stdin=sp.DEVNULL,
            timeout=165,
            check=False,
        )
        # Vendor API errors may echo key fragments. Never print the client transcript.
        require(key not in r.stdout + r.stderr, 'credential in transcript')
        if r.returncode or not list(root.glob('data/attempts/*/shells/*/data/attempts/*/jail.json')):
            terms = (
                '400',
                '401',
                '403',
                '404',
                '429',
                '500',
                '502',
                '503',
                'timeout',
                'denied',
                'certificate',
                'proxy',
                'unauthorized',
                'invalid',
                'error',
                'credit',
                'balance',
                'not found',
                'failed',
                'model',
                'billing',
                'quota',
            )
            signals = [t for t in terms if t in (r.stdout + r.stderr).lower()]
            reservations = [
                json.loads(p.read_bytes())['lifetime']['native']['details']['vault']['injections_reserved']
                for p in root.glob('data/attempts/*/jail.json')
            ]
            raise SystemExit(
                json.dumps(
                    {
                        'agent': name,
                        'exit': r.returncode,
                        'signals': signals,
                        'reservations': reservations,
                    }
                )
            )
        verify_run(
            root,
            binary,
            name,
            kind,
            port,
            key,
            env,
            r,
            provider=host,
        )


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--app', type=Path, required=True)
    parser.add_argument('--agent', choices=['claude', 'opencode'], required=True)
    parser.add_argument('--credential', help='ID in ~/.config/ukai/credentials, never a secret')
    parser.add_argument('--allow-paid', action='store_true', required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='ukai-hosted-') as name:
        check(
            Path(name).resolve(),
            args.app.resolve(),
            args.agent,
            args.credential or 'anthropic',
        )
