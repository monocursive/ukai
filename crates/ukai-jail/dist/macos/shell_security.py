#!/usr/bin/env python3
"""Signed offline security fixture. Uses a test script and synthetic credentials."""

import argparse
import http.client
import json
import secrets
import subprocess as sp
import tempfile
import time
from pathlib import Path
from urllib.parse import urlsplit

from hardening import alive, read, require, setup, wait_for
from stock_agents import configure

agent = """
import http.client,sys,time,json,os
from pathlib import Path
from urllib.parse import urlsplit
config, = [a.split('=',1)[1] for a in sys.argv if a.startswith('--mcp-config=')]
server=json.loads(config)['mcpServers']['ukai']['url']
Path('agent-pid').write_text(str(os.getpid()))
Path('endpoint').write_text(server)
while not Path('continue').exists(): time.sleep(.025)
s=http.client.HTTPConnection('127.0.0.1',urlsplit(server).port,timeout=22)
payload=dict(jsonrpc='2.0',id=7,method='tools/call',params=dict(name='shell',arguments={'command':'sleep 15 & child=$!; echo "$$ $child" >running; wait'}))
s.request("POST","/mcp",json.dumps(payload),{'Content-Type':'application/json'})
s.getresponse()
"""


def exercise(binary, python, root):
    work, env = setup(root)
    env.update(
        HOME=str(root / 'home'),
        UKAI_CONFIG_DIR=str(root / 'cfg'),
        PATH=str(root / 'bin') + ':' + str(python.parent) + ':' + env['PATH'],
    )
    (root / 'home').mkdir()
    (root / 'bin').mkdir()
    sp.run(['/usr/bin/git', 'init', '-q', '--template='], env=env, cwd=work, check=True)
    configure(root, 'claude', 12345, '', True, shell=True)
    # Exercise interpreter and script argv pins without changing an installed CLI.
    cli = root / 'bin/claude'
    cli.write_text('#!/usr/bin/env python3\n' + agent)
    cli.chmod(0o700)
    sp.run(
        [binary, 'auth', 'set', 'local'],
        text=True,
        input=secrets.token_hex(32) + '\n',
        env=env,
        capture_output=True,
        check=True,
    )
    args = [
        binary,
        'run',
        '--launch',
        'claude',
        '--from-path',
        '--strict-proxy',
        '--agent-shell',
        '--isolate',
        '--toolchain',
        'python',
        '--limit',
        'wall=24s',
        '--',
        '--version',
    ]
    for missing in ('--strict-proxy', '--isolate'):
        invalid = [item for item in args if item != missing]
        result = sp.run(invalid, env=env, cwd=work, text=True, capture_output=True, timeout=10)
        require(
            result.returncode != 0 and missing in result.stderr,
            f'expected a refusal for missing {missing}',
        )
    require(not list(root.glob('data/attempts/att_*')), 'unexpected shell attempt')
    print(json.dumps({'case': 'shell requirements', 'missing_flags_refused': 2}))
    proc = sp.Popen(args, env=env, cwd=work, stdin=sp.DEVNULL, stdout=sp.PIPE, stderr=sp.PIPE)
    try:
        wait_for(
            lambda: proc.poll() is not None or list(root.glob('data/attempts/*/overlay/upper/endpoint'))
        )
        if proc.poll() is not None:
            raise ValueError('test client exited early')
        attempt = next(root.glob('data/attempts/*'))
        upper = attempt / 'overlay/upper'
        port = urlsplit((upper / 'endpoint').read_text()).port
        s = http.client.HTTPConnection('127.0.0.1', port, timeout=3)
        try:
            payload = {
                'jsonrpc': '2.0',
                'id': 8,
                'method': 'tools/call',
                'params': {'name': 'shell', 'arguments': {'command': 'touch outsider'}},
            }
            s.request('POST', '/mcp', json.dumps(payload), {'Content-Type': 'application/json'})
            s.getresponse()
        except (ConnectionResetError, BrokenPipeError, http.client.RemoteDisconnected):
            pass
        else:
            raise ValueError('external process got an MCP response')
        finally:
            s.close()
        (upper / 'continue').touch()
        wait_for(lambda: (upper / 'running').exists() or proc.poll() is not None)
        if proc.poll() is not None:
            raise ValueError('test client exited early')
        ids = [int((upper / 'agent-pid').read_text()), *map(int, (upper / 'running').read_text().split())]
        require(
            not (upper / 'outsider').exists() and len(list((attempt / 'shells').iterdir())) == 1,
            'wrong peer',
        )
        require(len(ids) == 3 and all(map(alive, ids)), 'missing process')
        start = time.monotonic()
        proc.kill()
        proc.wait(timeout=5)
        wait_for(lambda: not any(map(alive, ids)))
        ms = round(1000 * (time.monotonic() - start))
        nested = next(attempt.glob('shells/*/data/attempts/*'))
        wait_for(
            lambda: (
                read(nested / 'jail.json').get('phase') == 'settled'
                and read(attempt / 'jail.json').get('errors')
            )
        )
        require(read(nested / 'jail.json')['lifetime']['tree_empty'], 'shell survived')
        require(
            read(attempt / 'jail.json')['lifetime']['tree_empty'] is None, 'unverified tool acknowledged'
        )

        def recovered():
            report = json.loads(
                sp.check_output([binary, 'recover', '--json'], cwd=work, env=env, timeout=10)
            )
            return report['unresolved'] == 0 and any(
                row['id'] == attempt.name and row['recovery']['status'] == 'verified'
                for row in report['attempts']
            )

        wait_for(recovered)
        print(
            json.dumps(
                {
                    'case': 'MCP broker killed',
                    'wrong_peers_denied': 1,
                    'processes': 3,
                    'drained_ms': ms,
                    'recovered': True,
                }
            )
        )
    finally:
        if proc.poll() is None:
            proc.terminate()
            proc.communicate(timeout=10)


def negative(binary, root):
    work, env = setup(root)
    env.update(
        HOME=str(root / 'home'),
        UKAI_CONFIG_DIR=str(root / 'cfg'),
        PATH=str(root / 'bin') + ':/usr/bin:/bin',
    )
    (root / 'home').mkdir()
    (root / 'bin').mkdir()
    sp.run(['/usr/bin/git', 'init', '-q', '--template='], cwd=work, env=env, check=True)
    # No CLI, profile, or credential is needed to explain a deferred agent.
    for flags in [
        ['codex', '--version'],
        ['codex', '--strict-proxy', '--isolate', '--agent-shell', '--', 'exec'],
        ['doctor', '--launch', 'codex', '--from-path'],
        ['run', '--launch', 'codex', '--from-path', '--', '--version'],
    ]:
        r = sp.run([binary, *flags], cwd=work, env=env, text=True, capture_output=True, timeout=10)
        require(
            r.returncode != 0
            and 'Codex is unavailable in the native macOS preview' in r.stderr
            and 'Claude Code' in r.stderr
            and 'OpenCode' in r.stderr,
            'missing availability message',
        )
    for flag in ['--codex-preferences', '--codex-policy']:
        r = sp.run([binary, 'run', '--strict-proxy', '--isolate', flag, '--', 'true'],
                   cwd=work, env=env, text=True, capture_output=True, timeout=10)
        require(r.returncode != 0 and 'unexpected argument' in r.stderr, 'retired flag accepted')
    require(not list(root.glob('data/attempts/att_*')), 'unexpected attempt')
    print(json.dumps({'case': 'preflight', 'codex_refusals': 4, 'retired_flags_refused': 2}))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--app', type=Path, required=True)
    parser.add_argument('--python', type=Path, required=True)
    args = parser.parse_args()
    app = args.app.resolve()
    sp.run(['/usr/bin/codesign', '--verify', '--strict', app], check=True)
    binary = app / 'Contents/MacOS/ukai'
    with tempfile.TemporaryDirectory(prefix='ukai-mcp-') as name:
        root = Path(name).resolve()
        negative(binary, root / 'negative')
        exercise(binary, args.python.absolute(), root / 'live')
