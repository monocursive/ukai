#!/usr/bin/env python3
"""Offline signed development checks. Requires Node and npm on PATH."""
import argparse
import concurrent.futures
import http.client
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time

from native import require


def checks(binary, root):
    workspace = root / 'project'
    workspace.mkdir()
    env = dict(PATH=os.environ['PATH'], HOME=str(Path.home()),
               UKAI_CONFIG_DIR=str(root / 'config'), UKAI_DATA_DIR=str(root / 'data'))
    common = dict(env=env, cwd=workspace, stdin=subprocess.DEVNULL, text=True, start_new_session=True)
    records = root / 'data/attempts'

    def run(*cmd, success=True):
        started = time.monotonic()
        result = subprocess.run([binary, *cmd], capture_output=True, timeout=60, **common)
        require((result.returncode == 0) == success,
                f'{cmd[0]} returned {result.returncode}: {result.stderr[:500]}')
        print(json.dumps(dict(command=cmd[0], seconds=round(time.monotonic() - started, 3),
                              code=result.returncode)), flush=True)
        return result.stdout

    def sessions():
        return json.loads(run('sessions', '--json'))

    def inspect(*cmd):
        return json.loads(run(*cmd, '--json'))

    package = workspace / 'package.json'
    package.write_text(json.dumps({'name': 'demo', 'private': True, 'version': '1.0.0',
                                   'scripts': {'test': 'node --test', 'dev': 'node server.cjs',
                                               'build': 'node build.cjs'}}))
    (workspace / 'smoke.test.cjs').write_text("""
        const assert = require('node:assert')
        require('node:test')('private home and workspace', () => {
          assert.throws(() => require('fs').readFileSync('config/.env.local'))
          assert.equal(require('fs').readFileSync('config/.env.example','utf8'),'template')
        })
    """)
    (workspace / 'build.cjs').write_text("require('fs').writeFileSync('result.txt','built')")
    (workspace / 'config').mkdir()
    (workspace / 'config/.env.local').write_text('private')
    (workspace / 'config/.env.example').write_text('template')
    (workspace / 'page.txt').write_text('original')
    (workspace / 'server.cjs').write_text("""
        const fs = require('node:fs'), http = require('node:http'), net = require('node:net')
        const probe = net.createServer()
        probe.listen(+process.env.PORT, () => {
          probe.close()
          const server = http.createServer((req,res) => res.end(fs.readFileSync('page.txt')))
          server.on('upgrade', (req,socket) => {
            socket.write('HTTP/1.1 101 Switching Protocols\\r\\nConnection: Upgrade\\r\\nUpgrade: test\\r\\n\\r\\n')
            socket.pipe(socket)
          })
          server.listen(+process.env.PORT)
        })
    """)
    plan = json.loads(run('test', '--plan'))
    require('--isolate' in plan['run'] and not records.exists(), 'Plan executed the project')
    run('run', '--expect-policy', 'wrong', '--', 'touch', 'forbidden', success=False)
    require(not (workspace / 'forbidden').exists(), 'Policy drift ignored')
    run('test', '--cache', '--save')
    run('test', '--cache')
    package.write_text(package.read_text() + '\n')
    run('test', '--cache', success=False)
    require('test' in run('permissions'), 'Approval not recorded')
    run('permissions', '--forget')
    require('npm' in run('cache'), 'Persistent cache missing')
    run('cache', '--clear')
    run('build', '--yes')
    draft = inspect('review')
    require(not (workspace / 'result.txt').exists(), 'Build escaped')
    run('try', '--yes', '--from', draft['id'], '--', 'grep', 'built', 'result.txt')
    run('apply', draft['id'], '--only', 'result.txt')
    require((workspace / 'result.txt').read_text() == 'built', 'Selective apply failed')

    def variant(name):
        run('try', '--yes', '--', 'sh', '-ec', 'sleep 0.3; echo "$1" > candidate', 'test', name)

    with concurrent.futures.ThreadPoolExecutor(2) as pool:
        list(pool.map(variant, ['first', 'second']))
    pair = inspect('compare')
    require(pair['common_paths'] == ['candidate'] and pair['same_recorded_patch'] is False,
            'Concurrent attempts were not distinguished')
    require(not (workspace / 'candidate').exists(), 'Parallel edit escaped')
    run('apply', pair['left']['id'])
    run('apply', pair['right']['id'], success=False)
    run('discard', pair['right']['id'])

    with socket.socket() as service, socket.socket() as other:
        for s in service, other:
            s.bind(('127.0.0.1', 0))
            s.listen()
        allowed, denied = (str(s.getsockname()[1]) for s in (service, other))
        output = run('run', '--toolchain', 'node', '--connect', allowed, '--', 'node', '-e', """
            const net = require('net')
            for (const [k,p] of process.argv.slice(1).entries()) {
              const c=net.connect(+p,'127.0.0.1')
              c.on('connect',()=>{c.destroy(); if(k)process.exitCode=2;console.log(k,'connected')})
              c.on('error',e=>{if(!k)process.exitCode=3;console.log(k,e.code)})
            }
        """, allowed, denied)
        require('0 connected' in output and '1 EPERM' in output, 'Incorrect loopback service grants')

    with socket.socket() as reservation:
        reservation.bind(('127.0.0.1', 0))
        port = reservation.getsockname()[1]
    with (root / 'preview.log').open('w+') as log:
        preview = subprocess.Popen([binary, 'dev', '--yes', '--in-place', '--port', str(port)],
                                   stdout=log, stderr=log, **common)
        try:
            def page():
                conn = http.client.HTTPConnection('127.0.0.1', port, timeout=8)
                try:
                    conn.request('GET', '/')
                    return conn.getresponse().read()
                finally:
                    conn.close()
            until = time.monotonic() + 15
            while True:
                try:
                    require(page() == b'original', 'Missing initial page')
                    break
                except ConnectionRefusedError:
                    if preview.poll() is not None or time.monotonic() > until:
                        log.seek(0)
                        raise RuntimeError(log.read(650))
                    time.sleep(.1)
            (workspace / 'page.txt').write_text('updated')
            require(page() == b'updated', 'Preview missed a live edit')
            with socket.create_connection(('127.0.0.1', port), 4) as stream:
                stream.sendall(b'GET / HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: test\r\n\r\n')
                require(b'101 Switching Protocols' in stream.recv(512), 'Upgrade failed')
                stream.sendall(b'hello')
                require(stream.recv(5) == b'hello', 'Upgraded stream failed')
        finally:
            for row in sessions():
                if (row.get('development') or {}).get('listen') == port:
                    run('stop', row['id'])
            if preview.poll() is None and not sessions():
                preview.terminate()
            preview.wait(timeout=15)
    require(not sessions(), 'Session left active')
    with socket.socket() as check:
        require(check.connect_ex(('127.0.0.1', port)) != 0, 'Preview socket still open')
    rows = json.loads(run('sessions', '--all', '--json'))
    require(len(rows) >= 8, 'Missing session records')
    for row in rows:
        require(row['phase'] == 'settled' and row['integrity'] == 'verified' and
                row['tree_empty'] and row['gaps'] == 0, f'Unverified attempt {row["id"]}')
        require(not (records / row['id'] / 'overlay/baseline').exists(), 'Private baseline retained')
    print(json.dumps({'verified_attempts': len(rows), 'live': 0}))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--app', type=Path, required=True)
    with tempfile.TemporaryDirectory(prefix='ukai-workflows-') as tmp:
        checks(parser.parse_args().app.resolve() / 'Contents/MacOS/ukai', Path(tmp).resolve())
