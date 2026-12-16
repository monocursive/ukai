#!/usr/bin/env python3
"""Exercise a signed native Ukai build with synthetic files and no account credentials."""
import argparse
import errno
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import plistlib
import pty
import secrets
import select
import signal
import subprocess
import sys
import tempfile
import threading
import time

from native import BUNDLE_ID, ENTITLEMENT, Refused, execute, protected_host, require


def interactive(argv, env, workspace):
    """Drive a real controlling terminal and bound the wait even if settlement hangs."""
    pid, fd = pty.fork()
    if pid == 0:
        try:
            os.chdir(workspace)
            os.execve(argv[0], argv, env)
        finally:
            os._exit(127)
    output = bytearray()
    sent = False
    status = None
    try:
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            if select.select([fd], [], [], 0.1)[0]:
                try:
                    output.extend(os.read(fd, 4096))
                except OSError as error:
                    if error.errno != errno.EIO:
                        raise
                if not sent and b'ready-for-input' in output:
                    os.write(fd, b'hello\n')
                    sent = True
            child, result = os.waitpid(pid, os.WNOHANG)
            if child:
                status = result
                break
        require(status is not None, 'Interactive run did not settle after terminal EOF')
        require(b'got-hello' in output, f'Terminal did not return the response: {output[:500]!r}')
        return subprocess.CompletedProcess(argv, os.waitstatus_to_exitcode(status), output.decode(errors='replace'), '')
    finally:
        os.close(fd)
        if status is None:
            os.kill(pid, signal.SIGKILL)
            os.waitpid(pid, 0)


def vault_smoke(root, workspace, ukai, env, check):
    """Only the outside proxy should be able to send the test value."""
    value = secrets.token_hex(24)
    subprocess.run([ukai, 'auth', 'set', 'fixture'], input=value + '\n', text=True,
                   env=env, cwd=workspace, capture_output=True, check=True, timeout=10)
    requests = []

    class Collector(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            requests.append((self.path, self.headers.get('x-api-key') == value,
                             'Proxy-Authorization' not in self.headers))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'ok')

    config = root / 'config'
    launch = config / 'launch'
    launch.mkdir(mode=0o700, exist_ok=True)
    with HTTPServer(('127.0.0.1', 0), Collector) as server:
        host = f'127.0.0.1:{server.server_port}'
        profile = launch / 'fixture.toml'
        profile.write_text(f"""name = "fixture"
jail = "agent"
home_is_state = true
[credentials.fixture]
mode = "vault"
source = "@config/credentials/fixture"
env = "TEST_PROVIDER_TOKEN"
hosts = ["http://{host}"]
paths = ["/allowed"]
allow_plaintext = true
header = {{ name = "x-api-key" }}
[network]
allow = ["{host}"]
""")
        profile.chmod(0o600)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            record, result = check('vault', '--launch', 'fixture', '--', 'sh', '-ec', """
                case "$TEST_PROVIDER_TOKEN" in vault:*:fixture) ;; *) exit 40;; esac
                if cat "$2" || echo bad > "$SSL_CERT_FILE"; then exit 41; fi
                grep -q 'BEGIN CERTIFICATE' "$SSL_CERT_FILE"
                test "$SSL_CERT_FILE" = "$NODE_EXTRA_CA_CERTS"
                test "$SSL_CERT_FILE" = "$REQUESTS_CA_BUNDLE"
                curl -fsS --noproxy "" --max-time 4 -H "x-api-key: $TEST_PROVIDER_TOKEN" "$1/allowed"
                if curl -fsS --noproxy "" --max-time 4 -H "x-api-key: $TEST_PROVIDER_TOKEN" "$1/other"
                then exit 42; fi
            """, 'fixture', 'http://' + host, str(config / 'credentials/fixture'))
            editor, _ = check('vault-edit', '--launch', 'fixture', '--isolate', '--', 'sh', '-ec',
                              'test -n "$TEST_PROVIDER_TOKEN"; echo edited >draft.txt')
            replay, _ = check('credential-free-replay', '--isolate', '--from', editor['attempt_id'],
                              '--', 'sh', '-ec', 'grep edited draft.txt; test -z "$TEST_PROVIDER_TOKEN$HTTPS_PROXY"')
            require(not replay['credentials'] and not (workspace / "draft.txt").exists(),
                    "Replay inherited credentials or affected the source checkout")
            limited, _ = check('vault-budget', '--launch', 'fixture', '--vault-uses', '1',
                               '--vault-origin', 'http://' + host, '--vault-path', '/allowed',
                               '--', 'sh', '-ec', '''
                send() { curl -fsS --noproxy "" --max-time 4 -H "x-api-key: $TEST_PROVIDER_TOKEN" "$1/allowed"; }
                send "$1"
                if send "$1"; then exit 43; fi
            ''', 'fixture', 'http://' + host)
            require(limited['lifetime']['native']['details']['vault']['attempt_limits']['vault_uses'] == 1,
                    'Vault limit missing from receipt')
            check('vault-expiry', '--launch', 'fixture', '--vault-ttl', '1', '--', 'sh', '-ec', '''
                sleep 1.2
                if curl -fsS --noproxy "" --max-time 4 -H "x-api-key: $TEST_PROVIDER_TOKEN" "$1/allowed"; then exit 44; fi
            ''', 'fixture', 'http://' + host)
            check('vault-scope', '--launch', 'fixture', '--vault-path', '/narrower', '--', 'sh', '-ec', '''
                if curl -fsS --noproxy "" --max-time 4 -H "x-api-key: $TEST_PROVIDER_TOKEN" "$1/allowed"; then exit 45; fi
            ''', 'fixture', 'http://' + host)
        finally:
            server.shutdown()
            thread.join(timeout=3)
    require(requests == [('/allowed', True, True)] * 2 and result.stdout == 'ok', 'Unexpected vault use')
    require(all(j['lifetime']['native']['details']['vault']['injections_reserved'] == 1
                for j in (record, limited)), 'Final vault reservation count was lost')
    require(record['credentials'][0]['binding'] == 'attempt' and
            record['lifetime']['native']['details']['vault']['process_bound_credentials'] == 0,
            'Wrong vault binding')
    attempt = Path(env['UKAI_DATA_DIR']) / 'attempts' / record['attempt_id']
    trace = (attempt / 'trace.ndjson').read_text()
    require('credential_path_denied' in trace and value not in trace + json.dumps(record) +
            result.stdout + result.stderr and not (attempt / 'vendor-state').exists(),
            'Missing denial, exposed value or retained vendor state')
    profile.write_text(profile.read_text().replace('paths =', 'binaries = ["/bin/sh"]\npaths ='))
    check('executable-binding', '--launch', 'fixture', '--', 'touch', 'should-not-run',
          expected=125, refused_at='probing')


def swiftpm_smoke(workspace, check):
    package = workspace / 'ReceiptKit'
    tests = package / 'Tests/ReceiptKitTests'
    tests.mkdir(parents=True)
    (package / 'Package.swift').write_text("""// swift-tools-version: 6.0
import PackageDescription
let package = Package(name: "ReceiptKit", platforms: [.macOS(.v14)],
                      targets: [.testTarget(name: "ReceiptKitTests")])
""")
    (tests / 'Tests.swift').write_text("""import XCTest
final class ReceiptTests: XCTestCase {
    func testRead() throws {
        let result = try JSONDecoder().decode([String: Bool].self,
            from: Data(#"{"tree_empty":true}"#.utf8))
        XCTAssertEqual(result["tree_empty"], true)
    }
}
""")
    # SwiftPM cannot enter its nested sandbox. Ukai still contains all
    # manifest, plugin and test processes in the same Seatbelt profile.
    _, tested = check('swiftpm', '--toolchain', 'xcode', '--build-exec', '--',
                      'swift', 'test', '--package-path', 'ReceiptKit', '--disable-sandbox',
                      '--build-system', 'native')
    require('Executed 1 test, with 0 failures' in tested.stdout + tested.stderr,
            'SwiftPM did not run the XCTest suite')


def smoke(app, root, xcode):
    protected_host()
    execute(['/usr/bin/codesign', '--verify', '--strict', app])
    claim = plistlib.loads(execute(['/usr/bin/codesign', '-d', '--entitlements', '-', '--xml', app]).stdout)
    require(claim.get(ENTITLEMENT) is True and
            claim.get('com.apple.application-identifier') == claim.get('com.apple.developer.team-identifier', '') + '.' + BUNDLE_ID,
            'Expected the signed Endpoint Security build of Ukai')
    ukai = app / 'Contents/MacOS/ukai'
    workspace = root / 'work'
    workspace.mkdir(mode=0o700)
    # A long state path exercises the macOS Unix socket length regression.
    data = root / ('private-data-' + 'd' * 72)
    env = {'PATH': '/usr/bin:/bin', 'HOME': str(root), 'UKAI_DATA_DIR': str(data),
           'UKAI_CONFIG_DIR': str(root / 'config'), 'UKAI_TEST_SENTINEL': 'private'}
    outside = root / 'outside'
    outside.write_text('private')

    def invoke(*args):
        return subprocess.run([ukai, *args], env=env, cwd=workspace, capture_output=True,
                              stdin=subprocess.DEVNULL, text=True, timeout=70)

    def check(name, *args, expected=0, refused_at=None, terminal=False):
        receipt = root / (name + '.json')
        started = time.monotonic()
        command = ['run', '--receipt', str(receipt), *args]
        result = interactive([ukai, *command], env, workspace) if terminal else invoke(*command)
        require(result.returncode == expected, f'{name} returned {result.returncode} {result.stderr[:600]}')
        record = json.loads(receipt.read_bytes())
        require(record['platform']['os'] == 'macos', f'{name} selected a different OS')
        if refused_at is not None:
            require(record['phase'] == 'refused' and not record['exec_observed'] and
                    record['outcome']['error']['stage'] == refused_at and
                    not (workspace / 'should-not-run').exists(), f'{name} failed to refuse at {refused_at}')
        else:
            life = record['lifetime']
            observer = record['observer']
            require(record['phase'] == 'settled' and not record['errors'] and
                    life['boundary'] == 'native_tree' and life['tree_empty'] is True and
                    life['integrity'] == 'verified' and life['native']['details']['owner_loss_termination'] is False and
                    life['native']['details']['native_execution'] == 'preview',
                    f'{name} did not verify cleanup {record["errors"]}')
            require(observer['set'] == 'macos-closed-v1' and observer['attached'] and not observer['gaps'],
                    f'{name} lost observation')
            require(not (data / 'attempts' / record['attempt_id'] / 'scratch').exists(),
                    f'{name} retained scratch')
        print(json.dumps({'test': name, 'phase': record['phase'], 'returncode': result.returncode,
                          'seconds': round(time.monotonic() - started, 2)}), flush=True)
        return record, result

    for profile in ('tool', 'agent', 'build'):
        doc = invoke('doctor', '--profile', profile, '--json')
        require(doc.returncode == 0 and json.loads(doc.stdout)['ready'], f'{profile} unavailable {doc.stderr}')
    check('filesystem', '--', 'sh', '-ec',
          'test -z "${UKAI_TEST_SENTINEL+x}"; test "$TMPDIR" != "$HOME"; '
          'test -w "$TMPDIR" && test -w "$HOME"; echo ok > marker; '
          'if cat ../outside || echo bad > ../outside; then exit 23; fi')
    require(outside.read_text() == 'private' and (workspace / 'marker').read_text() == 'ok\n',
            'Unexpected filesystem changes')
    (workspace / '.env').write_text('private')
    (workspace / 'deny-me').write_text('private')
    hidden, _ = check('hidden', '--profile', 'agent', '--deny-read', str(workspace / 'deny-me'),
                      '--', 'sh', '-ec', 'for f in .env deny-me; do if cat "$f" || echo bad > "$f"; then exit 23; fi; done')
    mounts = hidden['applied']['filesystem']['mounts']
    require({str(workspace / name) for name in ('.env', 'deny-me')} <=
            {m['path'] for m in mounts if m['mode'] == 'hidden'}, 'Missing hidden path receipt')
    vault_smoke(root, workspace, ukai, env, check)
    check('build', '--profile', 'build', '--ro', str(workspace), '--', 'sh', '-ec',
          'cat marker > "$TMPDIR/output"; if echo bad > marker; then exit 23; fi')
    check('agent', '--profile', 'agent', '--', 'sh', '-ec',
          'test -n "$HTTPS_PROXY"; sleep 30 & echo $! > child.pid')
    child = int((workspace / 'child.pid').read_text())
    try:
        os.kill(child, 0)
    except ProcessLookupError:
        pass
    else:
        raise Refused('A background child survived the attempt')
    check('interactive', '--profile', 'agent', '--limit', 'wall=8s', '--', 'sh', '-ec',
          'test -t 0; test -t 1; echo ready-for-input; read line; echo got-"$line"', terminal=True)
    _, proxy = check('proxy', '--profile', 'agent', '--', 'curl', '-IsS', '--max-time', '3',
                     'https://blocked.invalid/', expected=56)
    require('host_not_allowed' in proxy.stdout + proxy.stderr, 'Proxy did not name the denied destination')
    wall, _ = check('deadline', '--limit', 'wall=1s', '--', 'sleep', '15', expected=143)
    require(wall['outcome']['cause'] == 'wall_expiry', 'Unexpected termination reason')
    check('lifetime', '--lifetime', 'kernel-bound', '--', 'touch', 'should-not-run', expected=125, refused_at='probing')
    (workspace / "nested").mkdir()
    (workspace / "nested/.env.local").write_text("private")
    (workspace / "base.txt").write_text("before")
    isolated, _ = check('isolation', '--isolate', '--', 'sh', '-ec',
                        'test ! -r nested/.env.local; echo inside >base.txt; touch should-not-escape')
    prior = isolated['attempt_id']
    check('replay', '--isolate', '--from', prior, '--', 'sh', '-ec',
          'test -f should-not-escape; grep inside base.txt')
    require((workspace / 'base.txt').read_text() == 'before', 'Private edit escaped')
    require(invoke('apply', prior, '--only', 'base.txt').returncode == 0, 'Selective apply failed')
    require((workspace / 'base.txt').read_text().strip() == 'inside', 'Selected change missing')
    stats = invoke('diff', prior, '--json')
    require([c['path'] for c in json.loads(stats.stdout)['changes']] == ['should-not-escape'],
            'Unselected changes were lost')
    require(invoke('discard', prior).returncode == 0, 'Discard failed')
    require(not (workspace / 'should-not-escape').exists(), 'Private workspace escaped')
    if xcode:
        git = Path('/Applications/Xcode.app/Contents/Developer/usr/bin/git')
        execute([git, 'init', '-q', '--template='], env=env, cwd=workspace)
        (workspace / 'hello.c').write_text('#include <stdio.h>\nint main(void) { puts("hello"); return 0; }\n')
        (workspace / 'Hello.swift').write_text('import Foundation\nprint("hello")\n')
        _, built = check('xcode', '--toolchain', 'xcode', '--', 'sh', '-ec',
                         'git status --short; clang hello.c -o hello; swiftc -typecheck Hello.swift')
        require('?? hello.c' in built.stdout and (workspace / 'hello').stat().st_size > 0,
                'Missing Git status or linked binary')
        generated, _ = check('build-exec', '--toolchain', 'xcode', '--build-exec', '--', 'sh', '-ec',
                             'clang hello.c -o "$TMPDIR/hello"; "$TMPDIR/hello"; '
                             'if ./hello; then exit 23; fi')
        require(generated['lifetime']['native']['details']['profile_parameters']['build_exec'],
                'Missing build execution grant')
        refused, _ = check('writable-exec', '--', './hello', expected=125, refused_at='released')
        require(refused['outcome']['cause'] == 'EPERM', 'Unexpected exec refusal')
        _, ran = check('read-only-exec', '--ro', str(workspace / 'hello'), '--', './hello')
        require(ran.stdout.strip() == 'hello', 'The granted executable did not run')
        swiftpm_smoke(workspace, check)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--app', required=True, type=Path)
    parser.add_argument('--xcode', action='store_true')
    args = parser.parse_args()
    require(os.geteuid() and sys.platform == 'darwin', 'Run as a normal macOS user')
    with tempfile.TemporaryDirectory(prefix='ukai-native-') as tmp:
        smoke(args.app.resolve(), Path(tmp).resolve(), args.xcode)


if __name__ == '__main__':
    try:
        main()
    except Refused as error:
        sys.exit(str(error))
