#!/usr/bin/env python3
"""Signed, offline native crash and credential checks. Uses only synthetic secrets."""
import argparse
import json
import os
from pathlib import Path
import secrets
import shutil
import signal
import socket
import subprocess as sp
import tempfile
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, HTTPServer

from native import require
import watchdog


def read(path):
    try:
        return json.loads(path.read_bytes())
    except (OSError, ValueError):
        return {}


def wait_for(check, seconds=8):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if check():
            return
        time.sleep(.02)
    raise RuntimeError(f'Timed out waiting for {check}')


def alive(pid):
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    return True


def setup(root):
    root.mkdir(mode=0o700)
    work = root / 'work'
    work.mkdir(mode=0o700)
    env = dict(PATH=os.environ['PATH'], HOME=str(Path.home()),
               UKAI_DATA_DIR=str(root / 'data'), UKAI_CONFIG_DIR=str(root / 'config'))
    return work, env


def crash(app, root, python, mode, job=False):
    work, env = setup(root)
    binary = app / 'Contents/MacOS/ukai'
    size = 12 if mode == 'pressure' else 1
    code = f"""import os,subprocess,time
children=[subprocess.Popen(['/bin/sleep','15'], start_new_session=True) for i in range({size})]
with open("ready","w") as f: print(os.getpid(),*[c.pid for c in children],file=f)
time.sleep(15)
"""
    cmd = ['--toolchain', 'python', '--', python, '-c', code]
    if mode == 'node':
        cmd = ['--toolchain', 'node', '--', 'node', '-e',
               """let child=require('child_process').spawn('/bin/sleep',['15'],{detached:true});
               require('fs').writeFileSync('ready',process.pid+' '+child.pid);setInterval(()=>{},1000);"""]
    wall = 'wall=3s' if mode == 'stalled' else 'wall=13s'
    with (root / 'log').open('w') as log:
        proc = sp.Popen([binary, 'run', '--terminal', 'detach', '--limit', wall, *cmd],
                        env=env, cwd=work, stdin=sp.DEVNULL, stdout=log, stderr=log, start_new_session=True)
        try:
            ready = work / 'ready'
            wait_for(lambda: proc.poll() is not None or (ready.exists() and ready.stat().st_size))
            require(proc.poll() is None, (root / 'log').read_text()[-400:])
            attempt = next((root / 'data/attempts').glob('att_*'))
            pids = list(map(int, ready.read_text().split()))
            require(len(pids) == size + 1 and all(map(alive, pids)), 'missing fixture process')
            started = time.monotonic()
            if mode == 'stalled':
                proc.send_signal(signal.SIGSTOP)
            else:
                proc.kill()
                proc.wait(timeout=5)
            wait_for(lambda: not any(map(alive, pids)) and read(attempt / 'guardian.json').get('drained'))
            ms = round(1000 * (time.monotonic() - started))
        finally:
            if proc.poll() is None:
                proc.send_signal(signal.SIGCONT)
                proc.terminate()
            proc.wait(timeout=10)
    if mode != 'stalled':
        guardian = attempt / 'guardian.json'
        old = (attempt / 'jail.json').read_bytes()

        def report():
            return json.loads(sp.check_output([binary, 'review', attempt.name, '--json'],
                                              cwd=work, env=env, timeout=12))

        if mode == 'pressure':
            original = guardian.read_bytes()
            bad = read(guardian)
            bad['own_token'][7] += 1
            guardian.write_text(json.dumps(bad))
            require(report()['recovery']['status'] == 'incomplete', 'mismatched guardian was trusted')
            guardian.write_bytes(original)
        if job:
            label = watchdog.LABEL + '.test.' + uuid.uuid4().hex
            path = root / (label + '.plist')
            spec = watchdog.specification(app, label)
            spec['EnvironmentVariables'] = {k: v for k, v in env.items() if k.startswith('UKAI_')}
            spec['WorkingDirectory'] = str(work)
            time.sleep(.25)
            watchdog.install(path, spec)
            try:
                wait_for(lambda: any(a['action'] == 'gc_finished'
                                     for a in read(attempt / 'jail-state.json').get('gc_actions', [])), 15)
            finally:
                watchdog.remove(path, spec)
        wait_for(lambda: (report()['recovery'] or {}).get('status') == 'verified')
        row = report()
        require(row['recovery']['tree_empty'] and row['outcome']['kind'] == 'pending'
                and (attempt / 'jail.json').read_bytes() == old, 'recovery rewrote the interruption')
        require(not (attempt / 'scratch').exists(), 'scratch left after verified drain')
    print(json.dumps(dict(case=mode, processes=len(pids), drained_ms=ms, launchd=job)), flush=True)


AGENT = '''
import json, os, time, sys
from pathlib import Path
import ukai_vault as broker
for op in [lambda:os.fork(), lambda:os.posix_spawn("/usr/bin/true",["true"],{})]:
    try: op()
    except PermissionError: pass
    else: raise RuntimeError("unexpected child or image")
url = sys.argv[1]
headers={"x-api-key":os.environ["TEST_PROVIDER_TOKEN"]}
assert headers["x-api-key"].startswith("vault:")
assert "HTTP_PROXY" not in os.environ
info = {k:os.environ[k] for k in ["UKAI_VAULT_AUTH","UKAI_VAULT_SOCKET","UKAI_TOOL_SOCKET","TEST_PROVIDER_TOKEN"]}
Path("synthetic").write_text(json.dumps(info))
Path("ready").touch()
while not Path("continue").exists(): time.sleep(.025)
assert broker.request("GET", url+"/allowed", headers=headers)[0]==200
assert broker.request("GET", url+"/other", headers=headers)[0]!=200
assert broker.tool("unapproved").get("error")=="tool denied"
a=broker.tool("test")
assert a["exit"]==0 and "offline ok" in a["stdout"],a
assert not Path("discard").exists()
b=broker.tool("edit")
assert b["exit"]==0 and Path("approved").exists(),b
assert broker.tool("fetch")["exit"]==0
Path("synthetic").unlink()
'''
NODE = '''
const assert=require("node:assert");
const cp=require("child_process");
const env=cp.execFileSync("/usr/bin/env").toString();
for(const k of ["UKAI_VAULT_","UKAI_TOOL_SOCKET","TEST_PROVIDER_TOKEN","HTTPS_PROXY","NODE_EXTRA_CA_CERTS"])
  assert(!env.includes(k));
require("fs").writeFileSync("discard","yes");
console.log("offline ok");
'''


def interrupted_tool(binary, root, work, env, python):
    """Stop the top-level broker while a tool and its process are active."""
    before = set(root.glob('data/attempts/*'))
    grant = dict(name='hold', write=True, argv=['/bin/sh', '-ec',
                 'sleep 15 & child=$!; echo "$$ $child" >running; wait'])
    code = """import os,ukai_vault
from pathlib import Path
Path('agent-pid').write_text(str(os.getpid()))
Path('operator-socket').write_text(os.environ['UKAI_TOOL_SOCKET'])
ukai_vault.tool('hold')
"""
    with (root / 'interrupt.log').open('w') as log:
        proc = sp.Popen([binary, 'run', '--launch', 'fixture', '--strict-vault', '--isolate',
                         '--tool', json.dumps(grant), '--toolchain', 'python', '--terminal', 'detach',
                         '--limit', 'wall=20s', '--', python, '-c', code],
                        env=env, cwd=work, stdin=sp.DEVNULL, stdout=log, stderr=log, start_new_session=True)
        try:
            wait_for(lambda: proc.poll() is not None or list(root.glob('data/attempts/*/overlay/upper/running')))
            require(proc.poll() is None, (root / 'interrupt.log').read_text()[-500:])
            attempt = (set(root.glob('data/attempts/*')) - before).pop()
            upper = attempt / 'overlay/upper'
            ids = [int((upper / 'agent-pid').read_text()),
                   *map(int, (upper / 'running').read_text().split())]
            directory = Path((upper / 'operator-socket').read_text()).parent
            require(len(ids) == 3 and all(map(alive, ids)), 'fixture not ready')
            started = time.monotonic()
            proc.kill()
            proc.wait(timeout=5)
            wait_for(lambda: not any(map(alive, ids)))
            elapsed = round(1000 * (time.monotonic() - started))
            nested = next(attempt.glob('tools/*/data/attempts/*'))
            wait_for(lambda: read(nested / 'jail.json').get('phase') == 'settled' and
                     any(e['code']=='tree_unknown' for e in read(attempt / 'jail.json').get('errors', [])))
            require(read(nested / 'jail.json')['lifetime']['tree_empty'], 'tool left processes')
            require(read(attempt / 'jail.json')['lifetime']['tree_empty'] is None,
                    'lost operator acknowledged tool cleanup')
            def recovered():
                report = json.loads(sp.check_output([binary, 'recover', '--json'], cwd=work, env=env, timeout=10))
                return report['unresolved'] == 0 and any(row['id'] == attempt.name and
                    row['recovery']['status'] == 'verified' for row in report['attempts'])
            wait_for(recovered)
            require(any(c['path'] == 'running' for c in read(attempt / 'overlay.json')['changes'])
                    and not (work / 'running').exists(), 'interrupted workspace changes were lost')
            require(directory.parent == Path('/private/tmp') and directory.name.startswith('ukai-tools-'),
                    'unexpected tool socket directory')
            wait_for(lambda: not directory.exists())
            print(json.dumps(dict(case='operator-killed', processes=3, drained_ms=elapsed)), flush=True)
        finally:
            if proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=10)


PAIR = '''
import json, os, sys, time
from pathlib import Path
import ukai_vault as broker

name, url = sys.argv[1:]
fields = ["UKAI_VAULT_AUTH", "UKAI_VAULT_SOCKET", "UKAI_TOOL_SOCKET", "TEST_PROVIDER_TOKEN"]

def denied(path):
    os.environ.update(json.loads(Path(path).read_text()))
    for call in (lambda: broker.request("GET", url, timeout=2,
                 headers={"x-api-key":os.environ["TEST_PROVIDER_TOKEN"]}),
                 lambda: broker.tool("probe", timeout=2)):
        try: call()
        except TimeoutError: raise
        except OSError: continue
        raise RuntimeError("foreign connection accepted")

if name == "tool":
    assert not any(k in os.environ for k in fields)
    child = os.fork()
    if child == 0:
        denied("own")
        denied("other")
        os._exit(0)
    assert os.waitpid(child, 0)[1] == 0
else:
    own = {k:os.environ[k] for k in fields}
    Path("own").write_text(json.dumps(own))
    Path("ready").touch()
    while not Path("start").exists(): time.sleep(.02)
    denied("other")
    os.environ.update(own)
    result = broker.tool("probe")
    assert result.get("exit") == 0, result.get("exit")
    assert broker.request("GET", url, headers={"x-api-key":own["TEST_PROVIDER_TOKEN"],
                          "x-test-agent":name})[0] == 200
    Path("done").touch()
    while not Path("release").exists(): time.sleep(.02)
'''


def concurrent(binary, root, python, profile, url, keys, matches):
    """Keep both brokers live while each agent and tool child checks access."""
    jobs = {}
    try:
        for name, key in keys.items():
            trial = root / name
            work, env = setup(trial)
            shutil.copytree(profile.parent, trial / 'config/launch')
            sp.run([binary, 'auth', 'set', 'fixture'], input=key+'\n', env=env, cwd=work,
                   text=True, capture_output=True, check=True, timeout=10)
            shutil.copyfile(Path(__file__).with_name('ukai_vault.py'), work / 'ukai_vault.py')
            (work / 'pair.py').write_text(PAIR)
            grant = dict(name='probe', toolchain='python', argv=[str(python), '-B', 'pair.py', 'tool', url])
            jobs[name] = sp.Popen([binary, 'run', '--launch', 'fixture', '--strict-vault', '--isolate',
                                   '--tool', json.dumps(grant), '--toolchain', 'python', '--terminal', 'detach',
                                   '--limit', 'wall=30s', '--', python, '-B', 'pair.py', name, url],
                                  env=env, cwd=work, stdin=sp.DEVNULL, stdout=sp.PIPE, stderr=sp.PIPE)

        def reached(flag):
            for name, job in jobs.items():
                if job.poll() is not None:
                    raise RuntimeError(f'{name} stopped before {flag}: {job.communicate()[1][-500:]}')
            return all(list((root / n).glob('data/attempts/*/overlay/upper/'+flag)) for n in jobs)

        wait_for(lambda: reached('ready'))
        spaces = {n: next((root / n).glob('data/attempts/*/overlay/upper')) for n in jobs}
        for name, other in [('alice', 'bob'), ('bob', 'alice')]:
            (spaces[name] / 'other').write_bytes((spaces[other] / 'own').read_bytes())
            (spaces[name] / 'start').touch()
        wait_for(lambda: reached('done'), 18)
        require(sorted(matches) == [('alice', True), ('bob', True)], 'unexpected provider request')
        for space in spaces.values():
            (space / 'release').touch()
        for name, job in jobs.items():
            job.communicate(timeout=10)
            attempt = spaces[name].parent.parent
            agent = read(attempt / 'jail.json')
            tool = read(next(attempt.glob('tools/*/data/attempts/*/jail.json')))
            require(job.returncode == 0 and not tool['credentials'] and
                    agent['lifetime']['native']['details']['vault']['injections_reserved'] == 1 and
                    all(j['lifetime']['tree_empty'] and j['lifetime']['integrity'] == 'verified'
                        for j in (agent, tool)), 'incomplete concurrent run')
        print(json.dumps(dict(case='concurrent', agents=2, verified_trees=4, placements=2)), flush=True)
    finally:
        for job in jobs.values():
            if job.poll() is None:
                job.terminate()
                job.communicate(timeout=12)


TCP_AGENT = '''
import base64, http.client, json, os, sys, time, urllib.parse
from pathlib import Path
if len(sys.argv)==2:
    assert "UKAI_VAULT_SOCKET" not in os.environ and "ALL_PROXY" not in os.environ
    for op in [lambda:os.fork(), lambda:os.posix_spawn("/usr/bin/true",["true"],{})]:
        try: op()
        except PermissionError: pass
        else: raise RuntimeError("unexpected child")
    proxy, placeholder = os.environ["HTTP_PROXY"], os.environ["TEST_PROVIDER_TOKEN"]
    Path("details").write_text(json.dumps((proxy,placeholder)))
    Path("ready").touch()
    while not Path("start").exists(): time.sleep(.025)
else:
    proxy, placeholder = json.loads(sys.stdin.read())
p=urllib.parse.urlsplit(proxy)
conn=http.client.HTTPConnection(p.hostname,p.port,timeout=3)
auth=base64.b64encode((p.username+":"+p.password).encode()).decode()
try:
    conn.request("GET", sys.argv[1],headers={"Proxy-Authorization":"Basic "+auth,"x-api-key":placeholder})
    status=conn.getresponse().status
except (ConnectionError,http.client.RemoteDisconnected):
    if len(sys.argv)==2: raise
else:
    if len(sys.argv)!=2 or status!=200: raise RuntimeError("peer check failed")
finally:
    conn.close()
'''


def strict_http(binary, root, profile, python, url, key, received):
    work, env = setup(root)
    shutil.copytree(profile.parent, root / 'config/launch')
    sp.run([binary, 'auth', 'set', 'fixture'], input=key+'\n', env=env, cwd=work,
           text=True, capture_output=True, check=True, timeout=10)
    cmd = [binary, 'run', '--launch', 'fixture', '--strict-proxy', '--terminal', 'detach',
           '--limit', 'wall=15s', '--toolchain', 'python', '--', python, '-c']
    agent = sp.Popen([*cmd, TCP_AGENT, url+'/allowed'], cwd=work, env=env,
                     stdout=sp.PIPE, stderr=sp.PIPE, stdin=sp.DEVNULL)
    try:
        wait_for(lambda: (work/'ready').exists() or agent.poll() is not None)
        require(agent.poll() is None, 'stock transport unavailable')
        # A separate, simultaneous test process gets all of the disposable
        # connection settings. The live owning process must still be required.
        sp.run([python, '-c', TCP_AGENT, url+'/allowed', 'other'], env=env, cwd=work,
               input=(work/'details').read_bytes(), capture_output=True, check=True, timeout=6)
        require(not received, 'non-owner request reached collector')
        (work/'start').touch()
        agent.communicate(timeout=10)
        require(agent.returncode == 0 and received == [('/allowed', True, False)],
                'missing stock proxy positive control')
        received.clear()
        attempt = next(root.glob('data/attempts/att_*'))
        receipt = read(attempt/'jail.json')
        vault = receipt['lifetime']['native']['details']['vault']
        require(vault['peer_authority'] == 'pinned_agent_tcp_socket' and
                vault['injections_reserved'] == 1 and receipt['lifetime']['tree_empty'],
                'wrong TCP identity evidence')
        replacement = sp.run([*cmd, 'import os; os.execv("/usr/bin/true",["true"])'],
                             env=env, cwd=work, capture_output=True, timeout=12)
        other = next(p for p in root.glob('data/attempts/att_*') if p != attempt)
        require(replacement.returncode != 0 and read(other/'guardian.json')['guard_denials'] > 0
                and read(other/'jail.json')['lifetime']['tree_empty'], 'missing TCP agent exec denial')
        print(json.dumps(dict(case='strict-proxy', wrong_peers_denied=1, placements=1,
                              child_operations_denied=3)), flush=True)
    finally:
        if agent.poll() is None:
            agent.terminate()
            agent.communicate(timeout=10)



def strict(app, root, python):
    work, env = setup(root)
    binary = app / 'Contents/MacOS/ukai'
    key = secrets.token_hex(24)
    sp.run([binary, 'auth', 'set', 'fixture'], input=key+'\n', env=env, cwd=work,
           text=True, capture_output=True, check=True, timeout=10)
    received = []
    keys = {name: secrets.token_hex(24) for name in ('alice', 'bob')}
    matches = []

    class Collector(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            name = self.headers.get('x-test-agent')
            if name in keys:
                matches.append((name, self.path == '/allowed' and 'Proxy-Authorization' not in self.headers
                                and self.headers.get('x-api-key') == keys[name]))
            else:
                received.append((self.path, self.headers.get('x-api-key') == key,
                                 'Proxy-Authorization' in self.headers))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'ok')

    with HTTPServer(('127.0.0.1', 0), Collector) as server:
        host = f'127.0.0.1:{server.server_port}'
        url = 'http://' + host
        profile = root / 'config/launch/fixture.toml'
        profile.parent.mkdir(mode=0o700, exist_ok=True)
        profile.write_text(f"""name = "fixture"
jail = "agent"
home_is_state = true
[credentials.fixture]
mode = "vault"
source = "@config/credentials/fixture"
env = "TEST_PROVIDER_TOKEN"
hosts = ["{url}"]
paths = ["/allowed"]
allow_plaintext = true
header = {{ name = "x-api-key" }}
[network]
allow = ["{host}"]
""")
        profile.chmod(0o600)
        (work / 'check.cjs').write_text(NODE)
        (work / 'agent.py').write_text(AGENT)
        shutil.copyfile(Path(__file__).with_name('ukai_vault.py'), work / 'ukai_vault.py')
        grants = [dict(name='test', toolchain='node', argv=['node', '--test', 'check.cjs']),
                  dict(name='edit', write=True, argv=['/usr/bin/touch', 'approved']),
                  dict(name='fetch', allow_host=[host], argv=['/usr/bin/curl', '--max-time', '5',
                       '--noproxy', '', '-fsS', url+'/public'])]
        opts = [part for g in grants for part in ('--tool', json.dumps(g))]
        threading.Thread(target=server.serve_forever, daemon=True).start()
        strict_http(binary, root/'tcp', profile, python, url, key, received)
        concurrent(binary, root, python, profile, url+'/allowed', keys, matches)
        require(not received, 'unexpected request from another agent or child')
        proc = sp.Popen([binary, 'run', '--launch', 'fixture', '--strict-vault', '--isolate',
                         '--terminal', 'detach', '--toolchain', 'python', '--limit', 'wall=25s',
                         *opts, '--', python, 'agent.py', url], env=env, cwd=work,
                        stdin=sp.DEVNULL, stdout=sp.PIPE, stderr=sp.PIPE, text=True)
        try:
            wait_for(lambda: proc.poll() is not None or list(root.glob('data/attempts/*/overlay/upper/ready')))
            if proc.poll() is None:
                upper = next(root.glob('data/attempts/*/overlay/upper'))
                info = read(upper / 'synthetic')
                # A second same-user process has an exact copy of the synthetic
                # login, placeholder and endpoints. Both peers must reject it.
                code = '''import ukai_vault as b, os, sys
for call in (lambda:b.request("GET",sys.argv[1]+"/allowed",headers={"x-api-key":os.environ["TEST_PROVIDER_TOKEN"]}),lambda:b.tool("edit")):
 try: call()
 except (OSError, ConnectionError): pass
 else: raise RuntimeError("wrong peer accepted")
'''
                sp.run([python, '-c', code, url], cwd=Path(__file__).resolve().parent,
                       env={**env, **info, 'PYTHONDONTWRITEBYTECODE': '1'}, check=True, timeout=6)
                require(not received and not (upper / 'approved').exists(), 'wrong peer was accepted')
                (upper / 'continue').touch()
            out, err = proc.communicate(timeout=30)
        finally:
            if proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=10)
            server.shutdown()
        require(proc.returncode == 0, (out+err)[-1000:])
        require(received == [('/allowed', True, False), ('/public', False, False)], str(received))
        require(not (work / 'approved').exists(), 'agent modified source checkout')
        attempt = next((root / 'data/attempts').glob('att_*'))
        receipt = read(attempt / 'jail.json')
        review = json.loads(sp.check_output([binary, 'review', attempt.name, '--json'],
                                            env=env, cwd=work, timeout=10))
        require(review['vault_uses'] == 1 and
                receipt['lifetime']['native']['details']['vault']['injections_reserved'] == 1,
                'Final vault reservation missing in receipt or review')
        require(receipt['credentials'][0]['binding'] == 'first_agent_exec' and
                receipt['lifetime']['tree_empty'], 'missing strict binding or cleanup')
        tools = [read(f) for f in attempt.glob('tools/*/data/attempts/*/jail.json')]
        require(len(tools) == 3 and all(not j['credentials'] and j['lifetime']['tree_empty']
                                        for j in tools), 'missing credential-free tool proof')
        require(key not in out + err and not any(key.encode() in p.read_bytes()
                for p in attempt.rglob('*') if p.is_file()), 'synthetic provider value leaked')
        # Darwin may terminate a denied replacement image instead of
        # returning EPERM to the caller. Check the actual guardian denial.
        replace = sp.run([binary, 'run', '--launch', 'fixture', '--strict-vault',
                          '--terminal', 'detach', '--toolchain', 'python', '--',
                          python, '-c', 'import os; os.execv("/usr/bin/true",["true"])'],
                         env=env, cwd=work, capture_output=True, timeout=15)
        other = next(p for p in (root / 'data/attempts').glob('att_*') if p != attempt)
        require(replace.returncode != 0 and read(other / 'guardian.json')['guard_denials'] > 0
                and read(other / 'jail.json')['lifetime']['tree_empty'], 'missing replacement denial')
        print(json.dumps(dict(case='strict', verified_tools=len(tools), wrong_peers_denied=2,
                              placements=1, child_operations_denied=3)), flush=True)
        interrupted_tool(binary, root, work, env, python)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--app', type=Path, required=True)
    parser.add_argument('--python', type=Path, required=True, help='Interpreter in the native Python toolchain')
    parser.add_argument('--repeat', type=int, default=2)
    parser.add_argument('--launchd', action='store_true', help='Use a temporary, unique login job once')
    args = parser.parse_args()
    require(1 <= args.repeat <= 20, 'Repeat must be in 1..20')
    with tempfile.TemporaryDirectory(prefix='ukai-native-security-') as tmp:
        base = Path(tmp).resolve()
        app = args.app.resolve()
        py = args.python.absolute()
        strict(app, base / 'strict', py)
        for n in range(args.repeat):
            for mode in ('detached', 'node', 'pressure'):
                crash(app, base / f'{mode}-{n}', py, mode, args.launchd and n == 0 and mode == 'detached')
        crash(app, base / 'stalled', py, 'stalled')
