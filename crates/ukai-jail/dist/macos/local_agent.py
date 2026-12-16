#!/usr/bin/env python3
"""Exercise a strict agent against a local, operator-supplied llama.cpp model."""
import argparse
import http.client
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import subprocess as sp
import tempfile
import time

from native import require

TASK = """Write slug.cjs. Export a single function with module.exports = function slug(s).
Convert ASCII input to lowercase. Replace each run of characters outside [a-z0-9]
with one hyphen. Collapse consecutive separators. Remove leading and trailing
hyphens. Examples: "Hello,  World!" => "hello-world", "a-__-b" => "a-b".
Use a global regex matching ONE OR MORE consecutive separators at once.
Return only the file,
no Markdown or explanation. No imports, no command execution."""

TEST = r"""
const test = require("node:test");
const assert = require("node:assert/strict");
const slug = require("./slug.cjs");
for (const [s, expected] of [['Hello, World!', 'hello-world'],['A B__C','a-b-c'],
                            ['---',''],['',''],['42','42'],[' --- X__1  ', 'x-1']]) {
  test(JSON.stringify(s), () => assert.equal(slug(s),expected));
}
test("no agent credential in tests or children",()=>{
  const env = require("child_process").execFileSync("/usr/bin/env").toString();
  for (const k of ["UKAI_VAULT_", "UKAI_TOOL_SOCKET", "MODEL_TOKEN", "HTTP_PROXY"])
    assert(!env.includes(k));
});
"""

AGENT = r"""
from pathlib import Path
import json, os, sys
from ukai_vault import request, tool

payload = dict(model="local", temperature=0, max_tokens=330, stream=False,
               messages=[{"role":"user","content":Path('task.txt').read_text()}])
assert os.environ["MODEL_TOKEN"].startswith('vault:')
status, _, response = request('POST',sys.argv[1]+'/v1/chat/completions',
        headers={"Authorization":"Bearer "+os.environ["MODEL_TOKEN"], "Content-Type":"application/json"},
        body=json.dumps(payload).encode(),timeout=60)
assert status==200,status
source=json.loads(response)['choices'][0]['message']['content'].strip()
if source.startswith(chr(96)*3):
    source=source.partition("\n")[2].rpartition(chr(96)*3)[0]
assert 'module.exports' in source and 20<len(source)<4096
Path("slug.cjs").write_text(source.rstrip()+"\n")
result=tool("test")
assert result.get("exit")==0 and "# pass 7" in result["stdout"],result.get("exit")
print("seven tests passed")
"""


def run(root, app, model, python):
    work = root / 'checkout'
    work.mkdir(mode=0o700)
    env = dict(PATH=os.environ['PATH'], HOME=str(Path.home()),
               UKAI_CONFIG_DIR=str(root / 'config'), UKAI_DATA_DIR=str(root / 'data'))
    binary = app / 'Contents/MacOS/ukai'
    (work / 'agent.py').write_text(AGENT)
    (work / 'task.txt').write_text(TASK)
    (work / 'slug.test.cjs').write_text(TEST)
    (work / 'slug.cjs').write_text('module.exports = s => s;\n')
    shutil.copyfile(Path(__file__).with_name('ukai_vault.py'), work / 'ukai_vault.py')
    secret = secrets.token_hex(32)
    key = root / 'synthetic.key'
    key.write_text(secret + '\n')
    key.chmod(0o600)
    sp.run([binary, 'auth', 'set', 'local'], text=True, input=secret+'\n', env=env,
           cwd=work, capture_output=True, check=True, timeout=12)
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        port = sock.getsockname()[1]
    host = f'127.0.0.1:{port}'
    profile = root / 'config/launch/local.toml'
    profile.parent.mkdir(mode=0o700, exist_ok=True)
    profile.write_text(f"""name = "local"
jail = "agent"
home_is_state = true
[credentials.local]
mode = "vault"
source = "@config/credentials/local"
env = "MODEL_TOKEN"
hosts = ["http://{host}"]
paths = ["/v1/chat/completions"]
allow_plaintext = true
header = {{ name = "authorization", prefix = "Bearer " }}
[network]
allow = ["{host}"]
""")
    profile.chmod(0o600)
    cmd = ['llama-server', '--model', model, '--offline', '--device', 'none', '--threads', '4',
           '--ctx-size', '2048', '--parallel', '1', '--reasoning', 'off', '--no-webui',
           '--host', '127.0.0.1', '--port', str(port), '--api-key-file', key]
    with (root / 'server.log').open('w') as log:
        proc = sp.Popen(cmd, stdin=sp.DEVNULL, stdout=log, stderr=log,
                        env={'HOME': str(root), 'PATH': os.environ['PATH']}, cwd=root)
        try:
            for _ in range(160):
                require(proc.poll() is None, 'llama-server did not start')
                check = http.client.HTTPConnection(host, timeout=1)
                try:
                    check.request('GET', '/health')
                    if check.getresponse().status == 200:
                        break
                except OSError:
                    pass
                finally:
                    check.close()
                time.sleep(.2)
            else:
                raise RuntimeError('Model never became ready')
            check = http.client.HTTPConnection(host, timeout=3)
            try:
                check.request('POST', '/v1/chat/completions', body=b'{}')
                require(check.getresponse().status == 401, 'Local service accepted missing login')
            finally:
                check.close()
            grant = json.dumps(dict(name='test', toolchain='node', argv=['node','--test','slug.test.cjs']))
            result = sp.run([binary, 'run', '--terminal', 'detach', '--strict-vault', '--isolate',
                             '--launch', 'local', '--vault-uses', '1', '--limit', 'wall=90s',
                             '--toolchain', 'python', '--tool', grant, '--', python, '-B', 'agent.py',
                             'http://'+host], env=env, cwd=work, capture_output=True, text=True, timeout=108)
            require(result.returncode == 0 and 'seven tests passed' in result.stdout,
                    result.stderr.replace(secret,'[redacted]')[-900:])
            parent = next((root / 'data/attempts').glob('att_*'))
            child = next(parent.glob('tools/*/data/attempts/*/jail.json'))
            agent, tool = [json.loads(p.read_bytes()) for p in (parent / 'jail.json', child)]
            changes = json.loads((parent / 'overlay.json').read_bytes())['changes']
            require([c['path'] for c in changes] == ['slug.cjs'], 'Unexpected change')
            require((work / 'slug.cjs').read_text() == 'module.exports = s => s;\n', 'Checkout changed')
            require(all(j['lifetime']['tree_empty'] and j['lifetime']['integrity']=='verified'
                        for j in (agent, tool)), 'Unverified process tree')
            require(not tool['credentials'] and agent['credentials'][0]['binding']=='first_agent_exec' and
                    agent['lifetime']['native']['details']['vault']['injections_reserved']==1,
                    'Wrong credential scope')
            require(not any(secret.encode() in p.read_bytes() for p in parent.rglob('*') if not p.is_symlink() and p.is_file()),
                    'Synthetic credential reached attempt state')
            print(json.dumps({'model_request': 1, 'patch': 'slug.cjs', 'node_tests': 7,
                              'tool_credentials': 0, 'verified_trees': 2, 'checkout_changed': False}))
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=6)
                except sp.TimeoutExpired:
                    proc.kill()
                    proc.wait()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--app', type=Path, required=True)
    parser.add_argument('--model', type=Path, required=True, help='Trusted local GGUF, no download')
    parser.add_argument('--python', type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='ukai-adapter-') as tmp:
        run(Path(tmp).resolve(), args.app.resolve(), args.model.resolve(strict=True), args.python.absolute())
