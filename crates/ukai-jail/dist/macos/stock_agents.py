#!/usr/bin/env python3
"""Exercise the actual CLI binaries with a local GGUF, disposable profiles and offline tests."""

import argparse
import http.client
import json
import os
import re
import secrets
import socket
import subprocess as sp
import tempfile
import time
from pathlib import Path

from native import require

TASKS = {
    'dedup': (
        (
            'Repair the webhook deduplicator. Current file: module.exports = events => events; '
            'Given an array of event objects, return a new array containing only the FIRST event '
            'for each id, in original input order. Preserve object identity. Each id is a string '
            'or a number. The number 1 and string "1" are distinct. Use a Set and never mutate inputs.'
        ),
        [
            ([], []),
            ([{'id': 5}], [{'id': 5}]),
            ([{'id': 1, 'v': 7}, {'id': 1, 'v': 4}], [{'id': 1, 'v': 7}]),
            ([{'id': n} for n in (3, 5, 3, 1, 5)], [{'id': n} for n in (3, 5, 1)]),
            ([{'id': n} for n in (1, '1', 1)], [{'id': 1}, {'id': '1'}]),
            (
                [{'id': n} for n in ('__proto__', 0, '', 0)],
                [{'id': n} for n in ('__proto__', 0, '')],
            ),
        ],
    ),
    'intervals': (
        (
            'Fix two bugs in the JavaScript meeting scheduler. Keep the existing algorithm. '
            'It currently mutates the input and fails to merge touching intervals. '
            'The outer array AND every nested pair are frozen. A shallow spread is insufficient. '
            'Deep-copy each pair with map before sorting. Compare with <= instead of <. '
            'Input [[5,8],[1,5],[2,4]] must give [[1,8]]. Here is the full file:\n'
            'module.exports = function(intervals) {\n'
            '  const sorted = intervals.sort((a,b) => a[0]-b[0]);\n'
            '  const result = [];\n'
            '  for (const pair of sorted) {\n'
            '    const prev = result[result.length-1];\n'
            '    if (prev && pair[0] < prev[1]) prev[1] = Math.max(prev[1], pair[1]);\n'
            '    else result.push(pair);\n'
            '  }\n'
            '  return result;\n'
            '};\n'
        ),
        [
            ([], []),
            ([[5, 9]], [[5, 9]]),
            ([[10, 12], [1, 2]], [[1, 2], [10, 12]]),
            ([[1, 4], [4, 8], [2, 5]], [[1, 8]]),
            ([[1, 8], [3, 5], [9, 10]], [[1, 8], [9, 10]]),
            ([[-2, 1], [1, 1], [-4, -2]], [[-4, 1]]),
        ],
    ),
}


def options(name, url, task, write_files, shell=False):
    require(name in ('claude', 'opencode'), 'unsupported native agent')
    if name == 'claude':
        env = {
            'ANTHROPIC_BASE_URL': url,
            'CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC': '1',
            'DISABLE_AUTOUPDATER': '1',
        }
        if shell:
            return env, [
                '-p',
                '--no-session-persistence',
                '--model',
                'claude-sonnet-4-6',
                '--output-format',
                'json',
                '--restricted',
                '--strict-mcp-config',
                '--tools',
                '',
                '--permission-mode',
                'acceptEdits',
                '--system-prompt',
                (
                    'You are a tool-using assistant. Respond to shell requests with a real '
                    'tool invocation. Only after you receive the tool result, say DONE.'
                ),
                task,
            ]
        if write_files:
            return env, [
                '-p',
                '--no-session-persistence',
                '--model',
                'claude-sonnet-4-6',
                '--output-format',
                'json',
                '--restricted',
                '--strict-mcp-config',
                '--tools',
                'Read,Write',
                '--allowedTools',
                'Read,Write',
                '--permission-mode',
                'acceptEdits',
                '--system-prompt',
                (
                    'You are a tool-using assistant. Respond to file creation requests with a real '
                    'tool invocation. Only after you receive the tool result, say DONE.'
                ),
                task,
            ]
        return env, [
            '-p',
            '--bare',
            '--model',
            'claude-sonnet-4-6',
            '--tools',
            '',
            '--system-prompt',
            'Return only the requested program text.',
            task,
        ]
    provider = 'anthropic' if write_files else 'openai'
    model = 'anthropic/claude-sonnet-4-6' if write_files else 'openai/gpt-5.4'
    conf = {
        'enabled_providers': [provider],
        'provider': {provider: {'options': {'baseURL': url + '/v1'}}},
        'permission': {'*': 'deny', 'edit': 'allow', 'read': 'allow'} if write_files else 'deny',
    }
    return {
        'OPENCODE_CONFIG_CONTENT': json.dumps(conf),
        'OPENCODE_DISABLE_MODELS_FETCH': 'true',
        'OPENCODE_DISABLE_DEFAULT_PLUGINS': 'true',
        'OPENCODE_DISABLE_LSP_DOWNLOAD': 'true',
        'OPENCODE_DISABLE_AUTOUPDATE': 'true',
    }, ['run', '--title', 'Local repair', '-m', model, task]


def configure(root, name, port, task, write_files, shell=False):
    # Model labels select the stock clients' wire formats. The only provider
    # allowed by these profiles is this fixture's local llama-server.
    loop = f'127.0.0.1:{port}'
    host = f'loopback.ukai.invalid:{port}' if name == 'opencode' or shell else loop
    url = 'http://' + host
    extras, args = options(name, url, task, write_files, shell)
    return write_profile(root, name, url, extras, args, write_files, sorted({loop, host}))


def write_profile(root, name, url, extras, args, write_files, destinations, *, source=None):
    cfg = root / 'cfg/launch'
    cfg.mkdir(parents=True, mode=0o700)
    lines = [
        f'name = "{name}"',
        'jail = "agent"',
        'home_is_state = true',
        'state = "attempt"',
    ]
    if name == 'opencode':
        lines += ['state_subdirs = ["config/opencode","cache/opencode","data/opencode","state/opencode"]']
    else:
        lines.append('state_var = "CLAUDE_CONFIG_DIR"')
    lines += ['[environment]'] + [f'{k} = {json.dumps(v)}' for k, v in extras.items()]
    if name == 'claude':
        lines.append('CLAUDE_CODE_TMPDIR = { state = "private" }')
    if name == 'opencode':
        lines += [
            'XDG_' + k.upper() + '_HOME = { state = "' + k + '" }'
            for k in ('config', 'cache', 'data', 'state')
        ]
    messages = name == 'claude' or (name == 'opencode' and write_files)
    token = 'ANTHROPIC_API_KEY' if messages else 'OPENAI_API_KEY'
    header = '{name="x-api-key"}' if messages else '{name="authorization",prefix="Bearer "}'
    path = '/v1/messages' if messages else '/v1/responses'
    lines += [
        '[credentials.local]',
        'mode = "vault"',
        'source = ' + json.dumps(str(source or '@config/credentials/local')),
        f'env = "{token}"',
        f'hosts = ["{url}"]',
        f'paths = ["{path}"]',
        'allow_plaintext = ' + ('true' if source is None else 'false'),
        'header = ' + header,
        '[network]',
        'allow = ' + json.dumps(destinations),
    ]
    profile = cfg / (name + '.toml')
    profile.write_text('\n'.join(lines) + '\n')
    profile.chmod(0o600)
    return args


def verified(path):
    j = json.loads(path.read_bytes())
    require(
        j['lifetime']['tree_empty'] and j['lifetime']['integrity'] == 'verified',
        'unverified process tree',
    )
    return j


def repair_prompt(name, spec, write_files):
    if write_files:
        tool = 'Write' if name == 'claude' else 'write'
        prompt = (
            f'Use the {tool} tool now to create a NEW file named solution.cjs in this working directory. '
            'Do not use a shell, commands or tests. Everything you need is here. '
            + spec
            + ' Write the complete replacement in solution.cjs, in CommonJS using module.exports = function. '
            'Exactly one input parameter, no imports. Leave broken.cjs alone. Return the file using a '
            'tool call. Use a relative file path solution.cjs. Do not describe what you plan to do.'
        )
        if name == 'opencode':
            prompt += ' Call the write tool with filePath and content. Do not use apply_patch.'
        return prompt
    prompt = (
        spec + ' Return ONLY the complete JavaScript replacement for solution.cjs, '
        'beginning with module.exports = function. Exactly one input parameter. '
    )
    return prompt + 'No tools, Markdown, imports, explanation or other output.'


def solution(parent, work, stdout, write_files):
    changes = json.loads((parent / 'overlay.json').read_bytes())['changes']
    if write_files:
        require(
            [c['path'] for c in changes] == ['solution.cjs'] and not os.path.lexists(work / 'solution.cjs'),
            'expected only a private solution.cjs',
        )
        path = parent / 'overlay/upper/solution.cjs'
        require(
            not path.is_symlink() and path.is_file() and path.stat().st_size < 8192,
            'expected a small regular file',
        )
        data = path.read_bytes()
        require(data.startswith(b'module.exports'), 'expected raw module source')
        return data
    require(not changes, 'unexpected workspace change')
    source = stdout.strip()
    blocks = re.findall(r'(?ms)^(```|~~~)(?:javascript|js|cjs)?[ \t]*\n(.*?)^\1[ \t]*$', source)
    if blocks:
        require(len(blocks) == 1, 'ambiguous model response')
        source = blocks[0][1].strip()
    require(
        source.startswith('module.exports') and len(source) < 8192,
        'invalid model response',
    )
    return (source + '\n').encode()


def run(root, binary, name, kind, port, key, write_files):
    work = root / 'project'
    work.mkdir(parents=True, mode=0o700)
    (root / 'home').mkdir()
    env = {
        'PATH': os.environ['PATH'],
        'HOME': str(root / 'home'),
        'UKAI_CONFIG_DIR': str(root / 'cfg'),
        'UKAI_DATA_DIR': str(root / 'data'),
        'LANG': 'en_US.UTF-8',
    }
    sp.run(['/usr/bin/git', 'init', '--template=', '-q'], env=env, cwd=work, check=True)
    spec, cases = TASKS[kind]
    args = configure(root, name, port, repair_prompt(name, spec, write_files), write_files)
    original = spec.partition('Here is the full file:\n')[2] or 'module.exports = events => events;\n'
    fixture = work / ('broken.cjs' if write_files else 'solution.cjs')
    fixture.write_text(original)
    sp.run(
        [binary, 'auth', 'set', 'local'],
        text=True,
        input=key + '\n',
        cwd=work,
        env=env,
        capture_output=True,
        check=True,
        timeout=10,
    )
    r = sp.run(
        [
            binary,
            name,
            '--strict-proxy',
            '--isolate',
            '--vault-ttl',
            '150',
            '--vault-uses',
            '5',
            '--',
            *args,
        ],
        check=False,
        cwd=work,
        env=env,
        text=True,
        capture_output=True,
        stdin=sp.DEVNULL,
        timeout=185,
    )
    require(r.returncode == 0, r.stderr.replace(key, '[redacted]')[-530:])
    parent = next((root / 'data/attempts').glob('att_*'))
    receipt = verified(parent / 'jail.json')
    vault = receipt['lifetime']['native']['details']['vault']
    uses = vault['injections_reserved']
    require(
        receipt['credentials'][0]['binding'] == 'first_agent_exec'
        and vault['peer_authority'] == 'pinned_agent_tcp_socket'
        and 1 <= uses <= 5,
        'no authenticated proxy request',
    )
    if name == 'opencode':
        ui = verified(next(parent.glob('tools/*/data/attempts/*/jail.json')))
        require(
            not ui['credentials'] and ui['outcome']['code'] == 0,
            'frontend credential leak',
        )
    require(
        key not in r.stdout + r.stderr
        and all(
            key.encode() not in p.read_bytes()
            for p in parent.rglob('*')
            if not p.is_symlink() and p.is_file()
        ),
        'provider key in output or state',
    )
    require(fixture.read_text() == original, 'original workspace changed')
    source = solution(parent, work, r.stdout, write_files)
    # Never run model output on the host. A second Ukai run gets the code
    # in a fresh directory, without the provider profile or its credentials.
    tests = root / 'checks'
    tests.mkdir()
    (tests / 'solution.cjs').write_bytes(source)
    (tests / 'checks.cjs').write_text(
        """
const test = require('node:test');
const assert = require('node:assert/strict');
const run = require('./solution.cjs');
const cases = """
        + json.dumps(cases)
        + """;
for (const [i, [input, expected]] of cases.entries()) {
  test('case '+i, () => {
    input.forEach(Object.freeze);
    const result = run(Object.freeze(input));
    assert.deepEqual(result, expected);
    assert.notEqual(result, input);
    if (input.length && !Array.isArray(input[0]))
      result.forEach(e => assert.ok(input.includes(e)));
  });
}
test('tool and child have no provider access', () => {
  const child = require('node:child_process').execFileSync('/usr/bin/env').toString();
  for (const k of ['OPENAI_API_KEY', 'ANTHROPIC_API_KEY', 'HTTP_PROXY', 'OPENCODE_PASSWORD', 'UKAI_VAULT_'])
    assert(!child.includes(k) && !Object.keys(process.env).some(name => name.startsWith(k)));
});
"""
    )
    env.update(UKAI_DATA_DIR=str(root / 'test-data'), UKAI_CONFIG_DIR=str(root / 'test-cfg'))
    t = sp.run(
        [
            binary,
            'run',
            '--profile',
            'tool',
            '--isolate',
            '--toolchain',
            'node',
            '--limit',
            'wall=15s',
            '--',
            'node',
            '--test',
            'checks.cjs',
        ],
        check=False,
        cwd=tests,
        env=env,
        capture_output=True,
        text=True,
        stdin=sp.DEVNULL,
        timeout=31,
    )
    tool = verified(next(root.glob('test-data/attempts/*/jail.json')))
    require(
        not tool['credentials'] and t.returncode == 0 and '# pass 7' in t.stdout,
        'failed tests ' + str(re.findall(r'not ok \d+ - ([^\n]+)', t.stdout))[:180],
    )
    output = 'file_tool' if write_files else 'stdout'
    print(
        json.dumps(
            {
                'agent': name,
                'task': kind,
                'output': output,
                'reservations': uses,
                'node_tests': 7,
                'tool_credentials': 0,
                'verified_trees': 3 if name == 'opencode' else 2,
                'original_unchanged': True,
            }
        ),
        flush=True,
    )


def checks(root, app, model, names, write_files, *, tasks=TASKS, runner=run):
    binary = app / 'Contents/MacOS/ukai'
    sp.run(['codesign', '--verify', '--strict', app], check=True)
    key = secrets.token_hex(32)
    key_file = root / 'login'
    key_file.write_text(key + '\n')
    key_file.chmod(0o600)
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        port = sock.getsockname()[1]
    command = [
        'llama-server',
        '--model',
        model,
        '--offline',
        '--alias',
        'qwen3',
        '--ctx-size',
        '24576',
        '--parallel',
        '1',
        '--reasoning',
        'off',
        '--no-webui',
        '--host',
        '127.0.0.1',
        '--port',
        str(port),
        '--api-key-file',
        key_file,
        '--jinja',
        '--temp',
        '0',
        '--seed',
        '29',
        '--no-warmup',
    ]
    with (root / 'model.log').open('w') as log:
        proc = sp.Popen(
            command,
            stdin=sp.DEVNULL,
            stdout=log,
            stderr=log,
            env={'HOME': str(root), 'PATH': os.environ['PATH']},
            cwd=root,
        )
        try:
            for _ in range(160):
                require(proc.poll() is None, 'model failed to start')
                check = http.client.HTTPConnection('127.0.0.1', port, timeout=1)
                try:
                    check.request('GET', '/health')
                    if check.getresponse().status == 200:
                        break
                except OSError:
                    pass
                finally:
                    check.close()
                time.sleep(0.2)
            else:
                raise RuntimeError('model startup timed out')
            for path in ['/v1/responses', '/v1/messages']:
                check = http.client.HTTPConnection('127.0.0.1', port, timeout=3)
                try:
                    check.request('POST', path, body=b'{}')
                    require(
                        check.getresponse().status == 401,
                        'endpoint did not require a key',
                    )
                finally:
                    check.close()
            failures = []
            for name in names:
                for kind in tasks:
                    try:
                        runner(
                            root / (name + '-' + kind),
                            binary,
                            name,
                            kind,
                            port,
                            key,
                            write_files,
                        )
                    except (ValueError, StopIteration, sp.SubprocessError) as e:
                        failures.append((name, kind))
                        print(
                            json.dumps(
                                {
                                    'agent': name,
                                    'task': kind,
                                    'error': str(e).replace(key, '[redacted]')[:600],
                                }
                            ),
                            flush=True,
                        )
            require(not failures, f'failed cases {failures}')
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=6)
            except sp.TimeoutExpired:
                proc.kill()
                proc.wait()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--app', type=Path, required=True)
    parser.add_argument('--model', type=Path, required=True, help='Trusted local GGUF')
    parser.add_argument('--agent', action='append', choices=['claude', 'opencode'])
    parser.add_argument(
        '--write-files',
        action='store_true',
        help='Require a private file from the CLI and test it byte for byte',
    )
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='ukai-stock-') as name:
        checks(
            Path(name).resolve(),
            args.app.resolve(),
            args.model.resolve(strict=True),
            args.agent or ['claude', 'opencode'],
            args.write_files,
            runner=run,
        )
