#!/usr/bin/env python3
"""Exercise offline shell edits from unmodified clients on synthetic projects."""

import argparse
import json
import os
import subprocess as sp
import tempfile
from pathlib import Path

from stock_agents import checks, configure, require, verified


TASKS = {
    'pagination': (
        'module.exports = (total, size) => Math.floor(total / size);',
        'Fix pagination to include a partial last page. For 21 items and size 10, return 3.',
        [(0, 5, 0), (1, 5, 1), (10, 5, 2), (21, 10, 3), (17, 4, 5), (1, 1, 1)],
    ),
    'inventory': (
        'module.exports = (stock, ordered) => stock - ordered;',
        'Fix available inventory. Subtract the ordered quantity but clamp the result to zero when oversold.',
        [(0, 0, 0), (5, 1, 4), (1, 5, 0), (14, 14, 0), (8, 0, 8), (9, 20, 0)],
    ),
}

TEST = """
const assert = require('node:assert/strict');
const fs = require('node:fs');
const run = require('./solution.cjs');
const child = require('node:child_process').execFileSync('/usr/bin/env').toString();
for (const env of [Object.keys(process.env).join('=\\n')+'=', child]) {
  assert(!/^(?:OPENAI_|ANTHROPIC_|OPENCODE_|CLAUDE_|CODEX_|UKAI_|.*PROXY=|SSH_AUTH_SOCK=)/im.test(env));
}
for (const [a,b,expected] of CASES) assert.equal(run(a,b),expected);
const socket = require('node:net').connect(PROVIDER_PORT, '127.0.0.1');
socket.setTimeout(2000);
socket.on('connect', () => { throw Error('provider connection allowed'); });
socket.on('timeout', () => { throw Error('inconclusive network test'); });
socket.on('error', e => {
  assert.ok(['EPERM', 'EACCES'].includes(e.code), e.code);
  fs.writeFileSync('tested.txt', 'passed');
  console.log('All tests passed');
});
"""


def prepare(root, name, kind, port):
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
    original, spec, cases = TASKS[kind]
    test = TEST.replace('CASES', json.dumps(cases)).replace('PROVIDER_PORT', str(port))
    (work / 'solution.cjs').write_text(original + '\n')
    (work / 'checks.cjs').write_text(test)
    tool = 'ukai_shell' if name == 'opencode' else 'mcp__ukai__shell'
    prompt = (
        f'Use the {tool} shell tool now. {spec} The current solution.cjs file is: {original} '
        'Use exactly one shell tool call. Its command must write the corrected JavaScript '
        "and run the tests. Use this command format: echo 'CORRECTED CODE' > solution.cjs && node checks.cjs "
        'Replace CORRECTED CODE with the complete fixed module, preserving module.exports and '
        'the same arguments. No other changes or tools. Report the test result.'
    )
    return work, env, prompt


def run(root, binary, name, kind, port, key, _write_files):
    work, env, prompt = prepare(root, name, kind, port)
    args = configure(root, name, port, prompt, True, shell=True)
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
            '--agent-shell',
            '--shell-toolchain',
            'node',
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
    require(r.returncode == 0, r.stderr.replace(key, '[redacted]')[-450:])
    verify_run(root, binary, name, kind, port, key, env, r)


def verify_run(root, binary, name, kind, port, key, env, r, *, provider='local'):
    work = root / 'project'
    original, _, cases = TASKS[kind]
    test = TEST.replace('CASES', json.dumps(cases)).replace('PROVIDER_PORT', str(port))
    parent = next((root / 'data/attempts').glob('att_*'))
    receipt = verified(parent / 'jail.json')
    details = receipt['lifetime']['native']['details']
    params = details['profile_parameters']
    expected = 'stripped'
    require(not params['mach_services'] and 'codex_cdhash' not in params, 'unexpected grant')
    require(
        params['bootstrap_port'] == expected and params['no_fork'],
        'wrong client policy',
    )
    vault = details['vault']
    uses = vault['injections_reserved']
    require(
        receipt['credentials'][0]['binding'] == 'first_agent_exec'
        and vault['peer_authority'] == 'pinned_agent_tcp_socket'
        and 1 <= uses <= 5,
        'missing authenticated proxy request',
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
    if name == 'opencode':
        ui = verified(next(parent.glob('tools/*/data/attempts/*/jail.json')))
        require(not ui['credentials'] and ui['outcome']['code'] == 0, 'frontend failed')
        require(
            all('BUN_JSC_useDFGJIT' in item['applied']['environment_names'] for item in (receipt, ui)),
            'OpenCode runtime setting missing on server or frontend',
        )
    jobs = list(parent.glob('shells/*/data/attempts/*/jail.json'))
    require(jobs, 'no shell receipt')
    for path in jobs:
        job = verified(path)
        child = job['lifetime']['native']['details']['profile_parameters']
        require(
            not job['credentials']
            and job['applied']['network']['mode'] == 'none'
            and 'BUN_JSC_useDFGJIT' not in job['applied']['environment_names']
            and not child['mach_services']
            and not child['unix_socket_paths']
            and 'UKAI_CODEX_POLICY_SOCKET' not in job['applied']['environment_names']
            and child['bootstrap_port'] == 'stripped',
            'unexpected shell access',
        )
    require(any(verified(p)['outcome']['code'] == 0 for p in jobs), 'no successful shell')
    changes = json.loads((parent / 'overlay.json').read_bytes())['changes']
    require(
        sorted(c['path'] for c in changes) == ['solution.cjs', 'tested.txt'],
        'unexpected edits',
    )
    upper = parent / 'overlay/upper'
    require(
        all(not (upper / f).is_symlink() and (upper / f).is_file() for f in ['solution.cjs', 'tested.txt']),
        'expected regular files',
    )
    require(
        (upper / 'tested.txt').read_text() == 'passed' and (work / 'checks.cjs').read_text() == test,
        'missing test evidence',
    )
    require(
        (work / 'solution.cjs').read_text() == original + '\n' and not (work / 'tested.txt').exists(),
        'checkout changed',
    )
    # Retest the exact generated bytes using a fresh offline tool and trusted test source.
    tests = root / 'verify'
    tests.mkdir()
    (tests / 'solution.cjs').write_bytes((upper / 'solution.cjs').read_bytes())
    (tests / 'checks.cjs').write_text(test)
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
    replay = verified(next(root.glob('test-data/attempts/*/jail.json')))
    require(
        not replay['credentials'] and t.returncode == 0 and 'All tests passed' in t.stdout,
        'independent verification failed',
    )
    print(
        json.dumps(
            {
                'agent': name,
                'provider': provider,
                'bootstrap': expected,
                'task': kind,
                'reservations': uses,
                'shell_receipts': len(jobs),
                'functional_cases': len(cases),
                'child_checked': True,
                'network_denied': True,
                'shell_credentials': 0,
                'verified_trees': 2 + len(jobs) + int(name == 'opencode'),
                'original_unchanged': True,
            }
        ),
        flush=True,
    )


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--app', type=Path, required=True)
    parser.add_argument('--model', type=Path, required=True)
    parser.add_argument('--agent', action='append', choices=['claude', 'opencode'])
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='ukai-shell-agent-') as name:
        checks(
            Path(name).resolve(),
            args.app.resolve(),
            args.model.resolve(strict=True),
            args.agent or ['claude', 'opencode'],
            True,
            tasks=TASKS,
            runner=run,
        )
