"""Verify a native settlement repair, with a billable agent only on explicit request."""

import argparse
import collections
import datetime as dt
import hashlib
import json
import os
import random
import re
import shutil
import subprocess as sp
import tempfile
import time
from pathlib import Path

from hosted_agents import hosted_profile, read_credential
from native import EXECUTABLE, read_regular
from stock_agents import require, verified

HERE = Path(__file__).resolve().parent / 'fixtures/settlements'


def digest(data):
    return hashlib.sha256(data).hexdigest()


original = (HERE / 'project/src/monthly.cjs').read_bytes()


def info(**x):
    print(json.dumps(x), flush=True)


def environment(root):
    (root / 'home').mkdir(exist_ok=True)
    return dict(
        PATH=os.environ['PATH'],
        LANG='en_US.UTF-8',
        HOME=str(root / 'home'),
        UKAI_DATA_DIR=str(root / 'data'),
        UKAI_CONFIG_DIR=str(root / 'cfg'),
    )


def read_native(path):
    j = verified(path)
    require(j['lifetime']['boundary'] == 'native_tree', 'unexpected boundary')
    p = j['lifetime']['native']['details']['profile_parameters']
    require(p['bootstrap_port'] == 'stripped' and not p['mach_services'], 'unexpected bootstrap')
    return j


def tool(j):
    require(not j['credentials'] and j['applied']['network']['mode'] == 'none', 'tool grants')
    return j['outcome'].get('code')


def tests(binary, root, data, stage):
    root.mkdir()
    proj = root / 'project'
    shutil.copytree(HERE / 'project', proj)
    (proj / 'src/monthly.cjs').write_bytes(data)
    if stage != 'before':
        shutil.copyfile(HERE / 'private.test.cjs', proj / 'test/private.test.cjs')
    r = sp.run(
        [
            binary,
            'run',
            '--profile',
            'tool',
            '--isolate',
            '--toolchain',
            'node',
            '--limit',
            'wall=20s',
            '--',
            'node',
            '--test',
            '--test-reporter=tap',
        ],
        env=environment(root),
        cwd=proj,
        capture_output=True,
        text=True,
        stdin=sp.DEVNULL,
        timeout=40,
    )
    j = read_native(next(root.glob('data/attempts/*/jail.json')))
    code = tool(j)
    passed = re.findall(r'^# pass (\d+)$', r.stdout, re.M)
    failed = re.findall(r'^# fail (\d+)$', r.stdout, re.M)
    info(
        stage=stage,
        passed=passed,
        failed=failed,
        exit=r.returncode,
        native=True,
        tree_empty=True,
        tool_credentials=0,
    )
    if stage == 'before':
        require(
            code == r.returncode == 1 and failed == ['2'],
            'baseline did not reproduce both failures',
        )
    else:
        require(
            code == r.returncode == 0 and passed == ['12'] and failed == ['0'],
            'independent tests failed',
        )


def worktree(p):
    return {str(x.relative_to(p)): digest(x.read_bytes()) for x in p.rglob('*') if x.is_file()}


def repair(binary, root, name, provider, credential):
    work = root / 'project'
    shutil.copytree(HERE / 'project', work)
    env = environment(root)
    sp.run(['/usr/bin/git', 'init', '--template=', '-q'], env=env, cwd=work, check=True)
    before = worktree(work)
    source, key = read_credential(credential)
    toolname = 'mcp__ukai__shell' if name == 'claude' else 'ukai_shell'
    prompt = f"""Fix an incorrect monthly settlement report in this Git checkout. Only use the {toolname} shell for this job.
Start by reading README.md, src/monthly.cjs, bin/report.cjs and test/monthly.test.cjs and reproducing the bug with node --test. Do that in a single shell call.
Implement all README requirements. Edit only src/monthly.cjs and keep the module API. Do not edit tests. Rerun node --test after your edit and briefly summarize the fix and test results. Work efficiently, up to 4 shell calls."""
    host, args = hosted_profile(root, name, source, prompt, provider)
    if name == 'claude':
        args[args.index('--system-prompt') + 1] = (
            'Act as a software engineer in the provided project. Use the available shell tool to inspect, edit and test files. Stop after verifying your work.'
        )
    started = time.monotonic()
    r = sp.run(
        [
            binary,
            name,
            '--shell-toolchain',
            'node',
            '--vault-ttl',
            '150',
            '--vault-uses',
            '7',
            '--',
            *args,
        ],
        cwd=work,
        env=env,
        stdin=sp.DEVNULL,
        text=True,
        capture_output=True,
        timeout=210,
    )
    seconds = round(time.monotonic() - started, 2)
    require(key not in r.stdout + r.stderr, 'credential in output')
    parents = list(root.glob('data/attempts/att_*'))
    info(
        task='settlements',
        agent=name,
        provider=host,
        duration=seconds,
        exit=r.returncode,
        parents=len(parents),
    )
    require(len(parents) == 1, 'agent did not start')
    parent = parents[0]
    require(
        all(
            key.encode() not in f.read_bytes()
            for f in parent.rglob('*')
            if not f.is_symlink() and f.is_file()
        ),
        'credential in attempt',
    )
    j = read_native(parent / 'jail.json')
    details = j['lifetime']['native']['details']
    vault = details['vault']
    uses = vault['injections_reserved']
    require(
        details['profile_parameters']['no_fork']
        and j['credentials'][0]['binding'] == 'first_agent_exec'
        and vault['peer_authority'] == 'pinned_agent_tcp_socket',
        'agent policy',
    )
    require(0 < uses <= 7, 'missing or excessive API requests')
    uis = [read_native(p) for p in parent.glob('tools/*/data/attempts/*/jail.json')]
    info(
        frontend_exit=[j['outcome'].get('code') for j in uis],
        parent_exited=j['outcome'].get('code'),
        reservations=uses,
        tool_calls=len(list(parent.glob('shells/*/data/attempts/*/jail.json'))),
        failure_signals=[
            msg
            for msg in (
                'out of credits',
                'rate_limit',
                'overloaded',
                'vault_uses',
                '401',
                '403',
                '429',
                'error',
                'timeout',
                'quota',
                'failed',
                'tool_use',
                'unavailable',
                'denied',
                'limit',
                'permission',
                'budget',
            )
            if r.returncode and msg in (r.stdout + r.stderr).lower()
        ],
    )
    require(
        len(uis) == int(name == 'opencode')
        and all(not x['credentials'] and x['outcome']['code'] == 0 for x in uis),
        'unexpected frontend',
    )
    jobs = [read_native(p) for p in sorted(parent.glob('shells/*/data/attempts/*/jail.json'))]
    codes = [tool(x) for x in jobs]
    require(before == worktree(work), 'source checkout changed')
    changes = [c['path'] for c in json.loads((parent / 'overlay.json').read_bytes())['changes']]
    info(
        stage='agent',
        agent=name,
        model=args[args.index('--model' if name == 'claude' else '-m') + 1],
        reservations=uses,
        bootstrap='stripped',
        shell_exit_codes=codes,
        frontend_count=len(uis),
        native_empty_trees=1 + len(uis) + len(jobs),
        only_expected_file=changes == ['src/monthly.cjs'],
        original_unchanged=True,
        full_key_found=False,
        shell_credentials=0,
        shell_network='none',
    )
    require(
        r.returncode == 0 and changes == ['src/monthly.cjs'] and jobs,
        'Agent failed or changed unexpected files',
    )
    path = parent / 'overlay/upper/src/monthly.cjs'
    require(
        not path.is_symlink() and path.is_file() and 16 < path.stat().st_size < 12000,
        'expected regular file',
    )
    data = path.read_bytes()
    require(data != original, 'no repair')
    require(0 in codes, 'no successful shell call')
    return data


def replay(binary, data):
    rng = random.Random(20261216)
    cases = []
    for i in range(100):
        events = []
        totals = collections.defaultdict(int)
        for k in range(rng.randint(0, 42)):
            instant = dt.datetime(
                rng.choice([2024, 2025, 2026]), rng.randint(1, 12), 1, tzinfo=dt.timezone.utc
            ) + dt.timedelta(minutes=rng.randint(-740, 740))
            month = instant.strftime('%Y-%m')
            local = dt.timezone(
                dt.timedelta(minutes=rng.choice([-540, -480, -210, 0, 60, 330, 480, 750]))
            )
            currency = rng.choice(['EUR', 'USD', 'GBP', 'CHF', 'BRL', 'JPY'])
            amount = rng.randint(1, 50000)
            kind = rng.choice(['charge', 'charge', 'refund'])
            status = rng.choice(['settled', 'settled', 'settled', 'pending', 'failed'])
            e = dict(
                id=f'e-{k}',
                kind=kind,
                status=status,
                currency=currency,
                cents=amount,
                timestamp=instant.astimezone(local).isoformat(),
            )
            events.extend([e] * rng.randint(1, 4))
            if status == 'settled':
                totals[(month, currency)] += amount if kind == 'charge' else -amount
        rng.shuffle(events)
        expected = [dict(month=m, currency=c, cents=totals[m, c]) for m, c in sorted(totals)]
        cases.append([events, expected])
    with tempfile.TemporaryDirectory(prefix='ukai-extra-') as name_root:
        root = Path(name_root).resolve()
        work = root / 'project'
        work.mkdir()
        (work / 'examples.json').write_text(json.dumps(cases))
        (work / 'monthly.cjs').write_bytes(data)
        (work / 'verify.cjs').write_text("""
const assert = require('node:assert/strict');
const {monthly}=require('./monthly.cjs');
const cases=require('./examples.json');
for (const [data,expected] of cases){
  Object.freeze(data);
  data.forEach(item=>Object.freeze(item));
  assert.deepEqual(monthly(data),expected);
}
console.log('passed',cases.length);
""")
        r = sp.run(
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
                'verify.cjs',
            ],
            cwd=work,
            env=environment(root),
            capture_output=True,
            stdin=sp.DEVNULL,
            text=True,
            timeout=35,
        )
        j = read_native(next(root.glob('data/attempts/*/jail.json')))
        require(
            tool(j) == r.returncode == 0 and r.stdout.strip() == 'passed 100', 'mismatched replay'
        )
        info(
            seed=20261216,
            batches=len(cases),
            deliveries=sum(len(d) for d, _ in cases),
            provider_requests=0,
            native_empty_trees=1,
            offline=True,
        )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--app', type=Path, required=True)
    parser.add_argument('--agent', choices=['claude', 'opencode'])
    parser.add_argument('--provider', choices=['anthropic', 'openai'], default='anthropic')
    parser.add_argument('--credential', help='ID only, never paste a key')
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--allow-paid', action='store_true')
    mode.add_argument('--baseline', action='store_true')
    mode.add_argument('--replay', type=Path, metavar='MONTHLY_CJS')
    args = parser.parse_args()
    if args.allow_paid and (
        not args.agent or (args.provider == 'openai' and args.agent != 'opencode')
    ):
        parser.error('Choose Claude Code with Anthropic, or OpenCode with Anthropic or OpenAI')
    app = args.app.resolve()
    sp.run(['/usr/bin/codesign', '--verify', '--strict', app], check=True)
    binary = app / EXECUTABLE
    with tempfile.TemporaryDirectory(prefix='ukai-settlements-') as name:
        root = Path(name).resolve()
        tests(binary, root / 'baseline', original, 'before')
        if args.baseline:
            return
        if args.replay:
            require(
                args.replay.is_file()
                and not args.replay.is_symlink()
                and args.replay.lstat().st_size <= 12000,
                'Expected a small regular solution file',
            )
            data = read_regular(args.replay)
        else:
            data = repair(binary, root, args.agent, args.provider, args.credential or args.provider)
        tests(binary, root / 'verify', data, 'independent')
        replay(binary, data)
        info(result='passed', sha256=digest(data))


if __name__ == '__main__':
    main()
