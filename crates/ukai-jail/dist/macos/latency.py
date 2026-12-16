#!/usr/bin/env python3
"""Measure a local marker and interactive relay with observation and a synthetic vault."""
import argparse
import errno
import json
import math
import os
from pathlib import Path
import pty
import secrets
import select
import signal
import statistics
import subprocess as sp
import tempfile
import time

from native import EXECUTABLE, protected_host, require

MARKER = b'UKAI_READY'
PROGRAM = ['/bin/bash', '--noprofile', '--norc', '-c', 'printf "UKAI_READY\\n"']
INTERACTIVE = [*PROGRAM[:-1], PROGRAM[-1] + '; while read -r line; do '
               'test "$line" = quit && break; printf "echo-%s\\n" "$line"; done']


def verify(file):
    receipt = json.loads(file.read_bytes())
    life, observer = receipt['lifetime'], receipt['observer']
    require(receipt['phase'] == 'settled' and not receipt['errors'] and life['tree_empty']
            and life['integrity'] == 'verified' and life['boundary'] == 'native_tree'
            and observer['attached'] and not observer['gaps'] and observer['set'] == 'macos-closed-v1'
            and receipt['credentials'][0]['binding'] == 'first_agent_exec'
            and life['native']['details']['vault']['injections_reserved'] == 0,
            'Invalid custody, observation or vault evidence')


def launch(cmd, cwd, env):
    start = time.monotonic_ns()
    with sp.Popen(cmd + PROGRAM, cwd=cwd, env=env, stdin=sp.DEVNULL, stdout=sp.PIPE,
                  stderr=None) as child:
        try:
            require(select.select([child.stdout], [], [], 15)[0], 'Marker timed out')
            line = child.stdout.readline(128)
            elapsed = time.monotonic_ns() - start
            code = child.wait(timeout=15)
            require(line.strip() == MARKER and code == 0, f'Marker failed {code} {line!r}')
            return elapsed
        finally:
            if child.poll() is None:
                child.kill()


def terminal(cmd, cwd, env):
    samples, raw = [], bytearray()
    pid, fd = pty.fork()
    if pid == 0:
        try:
            os.chdir(cwd)
            os.execve((cmd + INTERACTIVE)[0], cmd + INTERACTIVE, env)
        finally:
            os._exit(127)
    reaped = False

    def read_until(marker):
        deadline = time.monotonic() + 15
        while marker not in raw:
            remaining = deadline - time.monotonic()
            require(remaining > 0 and select.select([fd], [], [], remaining)[0], 'Terminal timed out')
            part = os.read(fd, 16384)
            require(part, 'Terminal closed early')
            raw.extend(part)

    try:
        read_until(MARKER)
        for i in range(200):
            word = f'sample-{i:04d}'.encode()
            start = time.monotonic_ns()
            os.write(fd, word + b'\n')
            read_until(b'echo-' + word)
            samples.append(time.monotonic_ns() - start)
        os.write(fd, b'quit\n')
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            if select.select([fd], [], [], 0.05)[0]:
                try:
                    raw.extend(os.read(fd, 16384))
                except OSError as e:
                    if e.errno != errno.EIO:
                        raise
            done, status = os.waitpid(pid, os.WNOHANG)
            if done:
                reaped = True
                require(os.waitstatus_to_exitcode(status) == 0, 'Terminal failed')
                break
        require(reaped, 'Terminal failed to settle')
        lines = [line for line in raw.splitlines() if line.startswith(b'echo-')]
        require(lines == [f'echo-sample-{i:04d}'.encode() for i in range(200)], 'Relay mismatch')
        return samples
    finally:
        os.close(fd)
        if not reaped:
            os.kill(pid, signal.SIGKILL)
            os.waitpid(pid, 0)


def report(name, samples, budget):
    additional = [(b-a) / 1e6 for a, b in samples]
    p95 = sorted(additional)[math.ceil(len(additional) * .95)-1]
    result = dict(test=name, samples_ns=samples, p50_ms=statistics.median(additional),
                  p95_ms=p95, budget_ms=budget, met=p95 < budget if name == 'startup' else p95 <= budget)
    print(json.dumps(result), flush=True)
    return result['met']


def measure(binary, root):
    cwd = root / 'project'
    cwd.mkdir()
    env = dict(PATH='/usr/bin:/bin', HOME=str(root), TERM='xterm-256color',
               UKAI_CONFIG_DIR=str(root / 'config'), UKAI_DATA_DIR=str(root / 'data'))
    sp.run(['/usr/bin/git', 'init', '--template=', '-q'], cwd=cwd, env=env, check=True)
    sp.run([binary, 'auth', 'set', 'marker'], input=secrets.token_hex(24) + '\n',
           text=True, capture_output=True, cwd=cwd, env=env, timeout=10, check=True)
    profile = root / 'config/launch/marker.toml'
    profile.parent.mkdir(mode=0o700)
    profile.write_text("""name = "marker"
jail = "agent"
state = "attempt"
home_is_state = true
[credentials.marker]
mode = "vault"
source = "@config/credentials/marker"
env = "SYNTHETIC_BENCH_TOKEN"
hosts = ["https://marker.invalid"]
header = { name = "x-api-key" }
[network]
allow = ["marker.invalid"]
""")
    profile.chmod(0o600)

    def paired(index, action):
        file = root / f'{index}.json'
        cmd = [binary, 'run', '--launch', 'marker', '--strict-proxy', '--isolate',
               '--receipt', file, '--']
        pair = action([], cwd, env), action(cmd, cwd, env)
        verify(file)
        return pair

    print(json.dumps(dict(cold_pair_ns=paired('cold', launch))), flush=True)
    startup = report('startup', [paired(i, launch) for i in range(20)], 200)
    relay = report('relay', list(zip(*paired('interactive', terminal), strict=True)), 20)
    require(startup and relay, 'Candidate missed a latency budget')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--app', type=Path, required=True)
    app = parser.parse_args().app.resolve()
    protected_host()
    sp.run(['/usr/bin/codesign', '--verify', '--strict', app], check=True)
    with tempfile.TemporaryDirectory(prefix='ukai-latency-') as name:
        measure(app / EXECUTABLE, Path(name).resolve())
