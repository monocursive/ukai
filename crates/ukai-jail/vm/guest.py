#!/usr/bin/env python3
"""Single-attempt guest controller. Installed root-owned outside the jail."""
import base64
import collections
import errno
import fcntl
import json
import hashlib
import struct
import os
from pathlib import Path, PurePosixPath
import pwd
import re
import selectors
import shutil
import signal
import socket
import stat
import subprocess
import termios
import time
import threading
from time import monotonic as managed_clock, monotonic_ns as managed_ns

import guest_program
import guest_exposure

PORT = 1024
LEASE = 2.0
# The transport limits live here; bundled helpers are guest_program and guest_exposure.
# run.py imports these limits, so both ends enforce the same values.
MAX_LINE = 2 * 1024 * 1024
MAX_BYTES = 32 * 1024 * 1024
MAX_FILE = 512 * 1024
MAX_FILES = 5000
# Journal parts use the existing file transport, never a larger frame. The
# whole journal has the host summary's scan bound; over-bound evidence is
# reported as unavailable rather than truncated or an execution failure.
MAX_JOURNAL = 16 * 1024 * 1024
# Only the warm session's post-stop file export and terminal frame use this
# aggregate write budget. Live traffic and legacy attempts keep their lease.
EXPORT_WRITE_SECONDS = 20.0
JOURNAL_DIR = 'guest-journal'
JOURNAL_SCHEMA = 'ukai.vm.guest-journal/1'
SECRET_REVOCATION_CONTRACT = 'ukai.vm.secret-revocation/1'
HOST_VAULT_PROXY_CONTRACT = 'ukai.vm.host-vault-proxy/1'
POLICY_CARRY_CONTRACT = 'ukai.vm.policy-carry/1'
PTY_CONTRACT = 'ukai.vm.pty/1'
ISOLATE_CONTRACT = 'ukai.vm.isolate/1'
PROXY_VSOCK_PORT = 1025
LEGACY_WALL_MAX = 300
WALL_MAX = 86400
ALLOWED_LIMIT_KEYS = ('pids', 'mem', 'swap', 'cpu', 'storage', 'inodes')
ALLOWED_TOOLCHAINS = ('rust', 'python', 'node', 'go')
FORBIDDEN_CARRY_ENV = frozenset({
    'PATH', 'HOME', 'USER', 'LOGNAME', 'XDG_RUNTIME_DIR', 'UKAI_CONFIG_DIR',
    'SSL_CERT_FILE', 'NODE_EXTRA_CA_CERTS', 'REQUESTS_CA_BUNDLE',
    'LD_PRELOAD', 'LD_LIBRARY_PATH', 'LD_AUDIT', 'GCONV_PATH',
    'UKAI_VM_EXTERNAL_PROXY_SOCKET', 'UKAI_VM_EXTERNAL_CA_PEM',
    'UKAI_VM_EXTERNAL_PLACEHOLDERS', 'UKAI_VM_GATE_PTY',
})
HOST_PROXY_ROOT = '/run/ukai-vm/host-proxy'
CONFIG_DIR = Path(os.environ.get('UKAI_VM_CONFIG_DIR', '/var/lib/ukai-vm/config'))
NATIVE_CONFIG = guest_program.NATIVE_CONFIG
WORKSPACE = Path('/home/ukai/workspace')
EVIDENCE = Path('/home/ukai/evidence')
# J18 (jail-macos.md §6): where an attempt's ephemeral credentials stage.
# tmpfs, so a secret is never written to the guest disk; the path is the
# jail's vault source location for the attempt. UKAI_VM_SECRETS relocates it
# for tests, which run where /run is not writable; the value is read per
# call, so a test cannot pin the module's import order.
SECRETS = '/run/ukai-vm/credentials'
# The kernel interfaces the controller reads and writes. Module values, so
# the test harness can point them at a fake tree; the guest never changes
# them.
CGROUP_ROOT = Path('/sys/fs/cgroup')
PROC_ROOT = Path('/proc')
VIRTIO_DEVICES = Path('/sys/bus/virtio/devices')
# Linux names these; the fallbacks are the kernel's own values, so the
# module imports on a test host whose socket module lacks AF_VSOCK.
VMADDR_CID_ANY = getattr(socket, 'VMADDR_CID_ANY', 0xFFFFFFFF)
VMADDR_CID_HOST = getattr(socket, 'VMADDR_CID_HOST', 2)
GUEST_PROFILES = ('tool', 'agent', 'build')


class Refusal(Exception):
    """A request the controller refuses; `reason` is the poweroff reason the
    console audit names."""

    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


class AttemptTreeUnverified(RuntimeError):
    """The attempt's processes could not be shown gone within the budget."""


class InfrastructureUnknown(RuntimeError):
    """The user manager's own processes could not be established from
    systemd's state at session open."""


def secrets_root():
    return Path(os.environ.get('UKAI_VM_SECRETS', SECRETS))


def clock():
    return time.clock_gettime(time.CLOCK_BOOTTIME)


def audit(event, **fields):
    with open('/dev/hvc0', 'w') as output:
        output.write('UKAI_VM ' + json.dumps({'event': event, **fields}) + '\n')


def notify():
    """READY=1 and a watchdog refresh. ukai-vm.service has WatchdogSec=4 and
    FailureAction=poweroff-force, so every wait the controller makes calls
    this at least once a second: a starved watchdog ends the warm guest."""
    address = os.environ.get('NOTIFY_SOCKET')
    if address:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sock:
            sock.connect('\0' + address[1:] if address.startswith('@') else address)
            sock.sendall(b'READY=1\nWATCHDOG=1')


# ---------------------------------------------------------------------------
# Cgroup hooks: the only places the controller acts on cgroupfs. The test
# harness replaces them with a model of the kernel; everything that decides
# (what to kill, what counts as empty, what a stray is) stays this file's.
# ---------------------------------------------------------------------------

def make_cgroup(path):
    os.mkdir(path, 0o755)


def cgroup_kill(path):
    with open(Path(path) / 'cgroup.kill', 'w') as control:
        control.write('1')


def remove_cgroup(path):
    os.rmdir(path)


def cgroup_populated(path):
    """The `populated` line of `cgroup.events`: True or False, or None when
    the cgroup no longer exists (the kernel removes a cgroup only once it
    is empty, so a vanished boundary holds no process). A directory without
    a readable population is never taken for an empty one."""
    path = Path(path)
    try:
        text = (path / 'cgroup.events').read_text()
    except FileNotFoundError:
        if path.exists():
            raise
        return None
    for line in text.splitlines():
        key, _, value = line.partition(' ')
        if key == 'populated' and value.strip() in ('0', '1'):
            return value.strip() == '1'
    raise ValueError('unreadable cgroup population: ' + str(path))


def kill_workload(boundary='/sys/fs/cgroup/user.slice'):
    """cgroup.kill of a workload boundary, verified empty, at poweroff: the
    last-resort boundary is `user.slice`, which also holds the lingered user
    manager — the right thing when the guest ends, and exactly what an
    attempt's stop must never do (measured 2026-11-02: a warm reset that
    killed user@1001.service made the next jail refuse with
    `limit:pids (cgroup_unavailable)`). Per-attempt stops use
    [`stop_attempt`]."""
    root = Path(boundary)
    with (root / 'cgroup.events').open() as events:
        inode = os.fstat(events.fileno()).st_ino
        cgroup_kill(root)
        deadline = clock() + 1
        while True:
            notify()
            events.seek(0)
            state = dict(line.split() for line in events.read().splitlines())
            if state.get('populated') == '0':
                audit('workload_tree_empty', boundary=root.name, events_inode=inode)
                return
            if clock() >= deadline:
                raise TimeoutError('cgroup did not empty')
            time.sleep(.01)


# ---------------------------------------------------------------------------
# The per-attempt cgroup, and every cgroup an attempt can occupy
#
# The waiting wrapper joins `ukai-attempts.slice/attempt-N`, a delegated
# child the controller creates. The guest's Linux jail then does what it
# does on any lingering host (jail-v1 §9.3, platform/linux/scope.rs): its
# supervisor asks the user manager for a transient scope and moves itself
# into `user@<uid>.service/app.slice/ukai-jail-<pid>-<hex>.scope`, and it
# creates the execution leaf directly under `user@<uid>.service`
# (`ukai-<attempt>.leaf`; the K111/K113 guest receipts record both). So
# the attempt cgroup alone is empty within the first second, and killing it
# alone kills nothing (review 2026-11-03 H1).
#
# The stop therefore kills every attempt cgroup and every cgroup under the
# user manager except the manager's own infrastructure units, and then
# requires that no process of the workload account survives anywhere in
# the guest except the infrastructure's own processes, killing each other
# one by pid. The jail's scope logic is shared with Linux hosts and is not
# changed here.
#
# The infrastructure is what the next attempt's jail needs to get its
# scope, and nothing else. prepare.py's image leaves exactly three
# processes of the account running (measured on systemd 259, review
# 2026-11-03 cgroup-exp baseline; re-measured on ouro-dev the same day):
#
# * the user manager, `systemd --user` in `user@<uid>.service/init.scope`
#   (`loginctl enable-linger ukai` keeps it up): the system manager's
#   MainPID for `user@<uid>.service`;
# * its `(sd-pam)` helper, in the same scope: forked by the manager's
#   executor before it became `systemd --user`, so its parent is that
#   MainPID (measured: PPid = MainPID);
# * the session bus `dbus-user-session` installs (dbus-daemon, the jail's
#   `busctl --user` talks to it): the user manager's MainPID for
#   `dbus.service`, in that unit's ControlGroup as the manager reports it
#   (`session.slice/dbus.service` on the image; no spelling is assumed).
#
# They are learned once, at session open (`learn_infrastructure`): before
# any attempt of this boot has run, so no workload process exists yet to
# answer for systemd or to stand in for one of them. Each is pinned by pid
# AND start time, so a reused pid is not mistaken for it. Nothing a
# process says about itself (exe, comm, cmdline, the cgroup it sits in)
# makes it infrastructure.
#
# What this covers: a process of the account placed INSIDE init.scope or
# dbus.service (by a direct `cgroup.procs` write, the route the review
# measured), or into a sub-cgroup of either, or anywhere outside the user
# manager, is killed and shown gone, or the stop fails. A bus that died
# and was socket-activated again during an attempt is not the learned one:
# the stop kills it too, and the next attempt's `busctl` activates it
# again. Today's jail gives the workload no cgroupfs (`--unshare-cgroup`,
# no /sys) and no user bus, so this is the defence behind the jail's own.
# ---------------------------------------------------------------------------

Infrastructure = collections.namedtuple('Infrastructure', 'pids units')
Infrastructure.__doc__ = """The user manager's own processes and units, learned at session open:
`pids` maps each pid to its start time; `units` are cgroup paths relative
to `user@<uid>.service`."""

ProcessFacts = collections.namedtuple('ProcessFacts', 'uids ppid starttime live cgroup')
# The stop's whole budget for kill and verification, and the separate bound
# on reaping the jail supervisor afterwards. Both waits feed the watchdog.
STOP_BUDGET = 2.5
REAP_BUDGET = 1.0
# One systemctl call at session open; the watchdog is fed on either side.
SYSTEMCTL = '/usr/bin/systemctl'
SYSTEMCTL_TIMEOUT = 2.0
attempt_counter = 0
# The vaulted launch profile's TOML for the attempt in flight (staged by
# the launch_toml op; consumed when the run writes it under its config
# directory). One per attempt: the reset/cancel paths clear it.
launch_toml = None


def attempts_slice():
    return CGROUP_ROOT / 'ukai-attempts.slice'


def delegated_root(uid):
    return CGROUP_ROOT / 'user.slice' / f'user-{uid}.slice' / f'user@{uid}.service'


def cgroup_name(path):
    """A cgroupfs directory as /proc/<pid>/cgroup and systemd spell it."""
    return '/' + Path(path).relative_to(CGROUP_ROOT).as_posix()


def child_cgroups(path):
    """A cgroup's child cgroups (its subdirectories; control files are not)."""
    try:
        with os.scandir(path) as entries:
            return sorted(Path(path) / entry.name for entry in entries
                          if entry.is_dir(follow_symlinks=False))
    except FileNotFoundError:
        return []


def systemctl(*args, account=None):
    """One bounded systemctl call and its standard output. With `account`,
    `systemctl --user` as that account, through its manager's private
    socket: root's own systemctl refuses that socket (its peer is not root;
    measured on systemd 259), and `-M <user>@` would go through a transient
    system unit and the session bus. Raises InfrastructureUnknown."""
    argv = [SYSTEMCTL, *(('--user',) if account is not None else ()), *args]
    options = {}
    if account is not None:
        options = dict(user=account.pw_uid, group=account.pw_gid, extra_groups=[],
                       env={'XDG_RUNTIME_DIR': f'/run/user/{account.pw_uid}', 'LANG': 'C.UTF-8',
                            'PATH': '/usr/bin:/bin'})
    notify()
    try:
        result = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, text=True, cwd='/',
                                timeout=SYSTEMCTL_TIMEOUT, check=False, **options)
    except (OSError, subprocess.SubprocessError) as error:
        raise InfrastructureUnknown(f'{" ".join(argv[1:])}: {type(error).__name__}') from None
    finally:
        notify()
    if result.returncode != 0:
        raise InfrastructureUnknown(f'{" ".join(argv[1:])} exited {result.returncode}')
    return result.stdout


def unit_properties(text):
    """`systemctl show -p` output (KEY=VALUE lines) as a dict."""
    properties = {}
    for line in text.splitlines():
        key, separator, value = line.partition('=')
        if separator:
            properties[key] = value
    return properties


def _stat_fields(text):
    # Fields after the parenthesized comm (which may hold spaces and
    # parentheses): index 0 is field 3 (state), 1 is ppid, 19 is starttime.
    return text.rpartition(')')[2].split()


def process_facts(pid):
    """One process as /proc shows it, or None once it is gone. `live` is
    whether any of its threads still runs: a thread-group leader that
    exited while a sibling thread lives reads as a zombie but is not one."""
    directory = PROC_ROOT / str(pid)
    try:
        status = (directory / 'status').read_text()
        fields = _stat_fields((directory / 'stat').read_text())
        membership = (directory / 'cgroup').read_text()
        tids = os.listdir(directory / 'task')
    except (FileNotFoundError, ProcessLookupError):
        return None  # it ended while it was read
    states = []
    for tid in tids:
        try:
            states.append(_stat_fields((directory / 'task' / tid / 'stat').read_text())[0])
        except (FileNotFoundError, ProcessLookupError):
            continue  # that thread ended while it was read
    uids = next((line.split()[1:] for line in status.splitlines() if line.startswith('Uid:')), [])
    cgroup = next((line[3:] for line in membership.splitlines() if line.startswith('0::')), None)
    return ProcessFacts(uids=uids, ppid=int(fields[1]), starttime=int(fields[19]),
                        live=any(state not in ('Z', 'X') for state in states), cgroup=cgroup)


def account_processes(uid):
    """(pid, facts) of every process of `uid` (any of its real, effective,
    saved or filesystem ids)."""
    found = []
    for name in sorted(os.listdir(PROC_ROOT)):
        if not name.isdigit():
            continue
        facts = process_facts(int(name))
        if facts is not None and str(uid) in facts.uids:
            found.append((int(name), facts))
    return found


def learn_infrastructure(account):
    """The user manager's own processes and units, from systemd's state, at
    session open (see the section comment): the manager is the system
    manager's MainPID for user@<uid>.service, its helper the one process
    that manager forked into init.scope, the bus the user manager's MainPID
    for dbus.service (started first, as the jail's first `busctl` would
    socket-activate it) in that unit's ControlGroup. Every fact is checked
    against /proc. Raises InfrastructureUnknown."""
    uid = account.pw_uid
    root = cgroup_name(delegated_root(uid))
    manager_scope = root + '/init.scope'

    def require(condition, why):
        if not condition:
            raise InfrastructureUnknown(why)

    def main_pid(properties):
        value = properties.get('MainPID', '')
        return int(value) if value.isdigit() else 0

    manager = main_pid(unit_properties(systemctl('show', f'user@{uid}.service', '-p', 'MainPID')))
    require(manager > 0, f'user@{uid}.service has no main process')
    systemctl('start', 'dbus.service', account=account)
    unit = unit_properties(systemctl('show', 'dbus.service', '-p', 'MainPID', '-p', 'ControlGroup',
                                     account=account))
    bus, bus_cgroup = main_pid(unit), unit.get('ControlGroup', '')
    require(bus > 0, 'dbus.service has no main process')
    require(bus_cgroup.startswith(root + '/') and not within_cgroup(bus_cgroup, manager_scope),
            f'dbus.service is not a unit of the user manager: {bus_cgroup!r}')
    pids = {}
    for pid, cgroup, what in ((manager, manager_scope, 'user manager'), (bus, bus_cgroup, 'session bus')):
        facts = process_facts(pid)
        require(facts is not None and facts.live and facts.uids and all(value == str(uid) for value in facts.uids)
                and facts.cgroup == cgroup, f'the {what} (pid {pid}) is not a live process of {uid} in {cgroup}')
        pids[pid] = facts.starttime
    helpers = [(pid, facts) for pid, facts in account_processes(uid)
               if facts.live and facts.ppid == manager and facts.cgroup == manager_scope]
    require(len(helpers) <= 1, f'{len(helpers)} processes beside the user manager in init.scope')
    for pid, facts in helpers:
        pids[pid] = facts.starttime
    units = ('init.scope', bus_cgroup[len(root) + 1:])
    audit('infrastructure_learned', manager=manager, helper=[pid for pid, _ in helpers], bus=bus,
          bus_unit=units[1])
    return Infrastructure(pids=pids, units=units)


def within_cgroup(member, boundary):
    return member == boundary or member.startswith(boundary + '/')


def attempt_boundaries(uid, units):
    """Every cgroup the attempt can occupy, each killed whole: each attempt
    cgroup, and every cgroup under the user manager that neither is one of
    the infrastructure `units` nor holds one. Those are walked into
    instead: a unit's own sub-cgroups and a slice's other units are
    boundaries."""
    root = delegated_root(uid)
    targets = child_cgroups(attempts_slice())
    pending = child_cgroups(root)
    while pending:
        cgroup = pending.pop()
        name = cgroup.relative_to(root).as_posix()
        if any(within_cgroup(unit, name) for unit in units):
            pending += child_cgroups(cgroup)
        else:
            targets.append(cgroup)
    return sorted(targets)


def stray_processes(uid, infrastructure_pids):
    """The live processes of `uid` that are not the infrastructure's own
    (pid and start time), wherever they sit, as (pid, starttime, cgroup).

    A zombie runs nothing and is not a stray. A zombie thread-group leader
    whose sibling thread still runs IS live: cgroup.kill does not end such a
    group, and its cgroup reads `populated 1` for as long as it lives
    (measured 2026-11-03: past 9.5 s in the review's experiment, past 5 s
    on 7.2.12), while a SIGKILL to the process ends it (measured: within
    0.25 s, by kill or pidfd), so the stop kills it here."""
    strays = []
    for pid, facts in account_processes(uid):
        if facts.live and infrastructure_pids.get(pid) != facts.starttime:
            strays.append((pid, facts.starttime, facts.cgroup))
    return strays


def kill_process(pid, starttime):
    """SIGKILL to one process through a pidfd, sent only if the pid still
    names the process the scan saw (its start time, read after the pidfd
    pins it): a pid reused since the scan is never signalled."""
    try:
        descriptor = os.pidfd_open(pid)
    except ProcessLookupError:
        return
    try:
        facts = process_facts(pid)
        if facts is not None and facts.starttime == starttime:
            signal.pidfd_send_signal(descriptor, signal.SIGKILL)
    except ProcessLookupError:
        pass
    finally:
        os.close(descriptor)


def boundary_members(boundaries):
    """For the failure audit: the processes /proc places in each populated
    boundary (any account), as [pid, uid, thread states]. A boundary still
    populated with no member of the workload account names a root-owned
    survivor or a kernel that has not yet emptied the cgroup."""
    names = {cgroup_name(boundary): [] for boundary in boundaries}
    for entry in sorted(os.listdir(PROC_ROOT)):
        if not entry.isdigit():
            continue
        facts = process_facts(int(entry))
        if facts is None or facts.cgroup is None:
            continue
        for name, members in names.items():
            if within_cgroup(facts.cgroup, name) and len(members) < 16:
                members.append([int(entry), (facts.uids or ['?'])[0], 'live' if facts.live else 'zombie'])
    return names


def stop_attempt(account, infrastructure, budget=STOP_BUDGET):
    """Ends one attempt's tree without ending the session: kill every
    boundary the attempt can occupy and every stray process of the account,
    then verify each boundary empty and no stray left, re-killing until
    both hold or the budget is spent. Re-enumerating each round catches a
    unit the manager started while the first kill landed. Raises
    [`AttemptTreeUnverified`] past the budget: a warm reset must never run
    alongside surviving workload processes, and the caller powers the guest
    off.

    Returns the stop's report, which `done` carries to the host: the
    boundaries it covered, every stray it killed, and, as the witness of the
    guest jail's own tree termination, what it found BEFORE signalling
    anything. The stop runs after the guest jail has exited and verified its
    tree, so a boundary still populated or a live process of the account at
    that moment survived the guest jail. `strays_killed` alone is no such
    witness: the boundaries' `cgroup.kill` records nothing of what it ends."""
    if infrastructure is None:
        raise AttemptTreeUnverified('no infrastructure was learned for this session')
    uid = account.pw_uid
    deadline = clock() + budget
    killed = {}
    before = attempt_boundaries(uid, infrastructure.units)
    witness = {
        'populated_before_kill': [str(target.relative_to(CGROUP_ROOT)) for target in before
                                  if cgroup_populated(target)],
        'live_before_kill': sorted([pid, cgroup] for pid, _, cgroup in stray_processes(uid, infrastructure.pids)),
    }
    while True:
        notify()
        targets = attempt_boundaries(uid, infrastructure.units)
        for target in targets:
            try:
                cgroup_kill(target)
            except FileNotFoundError:
                pass  # removed since it was listed: empty by construction
        strays = stray_processes(uid, infrastructure.pids)
        for pid, starttime, cgroup in strays:
            kill_process(pid, starttime)
            killed.setdefault(pid, cgroup)
        populated = [target for target in targets if cgroup_populated(target)]
        if not populated and not strays:
            report = {'boundaries': [str(target.relative_to(CGROUP_ROOT)) for target in targets],
                      'strays_killed': sorted([pid, cgroup] for pid, cgroup in killed.items()), **witness}
            audit('workload_tree_empty', **report)
            return report
        if clock() >= deadline:
            detail = {'populated': [str(target) for target in populated],
                      'strays': [[pid, cgroup] for pid, _, cgroup in strays],
                      'members': boundary_members(populated)}
            audit('attempt_tree_unverified', **detail)
            raise AttemptTreeUnverified(json.dumps(detail))
        time.sleep(.02)


def drop_attempt_cgroups(uid):
    """Removes the attempt cgroups and the jail's leftover execution leaves
    after a verified-empty stop. Units' cgroups are the user manager's to
    collect (the jail's scope is CollectMode=inactive-or-failed). Best
    effort: a leftover is empty and the next stop lists it again."""
    leaves = [child for child in child_cgroups(delegated_root(uid))
              if child.name.startswith('ukai-') and child.name.endswith('.leaf')]
    for target in child_cgroups(attempts_slice()) + leaves:
        for directory in sorted((Path(d) for d, _, _ in os.walk(target)), key=lambda p: -len(p.parts)):
            try:
                remove_cgroup(directory)
            except OSError:
                pass


def prepare_attempt_cgroup(account):
    """Creates this attempt's delegated cgroup and returns its path. The
    controller (root) owns the slice; each attempt's child is chowned to
    the workload user, so the jail's own cgroup setup works as it does on
    any delegated Linux host. The slice enables the controllers the jail's
    limits need (pids, memory) in its subtree_control — a freshly created
    cgroup has none, and the jail measures that as `cgroup_unavailable`
    (measured 2026-11-02)."""
    global attempt_counter
    attempt_counter += 1
    slice_dir = attempts_slice()
    if not slice_dir.exists():
        make_cgroup(slice_dir)
    child = slice_dir / f'attempt-{attempt_counter}'
    make_cgroup(child)
    with (slice_dir / 'cgroup.controllers').open() as available:
        present = set(available.read().split())
    enabled = {name for name in ('pids', 'memory', 'cpu') if name in present}
    if enabled:
        with (slice_dir / 'cgroup.subtree_control').open('w') as control:
            control.write(' '.join(f'+{name}' for name in sorted(enabled)))
    for path in (child, *(descendant for descendant in child.iterdir())):
        os.chown(path, account.pw_uid, account.pw_gid)
        os.chmod(path, 0o755)
    return child


# One process waits for the root controller's cgroup move, then execs the
# jail with the same PID. External grep/sleep polling would create avoidable
# short-lived descendants during sampling. The gate carries one fixed byte,
# never a source value; EOF/timeout/error cannot authorize exec. Python is
# isolated from workspace/user imports, and byte argv/environment survive via
# the filesystem codec's surrogateescape and os.environb.
_JOIN_GATE_CODE = r'''
import os, select, sys, time
try:
    if sys.argv[1] != 'join-cgroup' or len(sys.argv) < 4:
        raise ValueError()
    gate = int(sys.argv[2])
    if gate < 3:
        raise ValueError()
    os.set_inheritable(gate, False)
    deadline = time.monotonic() + 10.0
    while True:
        left = deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError()
        try:
            ready, _, _ = select.select([gate], [], [], left)
            if not ready:
                continue
            if time.monotonic() >= deadline:
                raise TimeoutError()
            if os.read(gate, 2) != b'R':
                raise ValueError()
            if time.monotonic() >= deadline:
                raise TimeoutError()
            break
        except InterruptedError:
            continue
    os.close(gate)
    if os.environ.get('UKAI_VM_GATE_PTY') == '1':
        import fcntl, termios
        os.setsid()
        fcntl.ioctl(0, termios.TIOCSCTTY, 0)
        os.environb.pop(b'UKAI_VM_GATE_PTY', None)
    argv = [os.fsencode(value) for value in sys.argv[3:]]
    if not argv[0].startswith(b'/'):
        raise ValueError()
    os.execve(argv[0], argv, os.environb)
except BaseException:
    try:
        os.write(2, b'UKAI_CGROUP_JOIN_REFUSED\n')
    except BaseException:
        pass
    os._exit(125)
'''


class AttemptProcessPin:
    """Pin the unreaped gated child before Monitor can poll/reap it."""
    def __init__(self, process):
        self.fd = os.pidfd_open(process.pid)

    def kill(self):
        try:
            signal.pidfd_send_signal(self.fd, signal.SIGKILL)
        except ProcessLookupError:
            pass

    def close(self):
        descriptor, self.fd = self.fd, None
        if descriptor is not None:
            os.close(descriptor)


class AttemptGate:
    """Own all launch-gate descriptors and bounded failure cleanup."""
    def __init__(self):
        self.reader, self.writer = os.pipe()  # Both non-inheritable (PEP 446).
        self.process = self.pin = None
        self.released = False
        try:
            os.set_blocking(self.writer, False)
        except BaseException:
            self.close('reader'); self.close('writer')
            raise

    def close(self, name):
        descriptor = getattr(self, name)
        setattr(self, name, None)
        if descriptor is not None:
            os.close(descriptor)

    def command(self, command):
        return [b'/usr/bin/python3', b'-I', b'-S', b'-c', _JOIN_GATE_CODE.encode(),
                b'join-cgroup', str(self.reader).encode(), *command]

    def attach(self, process):
        self.process = process
        self.close('reader')
        self.pin = AttemptProcessPin(process)

    def release(self):
        if self.process is None or self.pin is None or self.released:
            raise Refusal('attempt_gate_invalid')
        if os.write(self.writer, b'R') != 1:
            raise Refusal('attempt_gate_write_failed')
        self.released = True
        self.close('writer')

    def __enter__(self):
        return self

    def __exit__(self, kind, value, traceback):
        try:
            self.close('reader'); self.close('writer')
            if self.process is not None and (kind is not None or not self.released):
                if self.pin is not None:
                    self.pin.kill()
                # If pinning failed, closing the sole writer refuses exec.
                # Never fall back to a numeric PID signal after concurrent
                # Monitor polling; an unverified reap powers off the guest.
                reap(self.process)
        finally:
            if self.pin is not None:
                self.pin.close()


def move_into_attempt_cgroup(child, pid):
    """Root performs the move the delegated user cannot: one write of the
    spawned pid into the attempt cgroup's cgroup.procs."""
    with (child / 'cgroup.procs').open('w') as procs:
        procs.write(str(pid))


def reap(process, budget=REAP_BUDGET):
    """Waits, bounded, for the jail supervisor the controller spawned. It
    is killed by then; one that outlives the bound was not."""
    if process is None:
        return
    deadline = clock() + budget
    while process.poll() is None:
        notify()
        if clock() >= deadline:
            raise AttemptTreeUnverified('the jail supervisor did not exit after its kill')
        time.sleep(.01)


def poweroff(reason):
    # VZ may retain its service while the Mac client is SIGSTOP'ed, even after
    # guest poweroff. First kill and verify the Linux workload boundary so
    # payload cleanup does not depend on the host processing a VM callback.
    try:
        kill_workload()
    except (OSError, ValueError, TimeoutError) as error:
        audit('workload_cleanup_unverified', error=type(error).__name__)
    # The per-attempt files go too: the staged values are on tmpfs, but the
    # launch profile is on the (per-boot) guest disk, which a failed boot's
    # retained evidence keeps.
    try:
        clear_attempt_files()
    except OSError as error:
        audit('attempt_files_not_cleared', error=type(error).__name__)
    audit('poweroff', reason=reason)
    subprocess.run(['/usr/bin/systemctl', 'poweroff', '--force', '--force'], check=False)
    # A failed shutdown is not a successful cleanup. The host still owns the VM.
    raise RuntimeError('poweroff returned: ' + reason)


# ---------------------------------------------------------------------------
# The live workspace share (J18 §6, K109)
#
# When the host attaches a virtio-fs share of the workspace (tag below), the
# attempt workspace is that live share instead of the staged tmpfs: files are
# the host's files, writes appear on the host, and the guest jail's policy is
# the only write gate. Measured on this transport (2026-11-02 probe): the
# server authorizes every guest uid as the host user, so guest-side DAC is
# advisory inside the share; symlinks resolve client-side (guest VFS) and
# cannot escape; mknod is refused; pre-existing host hardlinks and APFS
# case folding DO escape policy denials, so the host preflight refuses them
# before boot. Staging (put) and workspace export do not apply in live mode.
# ---------------------------------------------------------------------------

SHARE_TAG = 'workspace'
SHARE_MOUNT = Path('/mnt/workspace')
# nosuid and nodev: a file the host (or a guest write through the share)
# marks setuid, or a device node in the host directory, must not become a
# privilege inside the guest. Not noexec: the live share is the operator's
# real workspace, whose scripts and build outputs the workload runs exactly
# as it runs the staged copy's (whose files keep their executable bits);
# the guest jail's policy, not the mount, decides what executes.
SHARE_OPTIONS = 'nosuid,nodev'
# The virtio device id of a virtio-fs device (VIRTIO_ID_FS, 26). The VZ
# client attaches exactly one, the workspace share, and only when the serve
# was given --live-workspace.
VIRTIO_ID_FS = 26


def share_attached():
    """Whether the host attached a virtio-fs device, read from the virtio
    bus (independent of whether the virtiofs module has bound it yet)."""
    try:
        devices = sorted(VIRTIO_DEVICES.iterdir())
    except FileNotFoundError:
        return False
    for device in devices:
        try:
            if int((device / 'device').read_text().strip(), 16) == VIRTIO_ID_FS:
                return True
        except (OSError, ValueError):
            continue
    return False


def share_mounted():
    return os.path.ismount(SHARE_MOUNT)


def mount_share():
    """Mounts the live workspace share once at boot. Returns True when the
    share is live; a guest booted without the device keeps the preview's
    staged-tmpfs behavior unchanged. D7: a guest booted WITH the device
    whose mount fails powers off with a named reason — it never falls back
    to the staged workspace, because the host believes the workload writes
    its real directory. The session and ready replies state `live_share`
    and the host compares it with what it attached, which also covers a
    device this check cannot see."""
    if share_mounted():
        return True
    attached = share_attached()
    error = None
    try:
        SHARE_MOUNT.mkdir(parents=True, exist_ok=True)
        # A local virtio-fs mount completes at once; the bound stays inside
        # the 4 s watchdog, which this boot-time call cannot feed.
        subprocess.run(['mount', '-t', 'virtiofs', '-o', SHARE_OPTIONS, SHARE_TAG, str(SHARE_MOUNT)],
                       check=True, capture_output=True, timeout=3)
    except (OSError, subprocess.SubprocessError) as failure:
        error = failure
    if share_mounted():
        return True
    if attached:
        audit('live_share_mount_failed', error=type(error).__name__ if error else 'not_mounted')
        poweroff('live_share_mount_failed')
    return False


def relative(name):
    # Same verdict as run.output_path: PurePosixPath would silently collapse
    # empty components ('a//b', 'a/'), so the raw components are checked.
    parts = PurePosixPath(name).parts
    if not parts or name.startswith('/') or '\0' in name or any(p in ('', '..', '.') for p in name.split('/')):
        raise ValueError('invalid relative path')
    return parts


# ---------------------------------------------------------------------------
# Warm sessions (J18, jail-macos.md §6)
#
# The preview's `run` op stays what it was: one run per boot, poweroff at
# completion. A warm guest instead runs a session: the host resets the
# attempt directories, stages at most one workspace and a secret set, runs
# the same jail command, and reads the attempt back — without a poweroff.
# The lease on an attempt is the host's connection, not a timer: the
# controller keeps the session until the vsock end closes or the VM service
# ends.
# ---------------------------------------------------------------------------

LAUNCH_NAME = re.compile(r'[a-z][a-z0-9_-]{0,63}')


def valid_launch_name(name):
    """The guest jail's own `--launch` name grammar (launch_profile.rs)."""
    return type(name) is str and LAUNCH_NAME.fullmatch(name) is not None


def launch_directory():
    return CONFIG_DIR / 'launch'


def _stage_launch_profile(name, account):
    """Writes the staged launch TOML as `<config>/launch/<name>.toml`: the
    exact shape the guest jail's loader accepts (launch_profile.rs `load`):
    every directory owned by root or the operator and not writable by
    others, the file a regular file the operator (the jail's effective uid,
    the workload account) owns, mode 0600, one link. No credential value is
    inside — the transport staged those under /run (tmpfs). Removed by
    [`clear_launch_profile`] at the end of every attempt."""
    text = globals()['launch_toml']
    if text is None:
        raise Refusal('launch_without_toml')
    if not valid_launch_name(name):
        raise Refusal('invalid_launch')
    directory = launch_directory()
    directory.mkdir(mode=0o755, parents=True, exist_ok=True)
    parent = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        # O_EXCL also refuses a planted name (a symlink included); a stale
        # file from an earlier attempt was removed when that attempt ended.
        fd = os.open(name + '.toml', os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600,
                     dir_fd=parent)
    finally:
        os.close(parent)
    with os.fdopen(fd, 'w') as output:
        output.write(text)
        output.flush()
        os.fchmod(fd, 0o600)
        os.fchown(fd, account.pw_uid, account.pw_gid)
    globals()['launch_toml'] = None


def clear_launch_profile():
    """Removes every staged launch profile. Only the controller writes the
    launch directory, so whatever it holds is a previous attempt's."""
    try:
        parent = os.open(launch_directory(), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return
    try:
        for name in os.listdir(parent):
            try:
                os.unlink(name, dir_fd=parent)
            except FileNotFoundError:
                pass
        if os.listdir(parent):
            raise OSError('the launch profile directory did not empty')
    finally:
        os.close(parent)


def reset_attempt(account, workspace=None, evidence=None):
    """Empties both attempt directories for the next attempt, as the host's
    reset op asks. The directories, their modes and their owner come back
    exactly as boot made them. The live share is never wiped: it is the
    host's directory, and its contents are the host's business. Paths
    resolve at CALL time so the live-share switch is honored."""
    workspace = WORKSPACE if workspace is None else Path(workspace)
    evidence = EVIDENCE if evidence is None else Path(evidence)
    if workspace == SHARE_MOUNT and share_mounted():
        workspace = None  # the evidence tree below still resets per attempt
    for path in [Path(p) for p in (workspace, evidence) if p is not None]:
        parent = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            try:
                info = os.stat(path.name, dir_fd=parent, follow_symlinks=False)
            except FileNotFoundError:
                info = None
            if info is not None:
                if stat.S_ISDIR(info.st_mode):
                    if not shutil.rmtree.avoids_symlink_attacks:
                        raise RuntimeError('fd-relative safe rmtree is required')
                    shutil.rmtree(path.name, dir_fd=parent)
                else:
                    os.unlink(path.name, dir_fd=parent)
            os.mkdir(path.name, mode=0o700, dir_fd=parent)
            directory = os.open(path.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
            try:
                os.fchmod(directory, 0o700)
                os.fchown(directory, account.pw_uid, account.pw_gid)
            finally:
                os.close(directory)
        finally:
            os.close(parent)


def _workload_ids(account):
    if account is not None:
        return account.pw_uid, account.pw_gid
    # The workload account exists on the guest; unit-test hosts without one
    # fall back to the current ids (the fchown is then a no-op).
    try:
        found = pwd.getpwnam('ukai')
        return found.pw_uid, found.pw_gid
    except KeyError:
        return os.getuid(), os.getgid()


def _private_level(parent, name, owner, gid):
    """Creates (or enters) one staging directory below `parent` without
    following a link, owned by the controller with the workload group,
    mode 0710: the jail (the workload account) can traverse it, and only
    the controller can change it. A level that exists already must be the
    controller's own directory."""
    try:
        os.mkdir(name, 0o700, dir_fd=parent)
    except FileExistsError:
        pass
    fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
    try:
        info = os.fstat(fd)
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != owner:
            raise ValueError('a staging level is not the controller\'s own directory')
        os.fchown(fd, owner, gid)
        os.fchmod(fd, 0o710)
    except BaseException:
        os.close(fd)
        raise
    return fd


def stage_secret(secret_id, payload, secrets=None, account=None):
    """Writes one ephemeral credential to its tmpfs path. The value crossed
    the vsock once for this attempt and lives here only until the attempt
    ends.

    The guest jail reads it as the workload account through its vault
    source walk (credentials.rs `open_source`): every directory from `/`
    owned by root or the operator and not writable by others, the file a
    regular file owned by root or the operator, no group or other bits, one
    link. So every level is the controller's own (root on the guest, group
    the workload's, mode 0710: traversable by the jail, writable only by
    root), created and entered with mkdirat/openat and O_NOFOLLOW — nothing
    the workload owns is ever followed — and the file is created O_EXCL,
    then fchmod 0600 and fchown'd to the workload account, the one owner
    the jail running as that account can read."""
    secrets = secrets_root() if secrets is None else Path(secrets)
    parts = relative(secret_id)
    uid, gid = _workload_ids(account)
    owner = os.geteuid()
    # /run/ukai-vm (or a test's directory) is created by the controller
    # under the root-owned /run: nothing on that path is the workload's.
    secrets.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    current = os.open(secrets.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for name in (secrets.name, *parts[:-1]):
            level = _private_level(current, name, owner, gid)
            os.close(current)
            current = level
        fd = os.open(parts[-1], os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600,
                     dir_fd=current)
    finally:
        os.close(current)
    with os.fdopen(fd, 'wb') as output:
        output.write(payload)
        output.flush()
        os.fchmod(fd, 0o600)
        os.fchown(fd, uid, gid)
    return secrets.joinpath(*parts)


def clear_secrets(secrets=None):
    """Removes every staged secret; every attempt's end and every reset
    calls this, so no value outlives its attempt. A tree that is still
    there afterwards is an error, never a silent leftover."""
    root = secrets_root() if secrets is None else Path(secrets)
    try:
        shutil.rmtree(root)
    except FileNotFoundError:
        pass
    if os.path.lexists(root):
        raise OSError('the staged credentials were not removed')


def secret_parent(secret_id, secrets=None):
    """Open an existing controller-owned staging parent; never create/repair it."""
    root = secrets_root() if secrets is None else Path(secrets)
    parts = relative(secret_id)
    current = os.open(root.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for component in (root.name, *parts[:-1]):
            info = os.fstat(current)
            if info.st_uid != os.geteuid() or info.st_mode & 0o022:
                raise ValueError('credential parent ownership changed')
            child = os.open(component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=current)
            os.close(current)
            current = child
        info = os.fstat(current)
        if info.st_uid != os.geteuid() or info.st_mode & 0o022:
            raise ValueError('credential parent ownership changed')
        return current, parts[-1]
    except BaseException:
        os.close(current)
        raise


def staged_secret_identity(secret_id, secrets=None):
    parent, name = secret_parent(secret_id, secrets)
    try:
        info = os.stat(name, dir_fd=parent, follow_symlinks=False)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_mode & 0o077:
            raise ValueError('credential entry is not one private regular file')
        return info.st_dev, info.st_ino
    finally:
        os.close(parent)


def revoke_secrets(ids, staged, revoked, secrets=None):
    """Unlink only remembered staged inodes. A partial failure never acknowledges.

    The parent is controller-owned, so the workload cannot replace its entry
    between the identity check and unlink. Remember revoked IDs until reset;
    a repeated command or changed entry is a transport failure, not success.
    """
    if (type(ids) is not list or not ids or any(type(key) is not str for key in ids)
            or ids != sorted(set(ids)) or any(key not in staged or key in revoked for key in ids)):
        raise Refusal('invalid_secret_revocation')
    for key in ids:
        try:
            parent, name = secret_parent(key, secrets)
            try:
                info = os.stat(name, dir_fd=parent, follow_symlinks=False)
                if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                        or (info.st_dev, info.st_ino) != staged[key]):
                    raise ValueError('credential entry changed')
                os.unlink(name, dir_fd=parent)
                try:
                    os.stat(name, dir_fd=parent, follow_symlinks=False)
                except FileNotFoundError:
                    pass
                else:
                    raise ValueError('credential entry remains')
            finally:
                os.close(parent)
        except (OSError, ValueError):
            raise Refusal('secret_revocation_failed') from None
        revoked.add(key)


def prepare_native_config(account):
    """A separate empty tmpfs config; no operator launch override can exist."""
    # /run is a tmpfs on the prepared image. Verify the actual longest mount
    # ancestor instead of assuming that a pathname makes storage ephemeral.
    with (PROC_ROOT / 'self/mountinfo').open('rb') as source:
        raw = source.read(1024 * 1024 + 1)
    if len(raw) > 1024 * 1024:
        raise ValueError('native mount inventory limit')
    target = str(NATIVE_CONFIG)
    candidates = []
    for line in raw.decode().splitlines():
        before, after = line.split(' - ', 1)
        point = before.split()[4]
        point = re.sub(r'\\([0-7]{3})', lambda m: chr(int(m[1], 8)), point)
        if target == point or target.startswith(point.rstrip('/') + '/'):
            candidates.append((len(point), after.split()[0]))
    if not candidates or max(candidates)[1] != 'tmpfs':
        raise ValueError('native configuration is not tmpfs')
    NATIVE_CONFIG.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    parent = os.open(NATIVE_CONFIG.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(parent)
        if info.st_uid != os.geteuid() or info.st_mode & 0o022:
            raise ValueError('native config parent ownership')
        directory = _private_level(parent, NATIVE_CONFIG.name, os.geteuid(), account.pw_gid)
        try:
            if os.listdir(directory):
                raise ValueError('native config is not empty')
            # The frozen Linux jail enumerates uncontained-run markers in
            # UKAI_CONFIG_DIR before resolving its launch. The workload group
            # needs read+search here, but no write authority. Credential
            # directories remain 0710; their known files need only traversal.
            os.fchmod(directory, 0o750)
        finally:
            os.close(directory)
    finally:
        os.close(parent)


def clear_native_config():
    try:
        parent = os.open(NATIVE_CONFIG.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return
    try:
        try:
            info = os.stat(NATIVE_CONFIG.name, dir_fd=parent, follow_symlinks=False)
        except FileNotFoundError:
            return
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o022:
            raise OSError('native config ownership changed')
        if not shutil.rmtree.avoids_symlink_attacks:
            raise OSError('fd-relative safe rmtree required')
        shutil.rmtree(NATIVE_CONFIG.name, dir_fd=parent)
        if os.path.lexists(NATIVE_CONFIG):
            raise OSError('native config not removed')
    finally:
        os.close(parent)


def host_proxy_root():
    return Path(os.environ.get('UKAI_VM_HOST_PROXY_DIR', HOST_PROXY_ROOT))


def clear_host_proxy():
    root = host_proxy_root()
    try:
        shutil.rmtree(root)
    except FileNotFoundError:
        pass
    if os.path.lexists(root):
        raise OSError('the host proxy directory was not removed')


def clear_attempt_config():
    """Removes any per-attempt config.toml staged for policy carry."""
    path = CONFIG_DIR / 'config.toml'
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass


def clear_attempt_files():
    """Everything one attempt staged outside its directories."""
    clear_secrets()
    clear_launch_profile()
    clear_native_config()
    clear_host_proxy()
    clear_attempt_config()


class VsockProxyForwarder:
    """Per-attempt guest Unix->vsock proxy forwarder for host-vault-proxy/1.

    Accepts connections from Linux ukai-jail's ExternalProxyRelay on
    `/run/ukai-vm/host-proxy/proxy.sock` and tunnels raw bytes over AF_VSOCK
    (CID=2, port=1025) to the macOS host proxy. Raw secrets never enter the
    guest; only the public CA PEM and `vault:` placeholder env bindings are
    staged here for the duration of one attempt.
    """
    MAX_CONNECTIONS = 128

    def __init__(self, spec, account):
        self.vsock_port = spec['vsock_port']
        self.root = host_proxy_root()
        self.socket_path = self.root / 'proxy.sock'
        self.ca_path = None
        self.placeholders_path = None
        self.stop_event = threading.Event()
        self.active = 0
        self.lock = threading.Lock()
        self.server = None
        self.thread = None
        uid, gid = _workload_ids(account)
        owner = os.geteuid()
        clear_host_proxy()
        self.root.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
        parent = os.open(self.root.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            level = _private_level(parent, self.root.name, owner, gid)
            try:
                os.fchmod(level, 0o750)
            finally:
                os.close(level)
        finally:
            os.close(parent)
        ca_pem = spec.get('ca_pem')
        if ca_pem is not None:
            ca_file = self.root / 'ca.pem'
            fd = os.open(ca_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
            with os.fdopen(fd, 'w') as output:
                output.write(ca_pem)
            self.ca_path = ca_file
        env_pairs = spec.get('env') or []
        if env_pairs:
            ph_file = self.root / 'placeholders.json'
            fd = os.open(ph_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o640)
            with os.fdopen(fd, 'w') as output:
                json.dump(env_pairs, output)
                os.fchown(fd, owner, gid)
                os.fchmod(fd, 0o640)
            self.placeholders_path = ph_file
        self.server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.server.bind(str(self.socket_path))
        os.chown(self.socket_path, owner, gid)
        os.chmod(self.socket_path, 0o660)
        self.server.listen(64)
        self.server.settimeout(0.1)
        self.thread = threading.Thread(target=self._serve, name='ukai-vsock-proxy', daemon=True)
        self.thread.start()

    def _dial_upstream(self):
        test_sock = os.environ.get('UKAI_VM_TEST_PROXY_UPSTREAM')
        if test_sock:
            upstream = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            upstream.connect(test_sock)
            return upstream
        upstream = socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM)
        upstream.connect((VMADDR_CID_HOST, self.vsock_port))
        return upstream

    def _pump(self, src, dst):
        try:
            while not self.stop_event.is_set():
                chunk = src.recv(16384)
                if not chunk:
                    break
                dst.sendall(chunk)
        except OSError:
            pass
        finally:
            try:
                dst.shutdown(socket.SHUT_WR)
            except OSError:
                pass

    def _handle(self, client):
        upstream = None
        try:
            upstream = self._dial_upstream()
            t1 = threading.Thread(target=self._pump, args=(client, upstream), daemon=True)
            t2 = threading.Thread(target=self._pump, args=(upstream, client), daemon=True)
            t1.start(); t2.start()
            t1.join(); t2.join()
        except OSError:
            pass
        finally:
            try:
                client.close()
            except OSError:
                pass
            if upstream is not None:
                try:
                    upstream.close()
                except OSError:
                    pass
            with self.lock:
                self.active -= 1

    def _serve(self):
        while not self.stop_event.is_set():
            try:
                client, _ = self.server.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with self.lock:
                if self.active >= self.MAX_CONNECTIONS:
                    client.close()
                    continue
                self.active += 1
            threading.Thread(target=self._handle, args=(client,), daemon=True).start()

    def stop(self):
        self.stop_event.set()
        if self.server is not None:
            try:
                self.server.close()
            except OSError:
                pass
            self.server = None
        if self.thread is not None:
            self.thread.join(timeout=1.0)
            self.thread = None


def _stage_attempt_config(policy, account):
    """Writes per-attempt config.toml when PolicyCarry carries commands or
    protected_coverage; removed in clear_attempt_files."""
    if not policy:
        return
    commands = policy.get('commands')
    coverage = policy.get('protected_coverage')
    has_commands = bool(commands and (commands.get('deny') or commands.get('forbid')))
    if not has_commands and not coverage:
        return
    lines = []
    if coverage:
        lines.append('[jail.filesystem]')
        lines.append(f'protected_coverage = {json.dumps(coverage)}')
    if has_commands:
        lines.append('[jail.commands]')
        if commands.get('deny'):
            lines.append(f'deny = {json.dumps(commands["deny"])}')
        if commands.get('forbid'):
            lines.append(f'forbid = {json.dumps(commands["forbid"])}')
    CONFIG_DIR.mkdir(mode=0o755, parents=True, exist_ok=True)
    parent = os.open(CONFIG_DIR, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        try:
            os.unlink('config.toml', dir_fd=parent)
        except FileNotFoundError:
            pass
        fd = os.open('config.toml', os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=parent)
    finally:
        os.close(parent)
    with os.fdopen(fd, 'w') as output:
        output.write('\n'.join(lines) + '\n')
        output.flush()
        os.fchmod(fd, 0o600)
        os.fchown(fd, account.pw_uid, account.pw_gid)


def run_command(profile, argv, wall, workspace=None, evidence=None, allow_hosts=(), launch=None,
                native_program=None, managed_fds=None, policy=None, pty=None):
    """The jail command one attempt runs, in either mode. The single-run
    `run` op builds exactly this list, and `run2` shares it, so the warm
    design changes nothing about what the jail is asked to do. The paths
    resolve at CALL time: a live share must become the jail's workspace,
    and a definition-time default would still name the staged tmpfs."""
    workspace = WORKSPACE if workspace is None else Path(workspace)
    evidence = EVIDENCE if evidence is None else Path(evidence)
    command = [b'/usr/local/bin/ukai-jail', b'run', b'--profile', profile.encode(),
               b'--workspace', os.fsencode(workspace), b'--receipt', os.fsencode(Path(evidence) / 'jail.json'),
               b'--limit', f'wall={wall}s'.encode()]
    if policy is None:
        command += [b'--limit', b'mem=512MiB', b'--limit', b'swap=0', b'--limit', b'pids=64']
    else:
        provided_limits = {}
        for item in policy.get('limits') or ():
            provided_limits[item['key']] = item['value']
        for key, value in provided_limits.items():
            command += [b'--limit', f'{key}={value}'.encode()]
        if policy.get('observe') in ('on', 'off'):
            command += [b'--observe', policy['observe'].encode()]
        if policy.get('workspace_mode') == 'isolated':
            command += [b'--isolate']
        for rel in policy.get('deny_read') or ():
            command += [b'--deny-read', os.fsencode(rel)]
        for rel in policy.get('read_only') or ():
            command += [b'--ro', os.fsencode(rel)]
        for toolchain in policy.get('toolchains') or ():
            command += [b'--toolchain', os.fsencode(toolchain)]
        if pty is not None:
            command += [b'--terminal', b'auto']
        else:
            command += [b'--terminal', b'detach']
    # The build baseline grants only scratch. Explicitly grant
    # this disposable copy (either staged tmpfs or `--isolate` CoW overlay),
    # never the Mac's live directory in place.
    if profile == 'build':
        command += [b'--rw', os.fsencode(workspace)]
    for rule in allow_hosts:
        command += [b'--allow-host', os.fsencode(rule)]
    if native_program is not None:
        command += [b'--from-path', b'--launch', native_program['launch_name'].encode(), b'--state', b'attempt']
        if managed_fds is not None:
            reader, writer = managed_fds
            command += [b'--gate-fd', str(reader).encode(), b'--control-fd', str(writer).encode()]
        argv = guest_program.decode_argv(native_program['argv_suffix'])
    elif launch is not None:
        command += [b'--launch', os.fsencode(launch)]
    command += [b'--', *argv]
    return command


def validate_phase3_extensions(request, profile, launch):
    """Validates optional Phase 3 fields (`policy`, `pty`, `host_proxy`)."""
    policy = request.get('policy')
    if policy is not None:
        if type(policy) is not dict:
            raise Refusal('invalid_policy')
        observe = policy.get('observe')
        if observe is not None and observe not in ('on', 'off'):
            raise Refusal('invalid_policy')
        ws_mode = policy.get('workspace_mode')
        if ws_mode is not None and ws_mode not in ('in_place', 'isolated'):
            raise Refusal('invalid_policy')
        cwd = policy.get('cwd')
        if cwd is not None:
            if type(cwd) is not str:
                raise Refusal('invalid_policy')
            try:
                relative(cwd)
            except ValueError:
                raise Refusal('invalid_policy') from None
        for key in ('deny_read', 'read_only'):
            items = policy.get(key) or []
            if type(items) is not list or len(items) > 256:
                raise Refusal('invalid_policy')
            for item in items:
                if type(item) is not str:
                    raise Refusal('invalid_policy')
                try:
                    relative(item)
                except ValueError:
                    raise Refusal('invalid_policy') from None
        coverage = policy.get('protected_coverage')
        if coverage is not None and coverage not in ('root_only', 'existing_and_root'):
            raise Refusal('invalid_policy')
        limits = policy.get('limits') or []
        if type(limits) is not list or len(limits) > 16:
            raise Refusal('invalid_policy')
        for item in limits:
            if (type(item) is not dict or item.get('key') not in ALLOWED_LIMIT_KEYS
                    or type(item.get('value')) is not str or not item['value']
                    or '\0' in item['value'] or ' ' in item['value']
                    or len(item['value']) > 64):
                raise Refusal('invalid_policy')
        env_items = policy.get('env') or []
        if type(env_items) is not list or len(env_items) > 128:
            raise Refusal('invalid_policy')
        for pair in env_items:
            if (type(pair) is not list or len(pair) != 2
                    or type(pair[0]) is not str or type(pair[1]) is not str
                    or not pair[0] or len(pair[0]) > 128 or len(pair[1]) > 4096
                    or '\0' in pair[0] or '\0' in pair[1] or '=' in pair[0]
                    or pair[0] in FORBIDDEN_CARRY_ENV or pair[0].startswith('LD_')):
                raise Refusal('invalid_policy')
        commands = policy.get('commands')
        if commands is not None:
            if type(commands) is not dict:
                raise Refusal('invalid_policy')
            for field in ('deny', 'forbid'):
                rules = commands.get(field) or []
                if type(rules) is not list or len(rules) > 128 or any(
                        type(r) is not str or not r or '\0' in r or len(r) > 512 for r in rules):
                    raise Refusal('invalid_policy')
        toolchains = policy.get('toolchains') or []
        if type(toolchains) is not list or any(t not in ALLOWED_TOOLCHAINS for t in toolchains):
            raise Refusal('invalid_policy')

    pty = request.get('pty')
    if pty is not None:
        if (type(pty) is not dict
                or type(pty.get('rows')) is not int or type(pty.get('cols')) is not int
                or not 1 <= pty['rows'] <= 1000 or not 1 <= pty['cols'] <= 1000):
            raise Refusal('invalid_pty')

    host_proxy = request.get('host_proxy')
    if host_proxy is not None:
        if (type(host_proxy) is not dict or profile != 'agent' or launch is not None
                or host_proxy.get('vsock_port') != PROXY_VSOCK_PORT
                or host_proxy.get('socket_path') is not None):
            raise Refusal('invalid_host_proxy')
        ca_pem = host_proxy.get('ca_pem')
        if ca_pem is not None:
            if (type(ca_pem) is not str or len(ca_pem) > 65536
                    or '-----BEGIN CERTIFICATE-----' not in ca_pem
                    or 'PRIVATE KEY' in ca_pem):
                raise Refusal('invalid_host_proxy')
        env_items = host_proxy.get('env') or []
        if type(env_items) is not list or len(env_items) > 64:
            raise Refusal('invalid_host_proxy')
        for pair in env_items:
            if (type(pair) is not list or len(pair) != 2
                    or type(pair[0]) is not str or type(pair[1]) is not str
                    or not pair[0] or not pair[1].startswith('vault:')
                    or '\0' in pair[0] or '\0' in pair[1]
                    or pair[0] in FORBIDDEN_CARRY_ENV or pair[0].startswith('LD_')):
                raise Refusal('invalid_host_proxy')
    return policy, pty, host_proxy


def validate_run(request, live_share):
    """One verdict for the `run` and `run2` requests (review 2026-11-03 M2:
    the warm op lacked the build-on-live-share refusal). Returns the
    profile, wall, argv bytes, allow-host rules and launch name; raises
    [`Refusal`] naming the poweroff reason."""
    profile = request.get('profile')
    wall = request.get('wall_seconds')
    policy = request.get('policy')
    wall_max = WALL_MAX if policy is not None else LEGACY_WALL_MAX
    if type(profile) is not str or profile not in GUEST_PROFILES or type(wall) is not int or not 1 <= wall <= wall_max:
        raise Refusal('invalid_policy')
    launch = request.get('launch')
    if launch is not None and (not valid_launch_name(launch) or profile != 'agent'):
        raise Refusal('invalid_launch')
    allow_hosts = request.get('allow_hosts') or []
    if type(allow_hosts) is not list or (allow_hosts and profile != 'agent') or any(
            type(rule) is not str or not rule or '\0' in rule or ' ' in rule for rule in allow_hosts):
        raise Refusal('invalid_proxy_policy')
    isolated = isinstance(policy, dict) and policy.get('workspace_mode') == 'isolated'
    if profile == 'build' and live_share and not isolated:
        # The build profile's disposable-copy grant has no protected
        # segments; on a writable live share that would expose the operator's
        # real .git. Isolated mode mounts read-only + CoW overlay.
        raise Refusal('live_share_requires_protected_profile')
    encoded = request.get('argv')
    try:
        if type(encoded) is not list or any(type(value) is not str for value in encoded):
            raise ValueError
        argv = [base64.b64decode(value, validate=True) for value in encoded]
    except ValueError:
        raise Refusal('invalid_argv') from None
    if not argv or not argv[0] or any(b'\0' in value for value in argv):
        raise Refusal('invalid_argv')
    return profile, wall, argv, allow_hosts, launch


def attempt_environment(account, native_entry=None, policy=None, proxy_forwarder=None, pty=None):
    """The environment one guest jail runs under, in either mode."""
    env = {'HOME': account.pw_dir, 'USER': 'ukai', 'LOGNAME': 'ukai',
           'PATH': ((native_entry['install_root'] + ':') if native_entry else '') + '/usr/local/bin:/usr/bin:/bin',
           'XDG_RUNTIME_DIR': f'/run/user/{account.pw_uid}',
           # The controller stages the vaulted launch profile (if any) under
           # this directory; the jail resolves `--launch` from it.
           'UKAI_CONFIG_DIR': str(NATIVE_CONFIG if native_entry else CONFIG_DIR)}
    if policy is None:
        env['LANG'] = 'C.UTF-8'
    else:
        for name, value in policy.get('env') or ():
            env[name] = value
    if proxy_forwarder is not None:
        env['UKAI_VM_EXTERNAL_PROXY_SOCKET'] = str(proxy_forwarder.socket_path)
        if proxy_forwarder.ca_path is not None:
            env['UKAI_VM_EXTERNAL_CA_PEM'] = str(proxy_forwarder.ca_path)
        if proxy_forwarder.placeholders_path is not None:
            env['UKAI_VM_EXTERNAL_PLACEHOLDERS'] = str(proxy_forwarder.placeholders_path)
    if pty is not None:
        env['UKAI_VM_GATE_PTY'] = '1'
    return env


def receipt_binding(request, receipt, guest_boot_id, native_entry=None):
    """Keep the raw jail receipt unchanged; bind its identity in a separate envelope.

    These are controller reports. The host verifies consistency, not kernel
    attestation. A stale receipt with a different argv/boot/profile is refused.
    """
    argv = [base64.b64decode(value, validate=True) for value in request['argv']]
    preimage = b'ukai.jail.argv/1\0' + struct.pack('>Q', len(argv))
    preimage += b''.join(struct.pack('>Q', len(value)) + value for value in argv)
    digest = 'sha256:' + hashlib.sha256(preimage).hexdigest()
    if receipt['argv_digest'] != digest or receipt['policy']['name'] != request['profile']:
        raise ValueError('receipt argv/profile mismatch')
    if receipt['process']['identity']['value']['boot_id'] != guest_boot_id:
        raise ValueError('receipt boot mismatch')
    binding = dict(attempt_id=request['attempt_id'], boot_id=request['boot_id'],
                   guest_attempt_id=receipt['attempt_id'], guest_boot_id=guest_boot_id,
                   profile=request['profile'], argv_digest=digest)
    native = request.get('native_program')
    if native is not None:
        if native_entry is None or native['resolved_argv_digest'] != digest:
            raise ValueError('native receipt argv/entry mismatch')
        binding['native_program'] = guest_program.native_binding(native, native_entry, receipt['policy']['digest'])
    elif native_entry is not None:
        raise ValueError('unexpected native receipt entry')
    return binding


def journal_export(receipt_bytes, data_dir):
    """Read only this receipt's journal, anchored without following any link.

    The workload tree has already ended. No private-state tree is walked and
    no credential source is opened. Source absence/read failure/size limits
    describe evidence availability; they do not change the execution verdict.
    """
    receipt = json.loads(receipt_bytes)
    attempt = receipt.get('attempt_id')
    if type(attempt) is not str or re.fullmatch(
            r'att_[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}',
            attempt) is None:
        raise Refusal('journal_identity_invalid')
    manifest = dict(schema=JOURNAL_SCHEMA, guest_attempt_id=attempt,
                    guest_receipt_sha256=hashlib.sha256(receipt_bytes).hexdigest(),
                    state='unreadable', bytes=None, parts=0, sha256=None)
    descriptors = []
    payload = None
    try:
        # Absolute, controller-selected state root; anchor every component,
        # including parents that the workload account owns.
        path = Path(data_dir)
        if not path.is_absolute():
            raise ValueError('guest state root must be absolute')
        descriptor = os.open('/', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        descriptors.append(descriptor)
        for component in (*path.parts[1:], 'attempts', attempt):
            descriptor = os.open(component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                                 dir_fd=descriptor)
            descriptors.append(descriptor)
        descriptor = os.open('trace.ndjson', os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                             dir_fd=descriptor)
        descriptors.append(descriptor)
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
            raise OSError('journal is not one regular file')
        manifest['bytes'] = before.st_size
        if before.st_size > MAX_JOURNAL:
            manifest['state'] = 'not_scanned'
        else:
            with os.fdopen(os.dup(descriptor), 'rb') as source:
                payload = source.read(MAX_JOURNAL + 1)
            after = os.fstat(descriptor)
            if (len(payload) != before.st_size or len(payload) > MAX_JOURNAL
                    or (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns)
                    != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns)):
                payload = None
                manifest['state'] = 'unreadable'
            else:
                manifest.update(state='exported', sha256=hashlib.sha256(payload).hexdigest(),
                                parts=(len(payload) + MAX_FILE - 1) // MAX_FILE)
    except FileNotFoundError:
        payload = None
        manifest['bytes'] = None
        manifest['state'] = 'absent'
    except (OSError, ValueError):
        payload = None
        manifest['state'] = 'unreadable'
    finally:
        for descriptor in reversed(descriptors):
            os.close(descriptor)
    files = []
    if payload is not None:
        files.extend((f'{JOURNAL_DIR}/{index:04}.part', payload[offset:offset + MAX_FILE])
                     for index, offset in enumerate(range(0, len(payload), MAX_FILE)))
    files.append((f'{JOURNAL_DIR}/manifest.json', json.dumps(manifest, sort_keys=True).encode()))
    return files


def export_sender(conn):
    """Finish each post-stop frame exactly once under one export deadline.

    Receive polling's short timeout is not a whole-frame write deadline.
    Keep the watchdog alive during backpressure and resume only the unsent
    suffix. A failed sender cannot append another frame to a partial line.
    Queued controls remain unread until the existing session loop resumes;
    this is a write budget, not a filesystem or cancellation deadline.
    """
    deadline = clock() + EXPORT_WRITE_SECONDS
    failed = False

    def send(value):
        nonlocal failed
        if failed:
            raise Refusal('export_transport_failed')
        previous_timeout = conn.gettimeout()
        try:
            try:
                payload = memoryview(json.dumps(value, separators=(',', ':')).encode() + b'\n')
                offset = 0
                while offset < len(payload):
                    notify()
                    remaining = deadline - clock()
                    if remaining <= 0:
                        raise Refusal('export_write_timeout')
                    conn.settimeout(min(.25, remaining))
                    try:
                        written = conn.send(payload[offset:])
                    except socket.timeout:
                        continue
                    if written == 0:
                        raise Refusal('export_transport_closed')
                    offset += written
                if clock() > deadline:
                    raise Refusal('export_write_timeout')
            finally:
                conn.settimeout(previous_timeout)
        except BaseException:
            failed = True
            raise

    return send


def export_outputs(send, in_session, run_request, guest_boot_id, data_dir=None, native_entry=None, sampled_exposure=None, prepared_receipt=None):
    """Send the finished attempt's regular files to the host and return the
    bound receipt's binding (None outside a session).

    The live share's files are already on the host, so only the evidence
    tree travels back then; the staged mode sends the workspace too. Only
    regular files are transported, and a guest link is never dereferenced.
    Every failure is a named Refusal, so the guest powers off saying what it
    could not export (`export_nonregular`, `export_unreadable`,
    `export_limit`, `receipt_unbound`, `receipt_missing`), not as an
    anonymous `controller_error`. Failing closed is unchanged: the host
    never receives a `done` for an attempt whose output did not travel.

    Nothing is skipped either: a link to a directory is refused like a link
    to a file, and a directory the walk cannot list is `export_unreadable`
    (os.walk would otherwise drop both silently, and a partial export would
    settle; review of 2026-11-05)."""
    count = 0
    total = 0
    binding = None
    receipt_bytes = None
    groups = ([(EVIDENCE, 'evidence')] if WORKSPACE == SHARE_MOUNT
              else [(WORKSPACE, 'workspace'), (EVIDENCE, 'evidence')])

    def unlistable(_error):
        raise Refusal('export_unreadable') from None

    for root, label in groups:
        if not root.exists():
            continue
        for directory, dirs, names in os.walk(root, onerror=unlistable, followlinks=False):
            if label == 'evidence' and Path(directory) == EVIDENCE and native_entry is not None:
                # This reserved artifact is sent only from controller-produced
                # bytes below. A workload collision is never adopted or walked.
                reserved = {'sampled-exposure.json', guest_program.PREPARED_FILE}
                dirs[:] = [name for name in dirs if name not in reserved]
                names = [name for name in names if name not in reserved]
            if any((Path(directory) / d).is_symlink() for d in dirs):
                raise Refusal('export_nonregular')
            for name in names:
                path = Path(directory) / name
                if label == 'evidence' and path.relative_to(root).parts[0] == JOURNAL_DIR:
                    raise Refusal('journal_export_collision')
                try:
                    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                except OSError as error:
                    # O_NOFOLLOW refuses a link with ELOOP: a link is not a
                    # regular file, whatever it names.
                    raise Refusal('export_nonregular' if error.errno == errno.ELOOP
                                  else 'export_unreadable') from None
                with os.fdopen(fd, 'rb') as source:
                    info = os.fstat(source.fileno())
                    if not stat.S_ISREG(info.st_mode):
                        raise Refusal('export_nonregular')
                    count += 1
                    total += info.st_size
                    if count > MAX_FILES or total > MAX_BYTES or info.st_size > MAX_FILE:
                        raise Refusal('export_limit')
                    payload = source.read(MAX_FILE + 1)
                    if len(payload) != info.st_size or len(payload) > MAX_FILE:
                        raise Refusal('export_limit')
                if label == 'evidence' and path.name == 'jail.json' and path.parent == EVIDENCE:
                    receipt_bytes = payload
                if in_session and label == 'evidence' and path.name == 'jail.json' and path.parent == EVIDENCE:
                    try:
                        binding = receipt_binding(run_request, json.loads(payload), guest_boot_id, native_entry)
                    except (ValueError, KeyError, TypeError):
                        raise Refusal('receipt_unbound') from None
                send({'event': 'file', 'group': label, 'path': str(path.relative_to(root)),
                      'executable': bool(info.st_mode & 0o111), 'data': base64.b64encode(payload).decode()})
    if in_session and binding is None:
        raise Refusal('receipt_missing')
    if receipt_bytes is not None and data_dir is not None:
        for path, payload in journal_export(receipt_bytes, data_dir):
            count += 1
            total += len(payload)
            if count > MAX_FILES or total > MAX_BYTES or len(payload) > MAX_FILE:
                raise Refusal('export_limit')
            send({'event': 'file', 'group': 'evidence', 'path': path,
                  'executable': False, 'data': base64.b64encode(payload).decode()})
    if prepared_receipt is not None and binding is not None:
        count += 1
        total += len(prepared_receipt)
        if count > MAX_FILES or total > MAX_BYTES or len(prepared_receipt) > MAX_FILE:
            raise Refusal('export_limit')
        send({'event': 'file', 'group': 'evidence', 'path': guest_program.PREPARED_FILE,
              'executable': False, 'data': base64.b64encode(prepared_receipt).decode()})
    if sampled_exposure is not None and binding is not None:
        count += 1
        total += len(sampled_exposure)
        if count <= MAX_FILES and total <= MAX_BYTES and len(sampled_exposure) <= MAX_FILE:
            send({'event': 'file', 'group': 'evidence', 'path': 'sampled-exposure.json',
                  'executable': False, 'data': base64.b64encode(sampled_exposure).decode()})
            binding['sampled_exposure_sha256'] = hashlib.sha256(sampled_exposure).hexdigest()
    isolated = (isinstance(run_request, dict)
                and isinstance(run_request.get('policy'), dict)
                and run_request['policy'].get('workspace_mode') == 'isolated')
    if isolated and receipt_bytes is not None and data_dir is not None:
        for path, executable, payload in overlay_export(receipt_bytes, data_dir):
            count += 1
            total += len(payload)
            if count > MAX_FILES or total > MAX_BYTES or len(payload) > MAX_FILE:
                raise Refusal('export_limit')
            send({'event': 'file', 'group': 'overlay', 'path': path,
                  'executable': executable, 'data': base64.b64encode(payload).decode()})
    return binding


def overlay_export(receipt_bytes, data_dir):
    """Export `--isolate` overlay artifacts (`overlay.json`, `overlay.patch`,
    and regular files under `overlay/upper/`) anchored without following links."""
    receipt = json.loads(receipt_bytes)
    attempt = receipt.get('attempt_id')
    if type(attempt) is not str or re.fullmatch(
            r'att_[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}',
            attempt) is None:
        return []
    attempt_root = Path(data_dir) / 'attempts' / attempt
    if not attempt_root.is_absolute():
        return []
    files = []
    for name in ('overlay.json', 'overlay.patch'):
        target = attempt_root / name
        try:
            fd = os.open(target, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except FileNotFoundError:
            continue
        except OSError:
            raise Refusal('export_unreadable') from None
        with os.fdopen(fd, 'rb') as source:
            info = os.fstat(source.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_FILE:
                raise Refusal('export_limit' if info.st_size > MAX_FILE else 'export_nonregular')
            payload = source.read(MAX_FILE + 1)
            if len(payload) != info.st_size:
                raise Refusal('export_limit')
        files.append((name, False, payload))
    upper_root = attempt_root / 'overlay' / 'upper'
    if upper_root.is_dir() and not upper_root.is_symlink():
        for directory, dirs, names in os.walk(upper_root, followlinks=False):
            dirs[:] = [d for d in dirs if not (Path(directory) / d).is_symlink()]
            for name in names:
                path = Path(directory) / name
                try:
                    info = os.lstat(path)
                except OSError:
                    continue
                # Skip overlayfs whiteouts (char dev 0,0) and symlinks;
                # overlay.json records deletions and symlink metadata directly.
                if not stat.S_ISREG(info.st_mode):
                    continue
                try:
                    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                except OSError:
                    raise Refusal('export_unreadable') from None
                with os.fdopen(fd, 'rb') as source:
                    finfo = os.fstat(source.fileno())
                    if not stat.S_ISREG(finfo.st_mode) or finfo.st_size > MAX_FILE:
                        raise Refusal('export_limit')
                    payload = source.read(MAX_FILE + 1)
                    if len(payload) != finfo.st_size:
                        raise Refusal('export_limit')
                rel = 'upper/' + path.relative_to(upper_root).as_posix()
                files.append((rel, bool(finfo.st_mode & 0o111), payload))
    return files


def retain_sampled_exposure(monitor, request, guest_boot_id, native_entry, managed_gate=None):
    """After verified stop, create only our own safe report; failure is sampling-only."""
    if monitor is None or request is None or native_entry is None:
        return None
    descriptors = []
    try:
        root = os.open(EVIDENCE, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        descriptors.append(root)
        source = os.open('jail.json', os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=root)
        descriptors.append(source)
        info = os.fstat(source)
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_FILE:
            return None
        with os.fdopen(os.dup(source), 'rb') as stream:
            raw = stream.read(MAX_FILE + 1)
        after = os.fstat(source)
        if len(raw) != info.st_size or (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns) != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns):
            return None
        bound = receipt_binding(request, json.loads(raw), guest_boot_id, native_entry)
        metadata = dict(host_attempt_id=bound['attempt_id'], service_boot_id=bound['boot_id'],
                        guest_attempt_id=bound['guest_attempt_id'], guest_boot_id=bound['guest_boot_id'],
                        catalog_sha256=request['native_program']['catalog_sha256'],
                        executable_sha256=native_entry['executable_sha256'],
                        sampler_sha256=monitor.source_digest)
        report = monitor.finish(raw, metadata, managed_gate)
        payload = json.dumps(report, sort_keys=True, separators=(',', ':')).encode()
        if len(payload) > MAX_FILE:
            return None
        destination = os.open('sampled-exposure.json', os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=root)
        descriptors.append(destination)
        with os.fdopen(os.dup(destination), 'wb') as output:
            output.write(payload)
        final = os.fstat(destination)
        if not stat.S_ISREG(final.st_mode) or final.st_uid != os.geteuid() or final.st_nlink != 1 or stat.S_IMODE(final.st_mode) != 0o600 or final.st_size != len(payload):
            return None
        return payload
    except (OSError, ValueError, TypeError, KeyError, RuntimeError):
        # No exception strings or protected values enter diagnostic output. A
        # missing hash/report is explicitly unavailable to the host's verifier.
        return None
    finally:
        try:
            monitor.discard()
        except Exception:
            pass  # Sampling cleanup cannot rewrite the actual jail outcome.
        for fd in reversed(descriptors):
            os.close(fd)


def vsock_listener():
    server = socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM)
    server.bind((VMADDR_CID_ANY, PORT))
    server.listen(1)
    server.settimeout(.2)
    return server


class ManagedNativeGate:
    """Private Linux gate/control lifetime. Only the controller writes release.

    The arm worker validates a held Prepared receipt and starts sampling; it
    cannot release the workload. Host cancellation and the original wall clock
    remain serviced by the main selector while immutable image checks run.
    """
    JOIN_SECONDS = 1.0
    ARM_SECONDS = 1.0

    def __init__(self, account, request, entry, catalog, infrastructure, boot_id,
                 protected_values, source_check):
        self.account, self.request, self.entry = account, request, entry
        self.catalog, self.infrastructure, self.boot_id = catalog, infrastructure, boot_id
        self.values, self.source_check = list(protected_values), source_check
        self.child_gate = self.writer = self.reader_fd = self.child_control = None
        self.reader = None
        self.worker = self.monitor = self.process = None
        self.cancelled = threading.Event()
        self.ready = threading.Event()
        self.failure = self.prepared = self.context = None
        self.buffer = b''
        self.total = self.sequence = 0
        self.attempt = self.last_kind = None
        try:
            self.child_gate, self.writer = os.pipe()
            self.reader_fd, self.child_control = os.pipe()
            os.set_blocking(self.writer, False)
            os.set_blocking(self.reader_fd, False)
            self.reader = os.fdopen(self.reader_fd, 'rb', buffering=0)
            self.reader_fd = None
        except BaseException:
            self.close()
            raise

    def close_fd(self, name):
        descriptor = getattr(self, name)
        setattr(self, name, None)
        if descriptor is not None:
            os.close(descriptor)

    @property
    def pass_fds(self):
        return (self.child_gate, self.child_control)

    def attach(self, process):
        self.process = process
        self.close_fd('child_gate'); self.close_fd('child_control')

    def refuse(self, reason):
        if self.failure is None:
            self.failure = reason
        self.cancelled.set()
        self.close_fd('writer')

    def receive(self, data):
        if not data:
            if (self.buffer or self.sequence == 0 or self.context is None
                    or self.context['release_completed_ns'] is None):
                self.refuse('control_invalid')
            return
        self.total += len(data)
        self.buffer += data
        try:
            if self.total > MAX_FILE:
                raise ValueError('managed control bound')
            while b'\n' in self.buffer:
                raw, self.buffer = self.buffer.split(b'\n', 1)
                frame = guest_program.control_message(raw)
                if frame['seq'] != self.sequence + 1 or frame['seq'] > 8:
                    raise ValueError('managed control sequence')
                if self.sequence == 0:
                    if frame['kind'] != 'prepared':
                        raise ValueError('managed first control')
                    self.attempt = frame['attempt_id']
                    observed = managed_ns()
                    self.worker = threading.Thread(target=self.arm, args=(frame, observed),
                                                   name='ukai-native-arm', daemon=True)
                    self.worker.start()
                elif (frame['attempt_id'] != self.attempt or
                      frame['kind'] not in ({'prepared': ('exec_confirmed', 'refused', 'settled', 'unsettled'),
                                             'exec_confirmed': ('settled', 'unsettled')}.get(self.last_kind, ()))):
                    raise ValueError('managed control identity')
                if self.sequence:
                    released = self.context is not None and self.context['release_completed_ns'] is not None
                    if not released and frame['kind'] in ('exec_confirmed', 'settled'):
                        raise ValueError('managed positive control before release')
                    if frame['kind'] in ('refused', 'unsettled'):
                        # A terminal refusal/lost tree is never an invitation to
                        # release, even if the private reader remains open.
                        self.refuse('early_stop')
                self.sequence = frame['seq']
                self.last_kind = frame['kind']
            if len(self.buffer) >= guest_program.CONTROL_MAX:
                raise ValueError('managed unfinished control bound')
        except (OSError, ValueError, TypeError, KeyError, RuntimeError, RecursionError):
            self.refuse('control_invalid')

    def read_prepared(self):
        root = Path(self.account.pw_dir) / '.local/share/ukai'
        descriptors = []
        try:
            descriptor = os.open('/', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            descriptors.append(descriptor)
            for part in (*root.parts[1:], 'attempts', self.attempt):
                descriptor = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                                     dir_fd=descriptor)
                descriptors.append(descriptor)
            descriptor = os.open('jail.json', os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                                 dir_fd=descriptor)
            descriptors.append(descriptor)
            before = os.fstat(descriptor)
            if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1
                    or before.st_uid != self.account.pw_uid or not 0 < before.st_size <= MAX_FILE):
                raise ValueError('managed Prepared file')
            with os.fdopen(os.dup(descriptor), 'rb') as source:
                raw = source.read(MAX_FILE + 1)
            after = os.fstat(descriptor)
            fields = ('st_dev', 'st_ino', 'st_mode', 'st_uid', 'st_gid', 'st_nlink',
                      'st_size', 'st_mtime_ns', 'st_ctime_ns')
            named = os.stat('jail.json', dir_fd=descriptors[-2], follow_symlinks=False)
            if (len(raw) != before.st_size or len(raw) > MAX_FILE
                    or any(getattr(before, key) != getattr(after, key) or
                           getattr(before, key) != getattr(named, key) for key in fields)):
                raise ValueError('managed Prepared changed')
            return raw
        finally:
            for descriptor in reversed(descriptors):
                os.close(descriptor)

    def arm(self, frame, observed):
        stage = 'prepared_invalid'
        try:
            if self.cancelled.is_set():
                return
            raw = self.read_prepared()
            if any(pattern in raw for _, pattern in guest_exposure._patterns(self.values)):
                raise ValueError('managed Prepared unsafe')
            profile = guest_program._read(guest_program.PROFILE_DIRECTORY / (self.entry['alias'] + '.toml'),
                guest_program.MAX_CATALOG_BYTES, Path('/'), 0, 0)
            _, identity = guest_program.validate_prepared(raw, frame, self.request, self.entry,
                                                          profile, self.boot_id, WORKSPACE)
            validated = managed_ns()
            context = dict(schema=guest_program.GATE_SCHEMA,
                prepared_receipt_sha256=hashlib.sha256(raw).hexdigest(),
                prepared_receipt_digest=frame['receipt_digest'], prepared_process=identity,
                prepared_observed_ns=observed, prepared_validated_ns=validated,
                armed_observed_ns=None, release_started_ns=None, release_completed_ns=None, failure=None)
            self.prepared, self.context = raw, context
            stage = 'source_changed'
            deadline = managed_clock() + guest_program.VERIFY_SECONDS
            def checkpoint():
                if self.cancelled.is_set() or managed_clock() > deadline:
                    raise ValueError('managed verification cancelled')
            checkpoint()
            if guest_program.verify_catalog(notify=checkpoint) != self.catalog:
                raise ValueError('managed catalog changed')
            self.source_check()
            checkpoint()
            stage = 'arming_failed'
            self.monitor = guest_exposure.Monitor(PROC_ROOT, self.boot_id, self.process, self.account.pw_uid,
                list(self.infrastructure.pids.items()), self.entry['executable'], self.values,
                prepared_process=(identity['pid'], identity['starttime']))
            deadline = managed_clock() + self.ARM_SECONDS
            while not self.monitor.armed_event.wait(.01):
                if self.cancelled.is_set() or managed_clock() > deadline:
                    raise ValueError('managed arming timeout')
            if self.monitor.arm_failed or self.cancelled.is_set():
                raise ValueError('managed arming failed')
            context['armed_observed_ns'] = self.monitor.armed_observed_ns
        except BaseException:
            # The worker has no release authority and never exposes exception text.
            if self.failure is None:
                self.failure = stage
        finally:
            self.values.clear()
            self.ready.set()

    def progress(self):
        if self.failure is not None:
            self.refuse(self.failure)
            return
        if not self.ready.is_set() or self.writer is None:
            return
        try:
            if self.context is None or self.monitor is None or self.monitor.arm_failed:
                raise ValueError('managed arm unavailable')
            self.source_check()
        except (OSError, ValueError, TypeError, KeyError):
            self.refuse('source_changed')
            return
        if self.cancelled.is_set() or not self.monitor.ready_for_release():
            self.refuse('arming_failed')
            return
        wire = json.dumps(dict(schema='ukai.jail.gate/1', action='release', attempt_id=self.attempt,
            policy_digest=self.request['native_program']['expected_policy_digest']),
            separators=(',', ':')).encode() + b'\n'
        self.context['release_started_ns'] = managed_ns()
        try:
            if len(wire) > 1024 or os.write(self.writer, wire) != len(wire):
                raise ValueError('managed release short write')
            self.close_fd('writer')
            self.context['release_completed_ns'] = managed_ns()
        except (OSError, ValueError):
            self.refuse('release_failed')

    def stop(self, normal=False):
        if not normal or self.context is None or self.context['release_completed_ns'] is None:
            self.refuse('early_stop' if normal else 'cancelled')
        else:
            self.close_fd('writer')
        self.cancelled.set()
        if self.worker is not None:
            self.worker.join(self.JOIN_SECONDS)
            if self.worker.is_alive():
                raise RuntimeError('managed arm worker did not join')
        if self.context is not None:
            self.context['failure'] = self.failure
        if self.monitor is not None:
            try:
                joined = self.monitor.stop()
            except Exception:
                raise RuntimeError('managed sampler stop failed') from None
            if not joined:
                raise RuntimeError('managed sampler did not join')
        self.values.clear()

    def close(self):
        for name in ('child_gate', 'child_control', 'writer', 'reader_fd'):
            self.close_fd(name)
        if self.reader is not None:
            self.reader.close()
        self.values.clear()


def main():
    global WORKSPACE
    account = pwd.getpwnam('ukai')
    if mount_share():
        # The live share is the workspace (J18 §6): everything downstream —
        # the jail's cwd, the put and export paths — flows from this switch.
        WORKSPACE = SHARE_MOUNT
        audit('live_share_mounted', mount=str(SHARE_MOUNT), options=SHARE_OPTIONS)
    live_share = WORKSPACE == SHARE_MOUNT
    reset_attempt(account)
    server = vsock_listener()
    # Even a launcher that disappears during boot cannot leave an idle VM.
    idle_deadline = clock() + 90
    audit('ready', kernel=os.uname().release, live_share=live_share)
    while True:
        notify()
        if clock() > idle_deadline:
            poweroff('no_host')
        try:
            conn, peer = server.accept()
            break
        except socket.timeout:
            pass
    if peer[0] != VMADDR_CID_HOST:
        poweroff('non_host_peer')
    conn.settimeout(.25)

    def send(value):
        conn.sendall(json.dumps(value, separators=(',', ':')).encode() + b'\n')

    send({'event': 'ready', 'kernel': os.uname().release, 'lease_seconds': LEASE, 'live_share': live_share})
    selector = selectors.DefaultSelector()
    selector.register(conn, selectors.EVENT_READ, 'control')
    last_ping = clock()
    last_sequence = -1
    uploaded = 0
    files = 0
    buffer = b''
    process = None
    stream_count = 0
    output_bytes = 0
    wall_deadline = None
    # J18: a warm session keeps the VM up across attempts; `lease_expired`
    # no longer applies, because the attempt's lease is this connection's
    # end-of-file, not a timer. The vsock end closing still powers off, as
    # does the outer wall backstop for a live attempt.
    in_session = False
    # The user manager's own processes, learned at session open (D6, F1):
    # the stop spares these and nothing else of the account.
    infrastructure = None
    run_request = None
    staged_secrets = {}
    revoked_secrets = set()
    attempt_started = False
    native_catalog = native_intent = native_entry = None
    active_secrets = None
    protected_values = []
    exposure_monitor = None
    managed = None
    proxy_forwarder = None
    pty_master = None
    guest_boot_id = (PROC_ROOT / 'sys/kernel/random/boot_id').read_text().strip()

    def shutdown(reason):
        nonlocal proxy_forwarder, pty_master
        if proxy_forwarder is not None:
            try:
                proxy_forwarder.stop()
            except Exception:
                pass
            proxy_forwarder = None
        if pty_master is not None:
            try:
                os.close(pty_master)
            except OSError:
                pass
            pty_master = None
        if managed is not None:
            try:
                managed.stop()
            except (OSError, RuntimeError):
                reason = 'managed_observer_unverified'
            finally:
                managed.close()
        poweroff(reason)

    def end_attempt(normal=False):
        """D6: the one stop every warm path takes (done, cancel2, reset, the
        outer-wall backstop). Kill and verify every boundary the attempt can
        occupy, reap the supervisor, remove the attempt's staged files —
        each bounded, each failure a named poweroff rather than a starved
        watchdog. Returns the stop's report (stop_attempt), which `done`
        carries."""
        nonlocal exposure_monitor, proxy_forwarder
        report = None
        if proxy_forwarder is not None:
            try:
                proxy_forwarder.stop()
            except Exception:
                pass
            proxy_forwarder = None
        if managed is not None:
            try:
                managed.stop(normal)
                exposure_monitor = managed.monitor
            except (OSError, RuntimeError):
                shutdown('managed_observer_unverified')
        if exposure_monitor is not None:
            try:
                exposure_monitor.stop()
            except Exception:
                exposure_monitor = None  # No report can certify this observer.
        try:
            report = stop_attempt(account, infrastructure)
            drop_attempt_cgroups(account.pw_uid)
            reap(process)
        except (AttemptTreeUnverified, OSError, ValueError) as error:
            audit('attempt_stop_failed', error=type(error).__name__)
            poweroff('attempt_tree_unverified')
        try:
            clear_attempt_files()
        except OSError as error:
            audit('attempt_files_not_cleared', error=type(error).__name__)
            poweroff('attempt_files_not_cleared')
        return report

    def discard_attempt():
        """Closes one attempt's streams and counters, after its tree has
        been ended: the next attempt stages from scratch."""
        nonlocal process, stream_count, uploaded, files, output_bytes, wall_deadline
        nonlocal exposure_monitor, managed, proxy_forwarder, pty_master
        if proxy_forwarder is not None:
            try:
                proxy_forwarder.stop()
            except Exception:
                pass
            proxy_forwarder = None
        if exposure_monitor is not None:
            try:
                exposure_monitor.discard()
            except Exception:
                pass
            exposure_monitor = None
        protected_values.clear()
        for key in list(selector.get_map().values()):
            if key.data != 'control':
                selector.unregister(key.fileobj)
                if key.data == 'pty_master':
                    try:
                        os.close(key.fileobj)
                    except OSError:
                        pass
                else:
                    key.fileobj.close()
        pty_master = None
        if managed is not None:
            managed.close()
            managed = None
        process = None
        stream_count = 0
        uploaded = files = output_bytes = 0
        wall_deadline = None

    def start(request):
        """Starts the jail for a validated `run` or `run2` request."""
        nonlocal process, stream_count, wall_deadline, attempt_started, native_entry
        nonlocal exposure_monitor, managed, proxy_forwarder, pty_master
        profile, wall, argv, allow_hosts, launch = validate_run(request, WORKSPACE == SHARE_MOUNT)
        policy, pty, host_proxy = validate_phase3_extensions(request, profile, launch)
        if host_proxy is not None and staged_secrets:
            raise Refusal('invalid_host_proxy')
        native = request.get('native_program')
        if native is not None or native_intent is not None:
            try:
                if (set(request) - {'op', 'attempt_id', 'boot_id', 'profile', 'wall_seconds', 'argv',
                                    'allow_hosts', 'launch', 'native_program', 'policy', 'pty', 'host_proxy'}
                        or native != native_intent or native is None or profile != 'agent'
                        or launch is not None or globals()['launch_toml'] is not None
                        or set(staged_secrets) != {native['selected_credential_id']}):
                    raise ValueError('native release shape')
                fresh = guest_program.verify_catalog(notify=notify)
                if fresh != native_catalog:
                    raise ValueError('native catalog changed before release')
                native_entry, _ = guest_program.validate_intent(native, request['argv'], fresh)
                # The root is controller-owned; verify exactly the selected
                # source and no profile override immediately before launch.
                if sorted(os.listdir(NATIVE_CONFIG)) != ['credentials'] or sorted(os.listdir(active_secrets)) != [native['selected_credential_id']]:
                    raise ValueError('native configuration changed')
                if staged_secret_identity(native['selected_credential_id'], active_secrets) != staged_secrets[native['selected_credential_id']]:
                    raise ValueError('native credential identity changed')
            except (OSError, ValueError, TypeError, KeyError):
                raise Refusal('native_release_refused') from None
        if native is not None:
            def source_check():
                if (sorted(os.listdir(NATIVE_CONFIG)) != ['credentials']
                        or sorted(os.listdir(active_secrets)) != [native['selected_credential_id']]
                        or staged_secret_identity(native['selected_credential_id'], active_secrets)
                           != staged_secrets[native['selected_credential_id']]):
                    raise ValueError('native source generation changed')
        if host_proxy is not None:
            proxy_forwarder = VsockProxyForwarder(host_proxy, account)
        if policy is not None:
            try:
                _stage_attempt_config(policy, account)
            except OSError:
                raise Refusal('config_unstageable') from None
        env = attempt_environment(
            account,
            native_entry if native is not None else None,
            policy=policy,
            proxy_forwarder=proxy_forwarder,
            pty=pty,
        )
        if launch is not None:
            try:
                _stage_launch_profile(launch, account)
            except OSError:
                # A name already present (a symlink included) or an
                # unwritable directory: never written through.
                raise Refusal('launch_profile_unstageable') from None
        attempt_cgroup = prepare_attempt_cgroup(account)
        run_cwd = WORKSPACE
        if policy is not None and policy.get('cwd'):
            run_cwd = WORKSPACE.joinpath(*relative(policy['cwd']))
        slave_fd = None
        master_fd = None
        try:
            if native is not None:
                managed = ManagedNativeGate(account, request, native_entry, native_catalog, infrastructure,
                                            guest_boot_id, protected_values, source_check)
            command = run_command(profile, argv, wall, allow_hosts=allow_hosts, launch=launch,
                                  native_program=native,
                                  managed_fds=None if managed is None else managed.pass_fds,
                                  policy=policy, pty=pty)
            if pty is not None:
                master_fd, slave_fd = os.openpty()
                os.fchown(slave_fd, account.pw_uid, account.pw_gid)
                os.fchmod(slave_fd, 0o600)
                fcntl.ioctl(slave_fd, termios.TIOCSWINSZ,
                            struct.pack('HHHH', pty['rows'], pty['cols'], 0, 0))
            with AttemptGate() as gate:
                stdio = (dict(stdin=slave_fd, stdout=slave_fd, stderr=slave_fd)
                         if slave_fd is not None
                         else dict(stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE))
                process = subprocess.Popen(gate.command(command), cwd=run_cwd, env=env, close_fds=True,
                                           pass_fds=(gate.reader,) + (() if managed is None else managed.pass_fds),
                                           user=account.pw_uid, group=account.pw_gid, extra_groups=[], **stdio)
                if slave_fd is not None:
                    os.close(slave_fd)
                    slave_fd = None
                gate.attach(process)
                move_into_attempt_cgroup(attempt_cgroup, process.pid)
                if managed is not None:
                    managed.attach(process)
                    selector.register(managed.reader, selectors.EVENT_READ, 'managed_control')
                    protected_values.clear()
                gate.release()
                attempt_started = True
                if master_fd is not None:
                    pty_master = master_fd
                    master_fd = None
                    os.set_blocking(pty_master, False)
                    selector.register(pty_master, selectors.EVENT_READ, 'pty_master')
                    stream_count = 1
                else:
                    for stream, name in [(process.stdout, 'stdout'), (process.stderr, 'stderr')]:
                        selector.register(stream, selectors.EVENT_READ, name)
                    stream_count = 2
                wall_deadline = clock() + wall + 10
                audit('running', supervisor_pid=process.pid)
                send({'event': 'running', 'supervisor_pid': process.pid})
        except BaseException:
            if slave_fd is not None:
                os.close(slave_fd)
            if master_fd is not None:
                os.close(master_fd)
            if proxy_forwarder is not None:
                try:
                    proxy_forwarder.stop()
                except Exception:
                    pass
                proxy_forwarder = None
            if managed is not None:
                try:
                    managed.stop()
                finally:
                    managed.close()
            raise

    while True:
        notify()
        if not in_session and clock() - last_ping > LEASE:
            shutdown('lease_expired')
        if wall_deadline is not None and clock() > wall_deadline:
            if not in_session:
                shutdown('outer_wall_expired')
            # The backstop ends the attempt, not the warm VM (§6: the guest
            # jail's own wall still ends it first when the jail can act).
            end_attempt()
            reset_attempt(account)
            discard_attempt()
            send({'event': 'error', 'message': 'outer_wall_expired'})
        for key, _ in selector.select(.1):
            if key.data == 'managed_control':
                try:
                    data = os.read(key.fd, 16384)
                except BlockingIOError:
                    continue
                managed.receive(data)
                if not data:
                    selector.unregister(key.fileobj)
                    key.fileobj.close()
                continue
            if key.data == 'pty_master':
                try:
                    data = os.read(key.fd, 16384)
                except BlockingIOError:
                    continue
                except OSError as error:
                    if error.errno == errno.EIO:
                        data = b''
                    else:
                        raise
                if data:
                    output_bytes += len(data)
                    if output_bytes > MAX_BYTES:
                        shutdown('output_limit')
                    send({'event': 'stdout', 'data': base64.b64encode(data).decode()})
                else:
                    selector.unregister(key.fileobj)
                    try:
                        os.close(key.fileobj)
                    except OSError:
                        pass
                    if pty_master == key.fileobj:
                        pty_master = None
                    stream_count -= 1
                continue
            if key.data != 'control':
                data = os.read(key.fd, 16384)
                if data:
                    output_bytes += len(data)
                    if output_bytes > MAX_BYTES:
                        shutdown('output_limit')
                    send({'event': key.data, 'data': base64.b64encode(data).decode()})
                else:
                    selector.unregister(key.fileobj)
                    key.fileobj.close()
                    stream_count -= 1
                continue
            data = conn.recv(65536)
            if not data:
                shutdown('host_eof')
            buffer += data
            if len(buffer) > MAX_LINE:
                shutdown('input_limit')
            while b'\n' in buffer:
                line, buffer = buffer.split(b'\n', 1)
                try:
                    request = json.loads(line, object_pairs_hook=guest_program._object)
                    if type(request) is not dict or type(request.get('op')) is not str:
                        raise ValueError('request shape')
                except (ValueError, TypeError, RecursionError):
                    shutdown('invalid_json')
                op = request['op']
                try:
                    if op == 'ping':
                        sequence = request['sequence']
                        if type(sequence) is not int or sequence != last_sequence + 1:
                            shutdown('invalid_lease_sequence')
                        last_sequence = sequence
                        last_ping = clock()
                        send({'event': 'pong', 'sequence': sequence})
                    elif op == 'launch_toml' and process is None and in_session:
                        if native_intent is not None:
                            raise Refusal('native_launch_override')
                        # The vaulted launch profile's TOML: it carries no
                        # value (sources point at /run/ukai-vm/credentials),
                        # so writing it under the config dir keeps the guest
                        # disk value-free. The run writes it workload-owned,
                        # 0600, single-link (the loader's shape), and the
                        # attempt's end removes it.
                        text = request['toml']
                        if type(text) is not str or not text or '\0' in text or len(text) > 65536:
                            shutdown('invalid_launch_toml')
                        globals()['launch_toml'] = text
                        send({'event': 'launch_toml'})
                    elif op == 'put' and process is None:
                        if WORKSPACE == SHARE_MOUNT:
                            # Live share: staging is the host's side of the
                            # mount; a put would write through to the host
                            # workspace.
                            shutdown('live_share_no_staging')
                        parts = relative(request['path'])
                        path = WORKSPACE.joinpath(*parts)
                        payload = base64.b64decode(request['data'], validate=True)
                        uploaded += len(payload)
                        files += 1
                        if uploaded > MAX_BYTES or files > MAX_FILES:
                            shutdown('workspace_limit')
                        path.parent.mkdir(parents=True, exist_ok=True)
                        with path.open('xb') as output:
                            output.write(payload)
                        os.chmod(path, 0o755 if request['executable'] else 0o644)
                        for parent in [path, *path.parents]:
                            if parent == WORKSPACE.parent:
                                break
                            os.chown(parent, account.pw_uid, account.pw_gid)
                        send({'event': 'put', 'path': request['path']})
                    elif op == 'run' and process is None:
                        start(request)
                    elif op == 'run2' and process is None and in_session:
                        # J18: the warm session's run — the same jail command
                        # and the same validation, without the poweroff at
                        # completion. The host staged a fresh workspace
                        # (reset op) before the puts.
                        if not request.get('attempt_id') or not request.get('boot_id'):
                            shutdown('missing_attempt_binding')
                        run_request = request
                        start(request)
                    elif op == 'native_prepare' and process is None and in_session and not attempt_started:
                        try:
                            if (set(request) != {'op', 'native_program', 'argv'}
                                    or native_intent is not None or staged_secrets or globals()['launch_toml'] is not None):
                                raise ValueError('mixed native preparation')
                            fresh = guest_program.verify_catalog(notify=notify)
                            if native_catalog is None or fresh != native_catalog:
                                raise ValueError('native catalog unavailable or changed')
                            native = request.get('native_program')
                            entry, _ = guest_program.validate_intent(native, request.get('argv'), fresh)
                            prepare_native_config(account)
                            native_intent, native_entry = native, entry
                            active_secrets = NATIVE_CONFIG / 'credentials'
                        except (OSError, ValueError, TypeError, KeyError):
                            raise Refusal('native_prepare_refused') from None
                        send({'event': 'native_prepared', 'native_program': native_intent})
                    elif op == 'session' and process is None and not in_session:
                        # J18: the warm session's handshake. After this the
                        # ping lease no longer applies: the attempt's lease
                        # is this connection's end-of-file (§6), not a timer.
                        # `live_share` is what the serve compares with what it
                        # attached (D7). No attempt has run yet, so this is
                        # when the user manager's own processes are learned.
                        in_session = True
                        try:
                            infrastructure = learn_infrastructure(account)
                        except InfrastructureUnknown as error:
                            audit('infrastructure_unknown', error=str(error))
                            shutdown('infrastructure_unknown')
                        try:
                            native_catalog = guest_program.verify_catalog(notify=notify)
                        except (OSError, ValueError, TypeError, KeyError):
                            raise Refusal('native_catalog_invalid') from None
                        contracts = {
                            'secret_revocation': SECRET_REVOCATION_CONTRACT,
                            'journal_export': JOURNAL_SCHEMA,
                            'host_vault_proxy': HOST_VAULT_PROXY_CONTRACT,
                            'policy_carry': POLICY_CARRY_CONTRACT,
                            'pty': PTY_CONTRACT,
                            'isolate': ISOLATE_CONTRACT,
                        }
                        extra = {}
                        if native_catalog is not None:
                            contracts['native_program'] = guest_program.CONTRACT
                            contracts['sampled_exposure'] = guest_exposure.SCHEMA
                            extra['guest_program_catalog_sha256'] = native_catalog['sha256']
                        audit('session_opened', live_share=live_share)
                        send({'event': 'session', 'kernel': os.uname().release, 'live_share': live_share,
                              'guest_contracts': contracts, **extra})
                    elif op == 'reset' and process is None and in_session:
                        globals()['launch_toml'] = None
                        end_attempt()
                        reset_attempt(account)
                        staged_secrets.clear()
                        protected_values.clear()
                        revoked_secrets.clear()
                        native_intent = native_entry = active_secrets = None
                        attempt_started = False
                        uploaded = files = output_bytes = 0
                        send({'event': 'reset'})
                    elif op == 'secret' and process is None and in_session and not attempt_started:
                        # J18 §6 transport: the value crosses the vsock once
                        # and lands in tmpfs for this attempt only (never the
                        # guest disk); a vaulted launch profile's sources
                        # name these paths, and the attempt's end removes
                        # them. A refused id is the attempt's error (the
                        # serve cancels it), never a controller crash.
                        secret_id, data = request.get('id'), request.get('data')
                        try:
                            if (type(secret_id) is not str or type(data) is not str
                                    or secret_id in staged_secrets
                                    or (native_intent is not None and secret_id != native_intent['selected_credential_id'])):
                                raise ValueError('ill-typed secret frame')
                            decoded = base64.b64decode(data, validate=True)
                            path = stage_secret(secret_id, decoded, account=account, secrets=active_secrets)
                            staged_secrets[secret_id] = staged_secret_identity(secret_id, active_secrets)
                            if native_intent is not None:
                                protected_values.append(decoded)
                            del decoded
                        except (ValueError, OSError) as error:
                            send({'event': 'error', 'message': 'secret_refused:' + type(error).__name__})
                            continue
                        send({'event': 'secret', 'id': secret_id, 'path': str(path)})
                    elif op == 'revoke_secrets' and in_session and process is not None:
                        ids = request.get('ids')
                        if managed is not None and (managed.context is None or
                                managed.context['release_completed_ns'] is None):
                            managed.refuse('cancelled')
                        revoke_secrets(ids, staged_secrets, revoked_secrets, active_secrets)
                        send({'event': 'secrets_revoked', 'ids': ids})
                    elif op == 'stdin' and in_session and process is not None and pty_master is not None:
                        raw = request.get('data')
                        if type(raw) is not str:
                            shutdown('invalid_stdin')
                        try:
                            payload = base64.b64decode(raw, validate=True)
                        except ValueError:
                            shutdown('invalid_stdin')
                        offset = 0
                        while offset < len(payload):
                            try:
                                written = os.write(pty_master, payload[offset:])
                                if written <= 0:
                                    break
                                offset += written
                            except BlockingIOError:
                                time.sleep(0.002)
                            except OSError:
                                break
                    elif op == 'resize' and in_session and process is not None and pty_master is not None:
                        rows, cols = request.get('rows'), request.get('cols')
                        if (type(rows) is not int or type(cols) is not int
                                or not 1 <= rows <= 1000 or not 1 <= cols <= 1000):
                            shutdown('invalid_resize')
                        try:
                            fcntl.ioctl(pty_master, termios.TIOCSWINSZ,
                                        struct.pack('HHHH', rows, cols, 0, 0))
                        except OSError:
                            pass
                    elif op == 'cancel2' and in_session:
                        # The attempt lease's end-of-file reached the host's
                        # ukai-vm, which passes the cancellation on. The
                        # session and the VM stay up; no timer was involved.
                        end_attempt()
                        reset_attempt(account)
                        staged_secrets.clear()
                        protected_values.clear()
                        revoked_secrets.clear()
                        native_intent = native_entry = active_secrets = None
                        attempt_started = False
                        discard_attempt()
                        audit('attempt_cancelled')
                        send({'event': 'cancelled'})
                    elif op == 'cancel':
                        shutdown('cancelled')
                    else:
                        shutdown('invalid_operation')
                except Refusal as refusal:
                    shutdown(refusal.reason)
        if managed is not None:
            managed.progress()
        if process is not None and process.poll() is not None and stream_count == 0:
            stop = None
            if in_session:
                # The tree goes before anything is read back, and the staged
                # values with it: nothing the attempt left runs on, and no
                # value outlives the attempt that `done` reports. The stop's
                # report travels with `done`: the host checks the guest
                # jail's own tree verdict against it.
                stop = end_attempt(normal=True)
            context = managed.context if managed is not None else None
            prepared = managed.prepared if managed is not None else None
            if prepared is not None and hashlib.sha256(prepared).hexdigest() != context['prepared_receipt_sha256']:
                shutdown('managed_prepared_changed')
            sample = (retain_sampled_exposure(exposure_monitor, run_request, guest_boot_id, native_entry, context)
                      if context is not None else None)
            # end_attempt(normal=True) has already verified tree stop and
            # removed credentials. Share one deadline across all exported
            # frames and Done; leave live/legacy sends and queued Cancel2's
            # existing drain/reset handshake unchanged.
            finished_send = export_sender(conn) if in_session else send
            try:
                binding = export_outputs(finished_send, in_session, run_request, guest_boot_id,
                                         Path(account.pw_dir) / '.local/share/ukai', native_entry, sample, prepared)
                finished_send({'event': 'done', 'exit_code': process.returncode,
                               **({'binding': binding, 'stop': stop} if in_session else {})})
            except Refusal as refusal:
                shutdown(refusal.reason)
            audit('done', exit_code=process.returncode)
            if not in_session:
                # No new run and no reboot/resume. Host tears down this VM.
                while clock() - last_ping <= LEASE:
                    notify()
                    time.sleep(.1)
                shutdown('completed')
            # J18: the warm session carries on — the next attempt stages its
            # own workspace, and the VM stays up until the host asks it to
            # stop.
            discard_attempt()


if __name__ == '__main__':
    try:
        main()
    except BaseException as error:
        # The traceback reaches the console (and so the host's evidence)
        # before the poweroff audit names the class: a warm-session crash
        # on a real guest is otherwise undiagnosable.
        import traceback
        with open('/dev/hvc0', 'w') as console:
            console.write('UKAI_VM_CONTROLLER_TRACEBACK\n')
            traceback.print_exc(file=console)
        poweroff('controller_error:' + type(error).__name__)
