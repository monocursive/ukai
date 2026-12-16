#!/usr/bin/env python3
"""Optional per-login recovery. No system daemon, privilege escalation or PID signals."""
import argparse
import os
from pathlib import Path
import plistlib
import subprocess as sp
import sys

LABEL = 'com.monocursive.ouroboros.ukai-recovery'
DOMAIN = f'gui/{os.getuid()}'
DEFAULT = Path.home() / 'Library/Developer/Ukai/Ukai.app'


def specification(app, label=LABEL):
    exe = app.resolve(strict=True) / 'Contents/MacOS/ukai'
    sp.run(['/usr/bin/codesign', '--verify', '--strict', app], check=True)
    if not exe.is_file() or exe.is_symlink() or not os.access(exe, os.X_OK):
        raise SystemExit('Missing signed Ukai executable')
    return {'Label': label, 'ProgramArguments': [str(exe), 'recover', '--json'],
            'RunAtLoad': True, 'StartInterval': 30, 'ProcessType': 'Background',
            'WorkingDirectory': str(Path.home())}


def ctl(*args, check=True):
    return sp.run(['/bin/launchctl', *args], check=check, capture_output=True,
                  text=True, timeout=15)


def install(path, job):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with path.open('xb') as f:
        os.fchmod(f.fileno(), 0o600)
        plistlib.dump(job, f)
    try:
        ctl('bootstrap', DOMAIN, str(path))
    except Exception:
        path.unlink()
        raise


def remove(path, job):
    if path.is_symlink() or path.stat().st_uid != os.getuid() or plistlib.loads(path.read_bytes()) != job:
        raise SystemExit('LaunchAgent has changed. Check its path and contents.')
    service = f'{DOMAIN}/{job["Label"]}'
    if ctl('print', service, check=False).returncode == 0:
        ctl('bootout', DOMAIN, str(path))
    path.unlink()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['install', 'status', 'uninstall'])
    parser.add_argument('--app', type=Path, default=DEFAULT)
    args = parser.parse_args()
    path = Path.home() / 'Library/LaunchAgents' / (LABEL + '.plist')
    if sys.platform != 'darwin' or os.getuid() == 0:
        raise SystemExit('Run as your macOS login user')
    if args.action == 'status':
        print('loaded' if not ctl('print', f'{DOMAIN}/{LABEL}', check=False).returncode
              else 'installed but inactive' if path.exists() else 'not installed')
    elif args.action == 'install':
        install(path, specification(args.app))
        print(f'Enabled recovery every 30 seconds in this login account using {path}')
    else:
        remove(path, specification(args.app))
        print('Removed recovery agent')


if __name__ == '__main__':
    main()
