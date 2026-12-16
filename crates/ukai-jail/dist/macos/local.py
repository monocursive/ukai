#!/usr/bin/env python3
"""Sign a local debug or release build. No installation, upload or notarization."""
import argparse
import datetime
import hashlib
from pathlib import Path
import plistlib
import re
import subprocess
import sys
import tempfile

from native import BUNDLE_ID, ENTITLEMENT, HERE, Refused, execute, protected_host, read_regular, require


def development_claim(profile, identity):
    team, = profile['TeamIdentifier']
    require(re.fullmatch('[A-Z0-9]{10}', team), 'Invalid team identifier')
    require(profile['ExpirationDate'] > datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None),
            'Expired development profile')
    require(profile.get('ProvisionedDevices') and not profile.get('ProvisionsAllDevices'),
            'A Mac development profile is required')
    require(identity in {hashlib.sha1(cert).hexdigest().upper() for cert in profile['DeveloperCertificates']},
            'Signing certificate is absent from the profile')
    entitlements = {ENTITLEMENT: True, 'com.apple.application-identifier': f'{team}.{BUNDLE_ID}',
                    'com.apple.developer.team-identifier': team}
    allowed = profile['Entitlements']
    require(allowed.get(ENTITLEMENT) is True and entitlements.items() <= allowed.items(),
            'Profile must enable Endpoint Security for the explicit Ukai App ID')
    return entitlements


def sign_local(profile, identity, app, *, release=False):
    protected_host()
    require(app.name == 'Ukai.app', 'Choose a new path ending in Ukai.app')
    raw = read_regular(profile)
    info = plistlib.loads(execute(['/usr/bin/security', 'cms', '-D'], input=raw).stdout)
    claim = development_claim(info, identity)
    binary = read_regular(HERE.parents[3] / 'target' / ('release' if release else 'debug') / 'ukai')
    app.mkdir(mode=0o700, exist_ok=False)
    contents = app / 'Contents'
    exe = contents / 'MacOS' / 'ukai'
    exe.parent.mkdir(parents=True)
    exe.write_bytes(binary)
    exe.chmod(0o700)
    (contents / 'Info.plist').write_bytes(plistlib.dumps({
        'CFBundleIdentifier': BUNDLE_ID, 'CFBundleExecutable': exe.name,
        'CFBundleName': 'Ukai Local', 'CFBundlePackageType': 'APPL',
        'CFBundleVersion': '1', 'LSMinimumSystemVersion': '27.0', 'LSBackgroundOnly': True,
    }))
    (contents / 'embedded.provisionprofile').write_bytes(raw)
    with tempfile.TemporaryDirectory() as tmp:
        entitlements = Path(tmp) / 'Ukai.entitlements'
        entitlements.write_bytes(plistlib.dumps(claim))
        execute(['/usr/bin/codesign', '--force', '--sign', identity, '--timestamp=none', '--options', 'runtime',
                 '--entitlements', entitlements, app])
    execute(['/usr/bin/codesign', '--verify', '--strict', app])
    actual = execute(['/usr/bin/codesign', '-d', '--entitlements', '-', '--xml', app]).stdout
    require(plistlib.loads(actual) == claim, 'Signed entitlements differ from the requested set')
    return exe


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--profile', type=Path, required=True)
    parser.add_argument('--identity', required=True, help='Apple Development identity SHA-1 fingerprint')
    parser.add_argument('--out', required=True, type=Path, help='New local Ukai.app in a private directory')
    parser.add_argument('--release', action='store_true', help='Use the locally built release executable')
    args = parser.parse_args()
    try:
        print(sign_local(args.profile, args.identity.upper(), args.out.resolve(), release=args.release))
    except subprocess.CalledProcessError as error:
        sys.exit(error.stderr.decode(errors='replace'))
    except (Refused, KeyError, ValueError, OSError) as error:
        sys.exit(str(error))


if __name__ == '__main__':
    main()
