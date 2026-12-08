#!/usr/bin/env bash
# Build a local Debian/Ubuntu .deb package for Ukai.
# Installs /usr/bin/ukai, /usr/bin/ukai-jail -> ukai, optional /usr/libexec/ukai/bwrap,
# /etc/apparmor.d/ukai-bwrap, and verified third-party notices.
set -euo pipefail

usage() {
    cat <<'EOF'
Usage: build_deb.sh --binary PATH --version VERSION --arch amd64|arm64 --out DIR [--bwrap PATH]

Options:
  --binary PATH     Compiled ukai binary (required)
  --version VERSION Debian package version, e.g. 0.1.2-1 (required)
  --arch ARCH       Debian architecture: amd64 or arm64 (required)
  --out DIR         Output directory for ukai_<version>_<arch>.deb (required)
  --bwrap PATH      Optional bubblewrap >= 0.11.1 binary bundled at /usr/libexec/ukai/bwrap
EOF
}

binary=''
version=''
arch=''
out=''
bwrap=''

while [ "$#" -gt 0 ]; do
    case "$1" in
        --binary) binary=$2; shift 2 ;;
        --version) version=$2; shift 2 ;;
        --arch) arch=$2; shift 2 ;;
        --out) out=$2; shift 2 ;;
        --bwrap) bwrap=$2; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *) echo "Unknown argument: $1" >&2; usage >&2; exit 2 ;;
    esac
done

[ -n "$binary" ] && [ -n "$version" ] && [ -n "$arch" ] && [ -n "$out" ] || {
    usage >&2
    exit 2
}
[ -f "$binary" ] || { echo "Binary not found: $binary" >&2; exit 1; }
case "$arch" in
    amd64|arm64) ;;
    *) echo "Unsupported Debian architecture: $arch (expected amd64 or arm64)" >&2; exit 2 ;;
esac
case "$version" in
    *[!0-9A-Za-z.+~:-]*|'') echo "Invalid Debian version: $version" >&2; exit 2 ;;
esac
if [ -n "$bwrap" ] && [ ! -f "$bwrap" ]; then
    echo "bwrap binary not found: $bwrap" >&2
    exit 1
fi

command -v dpkg-deb >/dev/null 2>&1 || { echo "dpkg-deb is required to build .deb packages" >&2; exit 1; }
command -v python3 >/dev/null 2>&1 || { echo "python3 is required to verify third-party notices" >&2; exit 1; }

script_dir=$(cd -- "$(dirname -- "$0")" && pwd -P)
dist_dir=$(cd -- "$script_dir/.." && pwd -P)
repo_root=$(cd -- "$dist_dir/../../.." && pwd -P)

# Verify third-party attribution bundle is fresh before packaging.
python3 "$dist_dir/notices.py" check >/dev/null

work=$(mktemp -d "${TMPDIR:-/tmp}/ukai-deb.XXXXXX")
trap 'rm -rf -- "$work"' EXIT HUP INT TERM

pkg="$work/pkg"
mkdir -p \
    "$pkg/DEBIAN" \
    "$pkg/usr/bin" \
    "$pkg/etc/apparmor.d" \
    "$pkg/usr/share/doc/ukai"

install -m 0755 "$binary" "$pkg/usr/bin/ukai"
ln -s ukai "$pkg/usr/bin/ukai-jail"

recommends="systemd"
if [ -n "$bwrap" ]; then
    mkdir -p "$pkg/usr/libexec/ukai"
    install -m 0755 "$bwrap" "$pkg/usr/libexec/ukai/bwrap"
else
    recommends="bubblewrap (>= 0.11.1), systemd"
fi

install -m 0644 "$script_dir/ukai-bwrap.apparmor" "$pkg/etc/apparmor.d/ukai-bwrap"
{
    cat "$repo_root/LICENSE"
    printf '\n\n'
    cat "$dist_dir/THIRD_PARTY_NOTICES.txt"
} > "$pkg/usr/share/doc/ukai/copyright"
chmod 0644 "$pkg/usr/share/doc/ukai/copyright"

printf '/etc/apparmor.d/ukai-bwrap\n' > "$pkg/DEBIAN/conffiles"

installed_size=$(du -sk "$pkg" | awk '{print $1}')

cat > "$pkg/DEBIAN/control" <<EOF
Package: ukai
Version: $version
Section: utils
Priority: optional
Architecture: $arch
Installed-Size: $installed_size
Depends: libc6 (>= 2.39)
Recommends: $recommends
Maintainer: Ukai Maintainers <maintainers@ukai.sh>
Homepage: https://ukai.sh
Description: Zero-secret-exposure sandbox for coding agents and CLI tools
 Ukai runs coding agents and untrusted developer commands under explicit
 filesystem, network-proxy, and resource boundaries while keeping long-lived
 API credentials in a host-side vault that the child never sees.
 .
 Installs /usr/bin/ukai, compatibility symlink /usr/bin/ukai-jail, and an
 Ubuntu 24.04/26.04 AppArmor profile for /usr/libexec/ukai/bwrap.
EOF

cat > "$pkg/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
if [ "$1" = "configure" ] && [ -f /etc/apparmor.d/ukai-bwrap ]; then
    if command -v apparmor_parser >/dev/null 2>&1 && [ -d /sys/kernel/security/apparmor ]; then
        apparmor_parser -r -T -W /etc/apparmor.d/ukai-bwrap || true
    fi
fi
EOF
chmod 0755 "$pkg/DEBIAN/postinst"

cat > "$pkg/DEBIAN/postrm" <<'EOF'
#!/bin/sh
set -e
if [ "$1" = "purge" ]; then
    if command -v apparmor_parser >/dev/null 2>&1 && [ -d /sys/kernel/security/apparmor ]; then
        apparmor_parser -R /etc/apparmor.d/ukai-bwrap 2>/dev/null || true
    fi
fi
EOF
chmod 0755 "$pkg/DEBIAN/postrm"

mkdir -p "$out"
deb_path="$out/ukai_${version}_${arch}.deb"
dpkg-deb --root-owner-group --build "$pkg" "$deb_path" >/dev/null
printf 'Built %s\n' "$deb_path"
