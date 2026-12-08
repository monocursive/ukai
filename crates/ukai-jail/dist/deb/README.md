# Debian / Ubuntu `.deb` Packaging

Builds a local `.deb` package targeting Ubuntu 24.04/26.04 LTS and Debian
(`amd64` and `arm64`).

## Contents

- `/usr/bin/ukai` — primary binary
- `/usr/bin/ukai-jail` — compatibility symlink pointing to `ukai`
- `/usr/libexec/ukai/bwrap` — optional bundled `bubblewrap >= 0.11.1` (when `--bwrap` is passed)
- `/etc/apparmor.d/ukai-bwrap` — scoped AppArmor profile enabling unprivileged `userns` exclusively for `/usr/libexec/ukai/bwrap` (reloaded on install via `postinst`)
- `/usr/share/doc/ukai/copyright` — project MIT license + verified third-party notices

## Build locally on Linux

```sh
cargo +1.98.1 build --release --locked -p ukai
bash crates/ukai-jail/dist/deb/build_deb.sh \
  --binary target/release/ukai \
  --version 0.1.2-1 \
  --arch amd64 \
  --out /tmp/ukai-deb
```

To bundle a statically built or reference `bubblewrap >= 0.11.1` binary so stock
Ubuntu 24.04 hosts work immediately on `apt install`:

```sh
bash crates/ukai-jail/dist/deb/build_deb.sh \
  --binary target/release/ukai \
  --bwrap /path/to/bwrap-0.11.1 \
  --version 0.1.2-1 \
  --arch amd64 \
  --out /tmp/ukai-deb
```

Inspect and verify the built package:

```sh
dpkg-deb --info /tmp/ukai-deb/ukai_0.1.2-1_amd64.deb
dpkg-deb --contents /tmp/ukai-deb/ukai_0.1.2-1_amd64.deb
```
