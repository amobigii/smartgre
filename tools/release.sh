#!/usr/bin/env bash
# Build the static x86_64 daemon, refresh dist/ and dist/SHA256SUMS.  Run this before every commit that
# changes src/, sgre or systemd/ so that `curl | bash` installs get matching, verified files.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
RUSTFLAGS='-C target-feature=+crt-static' cargo build --release --target x86_64-unknown-linux-gnu --quiet
install -m 755 target/x86_64-unknown-linux-gnu/release/smartgre dist/smartgre-linux-amd64
# checksums of everything the standalone installer downloads
sha256sum dist/smartgre-linux-amd64 sgre systemd/smartgre@.service systemd/smartgre-fw.service systemd/smartgre-rate.service > dist/SHA256SUMS
echo "dist/ updated:"; cat dist/SHA256SUMS
