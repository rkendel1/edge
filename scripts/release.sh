#!/usr/bin/env bash
# Build release artifacts: static Linux binaries for x86_64 and aarch64, SHA256SUMS.
#
# Usage: scripts/release.sh [out-dir]       (default: dist/out)
# Needs: rustup targets x86_64/aarch64-unknown-linux-musl, cargo-zigbuild, zig.
#
# Reproducibility: --locked dependencies, SOURCE_DATE_EPOCH from the last commit,
# path prefixes remapped so the build directory does not leak into the binary.
set -euo pipefail
cd "$(dirname "$0")/.."
OUT=${1:-dist/out}
mkdir -p "$OUT"
export SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct)}
export EDGE_GIT_COMMIT=${EDGE_GIT_COMMIT:-$(git rev-parse --short=12 HEAD)}
export RUSTFLAGS="${RUSTFLAGS:-} --remap-path-prefix=$PWD=/build --remap-path-prefix=$HOME/.cargo=/cargo -C target-feature=+crt-static"
VERSION=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)

for spec in x86_64-unknown-linux-musl:x86_64 aarch64-unknown-linux-musl:aarch64; do
  target=${spec%%:*}; arch=${spec##*:}
  cargo zigbuild --locked --release --target "$target"
  cp "${CARGO_TARGET_DIR:-target}/$target/release/edge" "$OUT/edge-$arch-linux"
done
for f in "$OUT"/edge-*-linux; do
  tar -C "$OUT" --sort=name --owner=0 --group=0 --numeric-owner --mtime="@$SOURCE_DATE_EPOCH" \
    -czf "$f.tar.gz" "$(basename "$f")"
done
(cd "$OUT" && sha256sum edge-*-linux edge-*-linux.tar.gz > SHA256SUMS)
echo "edge $VERSION ($EDGE_GIT_COMMIT) artifacts in $OUT:"
cat "$OUT/SHA256SUMS"
