#!/usr/bin/env sh
set -eu

VERSION="${1:-}"
if [ -z "$VERSION" ]; then
  echo "Usage: scripts/release.sh X.Y.Z" >&2
  exit 2
fi

WORKSPACE_VER=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -n 1)
if [ "$WORKSPACE_VER" != "$VERSION" ]; then
  echo "error: Cargo.toml version ($WORKSPACE_VER) does not match requested release ($VERSION)" >&2
  exit 1
fi

echo "==> Running workspace tests"
cargo test --workspace --locked

echo "==> Building release binary"
cargo build --release --locked --bin radix-server

if command -v mdbook >/dev/null 2>&1; then
  echo "==> Building mdBook documentation"
  mdbook build
fi

TAG="v$VERSION"
OUT="dist/$TAG"
mkdir -p "$OUT"
BIN="target/release/radix-server"
TARGET="$(rustc -vV | awk '/^host:/ { print $2 }')"
ARCHIVE="$OUT/radix-server-${TAG}-${TARGET}.tar.gz"
tar -C target/release -czf "$ARCHIVE" radix-server
if command -v sha256sum >/dev/null 2>&1; then
  sha256sum "$ARCHIVE" > "$ARCHIVE.sha256"
else
  shasum -a 256 "$ARCHIVE" > "$ARCHIVE.sha256"
fi

echo "==> Verified release artifact: $ARCHIVE"
cat "$ARCHIVE.sha256"
echo "==> Next: git tag -a $TAG -m \"Release $TAG\" && git push origin main $TAG"
