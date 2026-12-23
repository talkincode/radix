#!/usr/bin/env sh
set -eu

if ! command -v mdbook >/dev/null 2>&1; then
  echo "error: mdbook is not installed (cargo install mdbook)" >&2
  exit 1
fi

mdbook build
echo "Built mdBook site at ./book/index.html"
