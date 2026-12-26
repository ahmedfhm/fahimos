#!/bin/sh
# Build the release binary inside Debian 11 (glibc 2.31) so it runs on older servers too.
# Usage: sh packaging/build-release.sh   → dist/release/fahimos-linux-<arch>, SHA256SUMS, NOTICES.zip
set -eu
cd "$(dirname "$0")/.."
ARCH=$(uname -m); [ "$ARCH" = aarch64 ] && ARCH=arm64
OUT="$PWD/dist/release"; mkdir -p "$OUT"
docker run --rm -v "$PWD:/src:ro" -v "$OUT:/out" python:3.12-slim-bullseye sh -euc "
  apt-get update -qq >/dev/null && apt-get install -y -qq binutils >/dev/null
  cp -r /src /build && cd /build && rm -rf build dist .venv
  pip install -q . pyinstaller packaging
  sh packaging/build-linux.sh >/dev/null
  python packaging/notices.py /out/NOTICES.zip
  cp dist/fahimos /out/fahimos-linux-$ARCH
  chown $(id -u):$(id -g) /out/*
"
cp install.sh "$OUT/"
cd "$OUT" && sha256sum fahimos-linux-* install.sh NOTICES.zip > SHA256SUMS && cat SHA256SUMS
