#!/usr/bin/env bash
# Builds termoak-zt-worker (ZeroTier isolated per-network child worker, linked
# statically against libzt 1.8.10) in Docker (Ubuntu 22.04, glibc 2.35) for
# linux/amd64 or linux/arm64.
#
# Usage: netd/zt-worker/build.sh [amd64|arm64] [VERSION]
set -euo pipefail

arch="${1:-amd64}"
ver="${2:-dev}"
root="$(cd "$(dirname "$0")/../.." && pwd)"
src="$root/target/libzt-src"
build="$root/target/libzt-build-$arch"
out="$root/target/netd/$arch/termoak-zt-worker"

LIBZT_TAG="1.8.10"
LIBZT_COMMIT="a6f6886a8c8c07249f9e5d0cae431848727fe845"

if [[ ! -d "$src/.git" ]]; then
  mkdir -p "$(dirname "$src")"
  git clone --depth 1 --branch "$LIBZT_TAG" --recurse-submodules --shallow-submodules \
    https://github.com/zerotier/libzt.git "$src"
fi
actual="$(git -C "$src" rev-parse HEAD)"
if [[ "$actual" != "$LIBZT_COMMIT" ]]; then
  echo "error: $src is at $actual, expected $LIBZT_COMMIT ($LIBZT_TAG)" >&2
  exit 1
fi

docker build --platform linux/amd64 -q -t termoak-zt-builder - < "$root/netd/zt-worker/Dockerfile.builder" >/dev/null

mkdir -p "$build" "$(dirname "$out")"

case "$arch" in
  amd64)
    cxx="g++"
    cc="gcc"
    cmake_extra=""
    ;;
  arm64)
    cxx="aarch64-linux-gnu-g++"
    cc="aarch64-linux-gnu-gcc"
    cmake_extra="-DCMAKE_SYSTEM_NAME=Linux -DCMAKE_SYSTEM_PROCESSOR=aarch64 -DCMAKE_C_COMPILER=aarch64-linux-gnu-gcc -DCMAKE_CXX_COMPILER=aarch64-linux-gnu-g++ -DCMAKE_CXX_FLAGS=-march=armv8-a+crypto"
    ;;
  *)
    echo "error: unsupported arch: $arch (use amd64 or arm64)" >&2
    exit 1
    ;;
esac

docker run --rm --platform linux/amd64 --user "$(id -u):$(id -g)" \
  -v "$src:/libzt:ro" \
  -v "$build:/build" \
  -v "$root/netd/zt-worker:/worker:ro" \
  -v "$(dirname "$out"):/out" \
  -w /build termoak-zt-builder \
  bash -euo pipefail -c "
    if [[ ! -f /build/lib/libzt.a ]]; then
      cmake /libzt -DCMAKE_BUILD_TYPE=Release \
        -DALLOW_INSTALL_TARGET=OFF \
        -DBUILD_STATIC_LIB=ON \
        -DBUILD_SHARED_LIB=OFF \
        -DBUILD_HOST_SELFTEST=OFF \
        -DZTS_DISABLE_CENTRAL_API=ON \
        $cmake_extra
      cmake --build . --target zt-static -j 2
    fi
    $cxx -std=c++17 -O2 -Wall -Wextra -pthread \
      -DTERMOAK_ZT_WORKER_VERSION='\"$ver\"' \
      -I/libzt/include \
      /worker/main.cpp \
      /build/lib/libzt.a \
      -static-libstdc++ -static-libgcc -lpthread -ldl -lm \
      -o /out/termoak-zt-worker
    strip /out/termoak-zt-worker 2>/dev/null || aarch64-linux-gnu-strip /out/termoak-zt-worker 2>/dev/null || true
  "

ls -lh "$out"
