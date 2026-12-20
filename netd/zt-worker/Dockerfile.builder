# Build environment for termoak-zt-worker (libzt 1.8.10 static binary helper
# spawned per ZeroTier network by termoak-netd for full per-network process
# isolation). Ubuntu 22.04 (glibc 2.35), matching termoak-builder so the
# resulting binaries run on Ubuntu 22.04+ and Debian 12+.
FROM ubuntu:22.04

ARG DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      build-essential ca-certificates cmake git \
      gcc-aarch64-linux-gnu g++-aarch64-linux-gnu libc6-dev-arm64-cross \
 && rm -rf /var/lib/apt/lists/*
