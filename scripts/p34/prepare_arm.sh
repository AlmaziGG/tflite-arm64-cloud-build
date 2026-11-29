#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
mkdir -p work/p34/build-host work/armgnu103
# Only the frozen build-time tools and the five-record audio decoder are x86.
# Explicit per-program QEMU launchers are confined to build tools. Inference runs directly.
sudo apt-get update -qq
sudo apt-get install -y --no-install-recommends qemu-user
url=https://cdimage.ubuntu.com/ubuntu-base/releases/22.04/release/ubuntu-base-22.04.5-base-amd64.tar.gz
curl -fsSL --retry 3 "$url" -o work/p34/build-host.tar.gz
echo "242cd8898b33ea806ef5f13b1076ed7c76f9f989d18384452f7166692438ff1a  work/p34/build-host.tar.gz" | sha256sum -c -
tar --no-same-owner --exclude='./dev/*' --exclude='dev/*' -xzf work/p34/build-host.tar.gz -C work/p34/build-host
name=gcc-arm-10.3-2021.07-x86_64-aarch64-none-linux-gnu
for base in https://developer.arm.com/-/media/Files/downloads/gnu-a/10.3-2021.07/binrel https://sources.buildroot.net/toolchain-external-arm-aarch64; do
  if curl -fsSL --retry 2 "$base/$name.tar.xz" -o "work/$name.tar.xz"; then break; fi
done
echo "1e33d53dea59c8de823bbdfe0798280bdcd138636c7060da9d77a97ded095a84  work/$name.tar.xz" | sha256sum -c -
tar -xJf "work/$name.tar.xz" --strip-components=1 -C work/armgnu103
python3 scripts/p34/build_inputs.py
