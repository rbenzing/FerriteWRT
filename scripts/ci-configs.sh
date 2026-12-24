#!/usr/bin/env bash
# ci-configs.sh <openwrt-dir> [--inventory]: called by CI on a GitHub runner (it installs
# packages with apt). Expands the OpenWrt config of every board in boards/ with
# build/build-image.sh --config-only and verifies that every setting took effect, so a new
# board is covered without editing a workflow. All boards run; the script fails at the end
# if any did.
#
# Leaves per board, for the steps that follow:
#   build/out/<board>.kernel-source       the kernel the tree builds (build-image.sh)
#   build/out/resolved-<board>.diffconfig the expanded config as a diffconfig
#   build/out/components-<board>.json     with --inventory: what the image contains, for
#                                         scripts/cve-check.mjs (needs node)
set -euo pipefail

openwrt_dir=${1:?usage: ci-configs.sh <openwrt-dir> [--inventory]}
inventory=0
[ "${2:-}" != --inventory ] || inventory=1
cd "$(dirname "${BASH_SOURCE[0]}")/.."

# What make defconfig needs.
sudo apt-get update -qq
sudo apt-get install -y -qq --no-install-recommends \
  build-essential bzip2 file gawk gettext libncurses-dev libssl-dev python3 \
  python3-setuptools rsync unzip wget zlib1g-dev

failed=""
for f in boards/*.toml; do
  b=$(basename "$f" .toml)
  echo "::group::$b"
  if build/build-image.sh --board "$b" --openwrt-dir "$openwrt_dir" --config-only --jobs 2; then
    cp build/out/resolved.diffconfig "build/out/resolved-$b.diffconfig" 2>/dev/null || true
    # The tree holds one .config at a time: read this board's before the next one replaces it.
    if [ "$inventory" -eq 1 ]; then
      node scripts/cve-check.mjs inventory \
        --packageinfo "$openwrt_dir/tmp/.packageinfo" --config "$openwrt_dir/.config" \
        --kernel-source "build/out/$b.kernel-source" \
        --musl-makefile "$openwrt_dir/toolchain/musl/common.mk" \
        --out "build/out/components-$b.json" \
        || failed="$failed $b"
    fi
  else
    failed="$failed $b"
  fi
  echo "::endgroup::"
done
[ -z "$failed" ] || { echo "::error::config check failed for:$failed"; exit 1; }
