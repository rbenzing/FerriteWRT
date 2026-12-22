#!/usr/bin/env bash
# ci-pin-report.sh <openwrt-dir>: called by the CI config job after build-image.sh
# --config-only ran for every board. Says which kernel the pinned OpenWrt tree builds for
# each target and, when the change under test moved the pin, what the kernel was before:
# as a notice annotation and a line in the job summary, both readable without the logs.
#
# Reads build/out/<board>.kernel-source (written by build-image.sh) and the environment:
#   PIN       the pinned commit under test (scripts/openwrt-pin.sh)
#   BASE_SHA  the commit of this repository the change is compared with; empty outside a
#             pull request, and then nothing is compared
# A report must not fail the job: what cannot be found out is reported as "unknown".
set -u

openwrt_dir=${1:?usage: ci-pin-report.sh <openwrt-dir>}
REPO_ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
pin_tool="$REPO_ROOT/scripts/openwrt-pin.sh"
pin=${PIN:-$(bash "$pin_tool" || echo unknown)}

base=""
if [ -n "${BASE_SHA:-}" ]; then
  # The base commit is not in a shallow checkout of the change.
  git -C "$REPO_ROOT" cat-file -e "$BASE_SHA^{commit}" 2>/dev/null \
    || git -C "$REPO_ROOT" fetch --quiet --depth 1 origin "$BASE_SHA" \
    || echo "cannot fetch the base commit $BASE_SHA: nothing to compare with"
  base=$(bash "$pin_tool" --at "$BASE_SHA") || { echo "the base commit has no pin: nothing to compare with"; base=""; }
fi

say() { # <line>: to the log and, in CI, to the job summary
  echo "$1"
  [ -z "${GITHUB_STEP_SUMMARY:-}" ] || echo "- $1" >> "$GITHUB_STEP_SUMMARY"
}

found=0
while read -r target now; do
  [ -n "$target" ] || continue
  found=1
  if [ -n "$base" ] && [ "$base" != "$pin" ]; then
    was=$(bash "$pin_tool" --kernel "$openwrt_dir" "$target" "$base") || was=unknown
    if [ "$was" = "$now" ]; then change="kernel stays $now"; else change="kernel $was -> $now"; fi
    say "$target: $change (OpenWrt ${base:0:10} -> ${pin:0:10})"
    echo "::notice title=OpenWrt pin moved::$target: $change (OpenWrt ${base:0:10} -> ${pin:0:10})"
  else
    say "$target: kernel $now (OpenWrt ${pin:0:10})"
  fi
done < <(sort -u "$REPO_ROOT"/build/out/*.kernel-source 2>/dev/null)
[ "$found" -eq 1 ] || say "no build/out/<board>.kernel-source file: the config check did not get as far as the tree"
exit 0
