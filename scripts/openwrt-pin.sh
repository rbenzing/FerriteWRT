#!/usr/bin/env bash
# openwrt-pin.sh: which OpenWrt source tree FerriteWRT builds from.
#
# The tree is pinned as the git submodule "openwrt" (.gitmodules): the pinned commit is the
# submodule pointer, and Dependabot proposes moving it along the branch named there
# (.github/dependabot.yml). Nothing needs the submodule checked out: build/build-image.sh
# clones the tree somewhere else and only asks this script which commit to use.
# See docs/BUILD.md, "The pinned OpenWrt tree".
#
#   scripts/openwrt-pin.sh             the pinned commit of this checkout (what is staged)
#   scripts/openwrt-pin.sh --at REV    the pinned commit recorded in commit REV of this repository
#   scripts/openwrt-pin.sh --url       where the tree is cloned from
#   scripts/openwrt-pin.sh --kernel DIR TARGET/SUBTARGET [COMMIT]
#                                      the kernel version (for example 6.18.60) that the OpenWrt
#                                      git checkout in DIR builds for that target at COMMIT
#                                      (default: its HEAD)
set -euo pipefail

REPO_ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)

die() { printf 'openwrt-pin.sh: %s\n' "$*" >&2; exit 1; }
usage() { printf 'usage:\n' >&2; sed -n '10,16p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//' >&2; exit 2; }

# git on a checkout the current user may not own (the build container, a bind mount).
git_in() { local dir=$1; shift; git -c safe.directory="$dir" -C "$dir" "$@"; }

# Value of KEY of the "openwrt" submodule in .gitmodules.
gitmodules() {
  git config -f "$REPO_ROOT/.gitmodules" --get "submodule.openwrt.$1" 2>/dev/null \
    || die ".gitmodules has no submodule.openwrt.$1"
}

# Prints the commit of a "<mode> [<type>] <object> ..." line when the entry is a submodule pointer.
pointer() { # <line of ls-files --stage or ls-tree>
  local fields
  read -r -a fields <<< "$1"
  [ "${fields[0]:-}" = 160000 ] || return 1
  if [ "${fields[1]:-}" = commit ]; then echo "${fields[2]:-}"; else echo "${fields[1]:-}"; fi
}

pinned_commit() { # [REV]
  local path line where
  path=$(gitmodules path)
  if [ $# -eq 0 ]; then
    where="this checkout"
    line=$(git_in "$REPO_ROOT" ls-files --stage -- "$path" 2>/dev/null) || line=""
  else
    where="commit $1"
    line=$(git_in "$REPO_ROOT" ls-tree "$1" -- "$path" 2>/dev/null) || line=""
  fi
  pointer "$line" || die "no pinned OpenWrt commit at $path in $where (is $REPO_ROOT a git checkout?)"
}

# First value a sed program prints for file PATH of COMMIT in the git checkout DIR; nothing when
# the file is not there. The file is read whole first, so no pipe can cut a result short.
first_match() { # DIR COMMIT PATH SED-PROGRAM
  local text found
  text=$(git_in "$1" show "$2:$3" 2>/dev/null) || return 0
  found=$(sed -n "$4" <<< "$text")
  echo "${found%%$'\n'*}"
}

kernel_version() { # DIR TARGET/SUBTARGET [COMMIT]
  local dir=$1 target=${2%%/*} subtarget=${2#*/} commit=${3:-HEAD} ver="" sub f
  [[ $2 == */* ]] && [ -n "$target" ] && [ -n "$subtarget" ] || die "--kernel wants TARGET/SUBTARGET, got '$2'"
  # A subtarget may choose another kernel than its target; it is asked first.
  for f in "target/linux/$target/$subtarget/target.mk" "target/linux/$target/Makefile"; do
    ver=$(first_match "$dir" "$commit" "$f" \
      's/^KERNEL_PATCHVER[[:space:]]*:\{0,1\}=[[:space:]]*\([0-9][0-9]*\.[0-9][0-9]*\)[[:space:]]*$/\1/p')
    [ -z "$ver" ] || break
  done
  [ -n "$ver" ] || die "no KERNEL_PATCHVER for $target/$subtarget at $commit in $dir (not an OpenWrt checkout, or an unknown target)"
  for f in "target/linux/generic/kernel-$ver" "include/kernel-$ver"; do
    sub=$(first_match "$dir" "$commit" "$f" \
      "s/^LINUX_VERSION-${ver//./\\.}[[:space:]]*=[[:space:]]*\\.\\([0-9][0-9]*\\)[[:space:]]*\$/\\1/p")
    if [ -n "$sub" ]; then echo "$ver.$sub"; return 0; fi
  done
  die "no LINUX_VERSION-$ver at $commit in $dir"
}

case ${1:-} in
  "")       [ $# -eq 0 ] || usage; pinned_commit ;;
  --at)     [ $# -eq 2 ] || usage; pinned_commit "$2" ;;
  --url)    [ $# -eq 1 ] || usage; gitmodules url ;;
  --kernel) [ $# -eq 3 ] || [ $# -eq 4 ] || usage; shift; kernel_version "$@" ;;
  *)        usage ;;
esac
