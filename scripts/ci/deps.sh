#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Set up a Debian trixie container for CI: the packages the build and the
# tests need, and a user, ci, to run them as. The tests must not run as
# root, which may read files that are not readable.
#
# usage: deps.sh [ct] [cross TRIPLET]

set -eu

pkgs="build-essential clang libclang-rt-19-dev libssl-dev pkg-config git
      python3 python3-clang-19 curl ca-certificates gnupg gpgv bzip2 perl
      zstd locales"
while [ $# -gt 0 ]; do
	case $1 in
	ct)
		pkgs="$pkgs valgrind libc6-dbg"
		;;
	cross)
		case $2 in
		arm-linux-gnueabihf) arch=armhf ;;
		aarch64-linux-gnu) arch=arm64 ;;
		s390x-linux-gnu) arch=s390x ;;
		*) echo "deps.sh: no such triplet: $2" >&2; exit 1 ;;
		esac
		pkgs="$pkgs qemu-user gcc-$2 libc6-dev-$arch-cross"
		shift
		;;
	*)
		echo "deps.sh: unknown argument: $1" >&2
		exit 1
		;;
	esac
	shift
done

export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
# shellcheck disable=SC2086
apt-get install -y -qq --no-install-recommends $pkgs >/dev/null

id ci >/dev/null 2>&1 || useradd -m -s /bin/bash ci
chown -R ci: "${GITHUB_WORKSPACE:-.}"
