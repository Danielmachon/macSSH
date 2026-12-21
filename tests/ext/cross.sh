#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Build macssh for another architecture and run its tests there under
# QEMU's user mode: the self-tests, every unit test and every interop
# test, against the servers openssh.sh and dropbear.sh build for this
# machine. OpenSSL is fetched, checked against its pinned SHA-256 and
# its release key kept next to this script, and built for the target.
#
# usage: cross.sh DIR TRIPLET, from the top of the tree, where TRIPLET
# is one of
#	arm-linux-gnueabihf	32-bit ARM
#	aarch64-linux-gnu	arm64
#	s390x-linux-gnu		64-bit big-endian
#
# It needs the target's compiler and C library, as Debian's
# gcc-TRIPLET and libc6-dev-ARCH-cross install them under /usr/TRIPLET,
# and qemu-user. CROSS_CC, CROSS_AR, CROSS_ROOT and QEMU say where they
# are when they are elsewhere.
#
# No binfmt handler is needed: every program runs under QEMU through
# its dynamic loader with --library-path, not -L, so that paths such
# as / are the host's own, and the programs the tests start are
# replaced by scripts that do the same.

set -eu

VER=3.5.10
SHA256=809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03
URL=https://github.com/openssl/openssl/releases/download/openssl-$VER

dir=$1
triplet=$2
case $triplet in
arm-linux-gnueabihf)
	target=linux-armv4 qemu=qemu-arm loader=ld-linux-armhf.so.3 ;;
aarch64-linux-gnu)
	target=linux-aarch64 qemu=qemu-aarch64 loader=ld-linux-aarch64.so.1 ;;
s390x-linux-gnu)
	target=linux64-s390x qemu=qemu-s390x loader=ld64.so.1 ;;
*)
	echo "cross.sh: no such target: $triplet" >&2
	exit 1 ;;
esac
cc=${CROSS_CC:-$triplet-gcc}
ar=${CROSS_AR:-$triplet-ar}
root=${CROSS_ROOT:-/usr/$triplet}
qemu=${QEMU:-$qemu}
ld=$root/lib/$loader
lib=$root/lib

top=$(pwd)
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$dir"
dir=$(cd "$dir" && pwd)
tar=openssl-$VER.tar.gz
ssl=$dir/openssl-$VER-$triplet
out=build-$triplet

cd "$dir"
if [ ! -f "$ssl/libcrypto.a" ]; then
	[ -f "$tar" ] || curl -fsSL -o "$tar.part" "$URL/$tar"
	[ -f "$tar" ] || mv "$tar.part" "$tar"
	[ -f "$tar.asc" ] || curl -fsSL -o "$tar.asc" "$URL/$tar.asc"
	echo "$SHA256  $tar" | sha256sum -c --quiet -
	rm -rf openssl-key.gpg gnupg
	mkdir -m 700 gnupg
	gpg --batch --quiet --homedir gnupg --dearmor \
		-o openssl-key.gpg "$here/openssl-release-key.asc"
	rm -rf gnupg
	gpgv --quiet --keyring ./openssl-key.gpg "$tar.asc" "$tar"

	rm -rf "$ssl" "openssl-$VER"
	tar xzf "$tar"
	mv "openssl-$VER" "$ssl"
	cd "$ssl"
	./Configure "$target" CC="$cc" AR="$ar" RANLIB="$ar s" no-shared \
		no-tests no-docs no-apps \
		>../openssl-$triplet-configure.log 2>&1 ||
		{ tail -20 ../openssl-$triplet-configure.log; exit 1; }
	make -j"$(nproc)" build_libs >../openssl-$triplet-make.log 2>&1 ||
		{ tail -20 ../openssl-$triplet-make.log; exit 1; }
fi

# The big-endian C library cannot read this machine's locales.
loc=
if [ "$target" = linux64-s390x ]; then
	loc=$dir/locale-be
	[ -d "$loc/C.UTF-8" ] || { mkdir -p "$loc" &&
		localedef --big-endian -c -i C -f UTF-8 "$loc/C.UTF-8"; }
fi

cd "$top"
tests=$(ls tests/unit/test_*.c | sed "s|tests/unit/\(.*\)\.c|$out/tests/\1|")
interops=$(ls tests/interop/interop_*.c |
	   sed "s|tests/interop/\(.*\)\.c|$out/interop/\1|")
rm -f "$out/macssh" "$out/tests/macssh-peer"
make -j"$(nproc)" O="$out" CC="$cc" AR="$ar" CPPFLAGS="-I$ssl/include" \
	LDFLAGS="-L$ssl" all "$out/tests/macssh-peer" $tests $interops \
	>"$dir/build-$triplet.log" 2>&1 ||
	{ tail -20 "$dir/build-$triplet.log"; exit 1; }
for prog in "$out/macssh" "$out/tests/macssh-peer"; do
	mv "$prog" "$prog.bin"
	{
		echo '#!/bin/sh'
		[ -z "$loc" ] || echo "export LOCPATH='$loc'"
		echo "exec '$qemu' '$ld' --library-path '$lib' \\"
		echo '	"$0.bin" "$@"'
	} >"$prog"
	chmod +x "$prog"
done

[ -z "$loc" ] || export LOCPATH="$loc"
fail=0
if "$out/macssh" --selftest >"$dir/selftest-$triplet.log" 2>&1; then
	printf '  %-7s %s\n' PASS "$out/macssh --selftest"
else
	printf '  %-7s %s\n' FAIL "$out/macssh --selftest"
	fail=1
fi
for t in $tests $interops; do
	set -- "$t"
	case $t in */interop/*) set -- "$t" "$dir" ;; esac
	if "$qemu" "$ld" --library-path "$lib" "$@"; then
		printf '  %-7s %s\n' PASS "$t"
	else
		printf '  %-7s %s\n' FAIL "$t"
		fail=1
	fi
done
exit $fail
