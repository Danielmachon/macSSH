#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Fetch, check and build Dropbear's server for the interop tests, under
# DIR, and make the host keys they use. Nothing is installed. The
# tarball must have the pinned SHA-256 and a good signature by the
# release key kept next to this script. Run again, it only does what
# is missing.
#
# usage: dropbear.sh DIR

set -eu

VER=2026.95
SHA256=931b8ed5e8f5493951af656bf0e52164e7cc49a073f8942fabb580472680ad36
URL=https://matt.ucc.asn.au/dropbear/releases

here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$1"
cd "$1"
tar=dropbear-$VER.tar.bz2
src=dropbear-$VER

fetch() {
	if [ ! -f "$1" ]; then
		curl -fsSL -o "$1.part" "$URL/$1"
		mv "$1.part" "$1"
	fi
}

if [ ! -x "$src/dropbear" ] || [ ! -x "$src/dropbearkey" ]; then
	fetch "$tar"
	fetch "$tar.asc"
	echo "$SHA256  $tar" | sha256sum -c --quiet -
	rm -rf dropbear-key.gpg gnupg
	mkdir -m 700 gnupg
	gpg --batch --quiet --homedir gnupg --dearmor \
		-o dropbear-key.gpg "$here/dropbear-release-key.asc"
	rm -rf gnupg
	gpgv --quiet --keyring ./dropbear-key.gpg "$tar.asc" "$tar"

	rm -rf "$src"
	tar xjf "$tar"
	cd "$src"
	# No syslog: it logs to stderr. No login records: it runs as us.
	./configure --disable-zlib --disable-pam --disable-syslog \
		--disable-lastlog --disable-utmp --disable-utmpx \
		--disable-wtmp --disable-wtmpx \
		>../dropbear-configure.log 2>&1 ||
		{ tail -20 ../dropbear-configure.log; exit 1; }
	make -j"$(nproc)" PROGRAMS="dropbear dropbearkey" \
		>../dropbear-make.log 2>&1 ||
		{ tail -20 ../dropbear-make.log; exit 1; }
	cd ..
fi

# ECDSA P-384 is what dropbearkey makes given no type, and given -t ecdsa
# without a size.
mkdir -p keys
for k in dropbear_ed25519:ed25519 dropbear_ecdsa:ecdsa; do
	[ -f "keys/${k%%:*}" ] ||
		"$src/dropbearkey" -t "${k#*:}" -f "keys/${k%%:*}" \
			>/dev/null 2>&1 ||
		{ echo "dropbearkey -t ${k#*:} failed" >&2; exit 1; }
done
