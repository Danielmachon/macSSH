#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Fetch, check and build OpenSSH for the interop tests, under DIR, and
# make the keys they use. Nothing is installed. The tarball must have
# the pinned SHA-256 and a good signature by the release key kept next
# to this script. Run again, it only does what is missing.
#
# usage: openssh.sh DIR

set -eu

VER=10.6p2
SHA256=9ae44872090cf2f06b3cf9ff147e7f16f309671340763ed2f99248398ae29d5b
URL=https://cdn.openbsd.org/pub/OpenBSD/OpenSSH/portable

here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$1"
cd "$1"
tar=openssh-$VER.tar.gz
src=openssh-$VER

fetch() {
	if [ ! -f "$1" ]; then
		curl -fsSL -o "$1.part" "$URL/$1"
		mv "$1.part" "$1"
	fi
}

if [ ! -x "$src/sshd" ] || [ ! -x "$src/ssh" ]; then
	fetch "$tar"
	fetch "$tar.asc"
	echo "$SHA256  $tar" | sha256sum -c --quiet -
	rm -rf release-key.gpg gnupg
	mkdir -m 700 gnupg
	gpg --batch --quiet --homedir gnupg --dearmor \
		-o release-key.gpg "$here/openssh-release-key.asc"
	rm -rf gnupg
	gpgv --quiet --keyring ./release-key.gpg "$tar.asc" "$tar"

	rm -rf "$src"
	tar xzf "$tar"
	cd "$src"
	# A non-root sshd -i needs no privsep user of its own.
	./configure --without-zlib --without-pam --disable-security-key \
		--with-privsep-user="$(id -un)" \
		--with-privsep-path="$PWD/empty" >../configure.log 2>&1 ||
		{ tail -20 ../configure.log; exit 1; }
	make -j"$(nproc)" sshd sshd-session sshd-auth ssh-keygen ssh \
		>../make.log 2>&1 || { tail -20 ../make.log; exit 1; }
	cd ..
fi

# The agent and ssh-add, in the tree configured above.
if [ ! -x "$src/ssh-agent" ] || [ ! -x "$src/ssh-add" ]; then
	make -C "$src" -j"$(nproc)" ssh-agent ssh-add >>make.log 2>&1 ||
		{ tail -20 make.log; exit 1; }
fi

mkdir -p keys
for k in host_mldsa:mldsa44-ed25519 host_ed25519:ed25519 \
	 user_mldsa:mldsa44-ed25519; do
	[ -f "keys/${k%%:*}" ] ||
		"$src/ssh-keygen" -q -t "${k#*:}" -N '' -f "keys/${k%%:*}"
done
