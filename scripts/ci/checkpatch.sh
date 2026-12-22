#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Fetch the kernel's checkpatch.pl, with the files it reads next to it,
# from a pinned tag, and check them against their pinned SHA-256.
#
# usage: checkpatch.sh DIR

set -eu

TAG=v7.4-rc6
URL=https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/plain/scripts

dir=$1
mkdir -p "$dir"
cd "$dir"
while read -r name sha; do
	curl -fsSL -o "$name" "$URL/$name?h=$TAG"
	echo "$sha  $name" | sha256sum -c --quiet -
done <<EOF
checkpatch.pl b319d9f58cd625f093e08aaa79b3cbef9949706bf665b797dc506c3c84f35e58
spelling.txt 90711b711d56f6f509ba5bcf26e166ff2ddb0c0c7d547c15baba2da6a58f2982
const_structs.checkpatch ea064f6916a74763468037494aeb270aae34b7c97617e84d424ca5b8733539b2
EOF
chmod 755 checkpatch.pl
