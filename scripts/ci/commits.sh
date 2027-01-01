#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Check the commits of BASE..HEAD as a review does: no trailers, short
# subjects, a test with any change to the code, checkpatch with nothing to
# say, the style scripts on what the range changes, and make check passing
# at every commit.
#
# usage: commits.sh BASE HEAD CHECKPATCH

set -u

# The longest subject taken, about 70 as a rule.
SUBJECT_MAX=75

# The time make check has at one commit, and what it then has to end by
# itself, in seconds.
CHECK_LIMIT=600
KILL_AFTER=10

# From where the branch left macssh-next, not from where macssh-next is
# now: what it got since is not the branch's.
base=$(git merge-base "$1" "$2") || exit 1
head=$2
checkpatch=$3
fail=0

echo "== commits $base..$head"
git log --oneline "$base..$head"

echo "== trailers"
if git log --format=%B "$base..$head" |
   grep -iE '^(signed-off-by|co-authored-by|reviewed-by|acked-by|tested-by):'; then
	echo "commits carry trailers: none are taken"
	fail=1
fi

echo "== subjects"
git log --no-merges --format=%s "$base..$head" |
	awk -v max="$SUBJECT_MAX" 'length($0) > max {
		print "subject over " max " characters: " $0; bad = 1 }
		END { exit bad }' || fail=1

echo "== tests"
# A feature comes with a test that proves it works: code without one is
# not taken. Whether the test proves enough is the review's to judge.
if ! git diff --quiet "$base" "$head" -- src include &&
   git diff --quiet --diff-filter=AMR "$base" "$head" -- tests; then
	echo "the range changes src/ or include/ and no test under tests/"
	fail=1
fi

echo "== checkpatch"
make -s checkpatch CHECKPATCH="$checkpatch" \
	CHECKPATCH_RANGE="$base..$head" || fail=1

echo "== style"
files=$(git diff --name-only --diff-filter=AM "$base" "$head" -- '*.c' '*.h')
code=$(printf '%s\n' "$files" | grep -E '^(src|include)/' || true)
if [ -n "$files" ]; then
	# shellcheck disable=SC2086
	python3 -I scripts/style.py $files || fail=1
fi
if [ -n "$code" ]; then
	# shellcheck disable=SC2086
	python3 -I scripts/final_return.py $code || fail=1
	# shellcheck disable=SC2086
	python3 -I scripts/cols.py $code || fail=1
	# shellcheck disable=SC2086
	python3 -I scripts/magic.py --since "$base" $code || fail=1
fi

echo "== make check at every commit"
log=$(mktemp)
for c in $(git rev-list --reverse "$base..$head"); do
	git checkout -q "$c"
	if timeout -k "$KILL_AFTER" "$CHECK_LIMIT" \
	   make -j"$(nproc)" check >"$log" 2>&1; then
		echo "ok   $(git log -1 --format='%h %s' "$c")"
		# For run.sh, which refuses tests that skip themselves.
		grep -aF 'not tested' "$log" | sort -u
	else
		echo "FAIL $(git log -1 --format='%h %s' "$c")"
		tail -n 40 "$log"
		fail=1
	fi
done
rm -f "$log"
git checkout -q "$head"

exit "$fail"
