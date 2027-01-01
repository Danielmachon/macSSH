#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Run a CI step as the user ci. If it fails, the end of its output goes
# into an error annotation as well as the log, so that it can be read
# where the full log cannot.
#
# A test that cannot run on a machine says so in a line with "not tested"
# and passes. Here that is an error, unless skips.txt allows it.
#
# The command is ended after RUN_LIMIT, if that is set, such as 25m.
#
# usage: run.sh TITLE COMMAND [ARG...]

set -u

# The lines of output an annotation keeps.
TAIL_LINES=80

# The seconds a command has to end by itself after its time is up.
KILL_AFTER=10

# What timeout exits with then.
TIMED_OUT=124

SKIPS=$(dirname "$0")/skips.txt

# Print the lines of the log $1 about tests that did not run and that
# skips.txt does not allow for the step $2.
skipped()
{
	grep -aF 'not tested' "$1" | sort -u | while IFS= read -r line; do
		allowed=
		while IFS='|' read -r step text; do
			case $step in
			''|'#'*) continue ;;
			esac
			case $2 in
			"$step"*) ;;
			*) continue ;;
			esac
			case $line in
			*"$text"*) allowed=1 ;;
			esac
		done <"$SKIPS"
		[ -n "$allowed" ] || printf '%s\n' "$line"
	done
}

# Put stdin into an error annotation with the title $1.
annotate()
{
	msg=$(sed 's/%/%25/g; s/\r/%0D/g' | awk '{ printf "%s%%0A", $0 }')
	printf '::error title=%s::%s\n' "$1" "$msg"
}

# A line without a text would allow every skip of its step.
bad=$(grep -vE '^(#.*)?$' "$SKIPS" | grep -vE '^[^|]+\|.*[^[:space:]]')
if [ -n "$bad" ]; then
	printf '%s\n' "$bad" | annotate "skips.txt: a line is not STEP|TEXT"
	exit 1
fi

title=$1
shift
log=$(mktemp)
chmod 644 "$log"
runuser -u ci -- env HOME=/home/ci USER=ci LOGNAME=ci \
	timeout -k "$KILL_AFTER" "${RUN_LIMIT:-0}" "$@" >"$log" 2>&1
status=$?
if [ -n "${RUN_LIMIT:-}" ] && [ "$status" -eq "$TIMED_OUT" ]; then
	echo "run.sh: ended after $RUN_LIMIT" >>"$log"
fi
cat "$log"
if [ "$status" -ne 0 ]; then
	tail -n "$TAIL_LINES" "$log" | annotate "$title"
else
	skips=$(skipped "$log" "$title")
	if [ -n "$skips" ]; then
		printf '%s\n' "$skips" | annotate "$title: tests that did not run"
		status=1
	fi
fi
rm -f "$log"
exit "$status"
