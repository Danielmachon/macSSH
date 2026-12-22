#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Run a CI step as the user ci. If it fails, the end of its output goes
# into an error annotation as well as the log, so that it can be read
# where the full log cannot.
#
# usage: run.sh TITLE COMMAND [ARG...]

set -u

# The lines of output an annotation keeps.
TAIL_LINES=80

title=$1
shift
log=$(mktemp)
chmod 644 "$log"
runuser -u ci -- env HOME=/home/ci USER=ci LOGNAME=ci "$@" >"$log" 2>&1
status=$?
cat "$log"
if [ "$status" -ne 0 ]; then
	msg=$(tail -n "$TAIL_LINES" "$log" |
	      sed 's/%/%25/g; s/\r/%0D/g' | awk '{ printf "%s%%0A", $0 }')
	echo "::error title=$title::$msg"
fi
rm -f "$log"
exit "$status"
