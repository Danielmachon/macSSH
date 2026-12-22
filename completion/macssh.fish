# SPDX-License-Identifier: GPL-3.0-or-later
#
# fish completion for macssh: the hosts that "macssh --hosts" lists.
# Install it in ~/.config/fish/completions.

function __macssh_hosts
	set -l user (commandline -ct | string match -r '^.*@')

	for host in (command macssh --hosts 2>/dev/null)
		echo "$user$host"
	end
end

# Whether the cursor's word is a "host", a "file", the value of -E, -F
# or -i, or something "else".
function __macssh_word_is
	# ssh's options that take a value, alone or after others.
	set -l letters BbcDEeFIiJLlmOoPpQRSWw
	set -l kind host

	for word in (commandline -opc)[2..]
		if test $kind != host
			set kind host
		else if string match -qr -- "^-[^-$letters]*[EFi]\$" $word
			set kind file
		else if string match -qr -- "^-[^-$letters]*[$letters]\$" $word
			set kind else
		else if not string match -q -- '-*' $word
			return 1
		end
	end

	# An option with its value, such as -lme@host.
	if test $kind = host; and string match -q -- '-*' (commandline -ct)
		return 1
	end

	test $kind = $argv[1]
end

complete -c macssh -f
complete -c macssh -n '__macssh_word_is file' -F
complete -c macssh -n '__macssh_word_is host' -a '(__macssh_hosts)'
