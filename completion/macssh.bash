# SPDX-License-Identifier: GPL-3.0-or-later
#
# bash completion for macssh: the hosts that "macssh --hosts" lists.
# Source it from ~/.bashrc, or install it as macssh in a directory of
# bash-completion, such as ~/.local/share/bash-completion/completions.

_macssh() {
	# ssh's options that take a value, alone or after others.
	local letters=BbcDEeFIiJLlmOoPpQRSWw
	local value="^-[^-$letters]*[$letters]\$"
	local line=${COMP_LINE:0:COMP_POINT} user= host i last
	local -a words

	# By blanks: COMP_WORDS has user@host as three words.
	read -ra words <<<"$line"
	[[ $line == *[[:blank:]] ]] && words+=("")
	last=$((${#words[@]} - 1))

	for ((i = 1; i < last; i++)); do
		if [[ ${words[i]} =~ $value ]]; then
			((++i))
		elif [[ ${words[i]} != -* ]]; then
			return
		fi
	done

	# The value of an option: only a file's name can be completed.
	if ((i > last)); then
		[[ ${words[last - 1]} == *[EFi] ]] && compopt -o default
		return
	fi

	# An option, whose value $2 may be: bash breaks words at = and @.
	[[ ${words[last]} == -* ]] && return

	[[ $2 == *@* ]] && user=${2%@*}@

	while IFS= read -r host; do
		[[ $user$host == "$2"* ]] && COMPREPLY+=("$user$host")
	done < <(command macssh --hosts 2>/dev/null)
}

complete -F _macssh macssh
