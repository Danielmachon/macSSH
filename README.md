# macSSH

A small, strictly post-quantum SSH client in C.

macSSH connects only when the connection is protected by post-quantum
key exchange (mlkem768x25519-sha256) and the server proves its
identity with a post-quantum host key (ssh-mldsa44-ed25519). Servers
that cannot do both are refused, with a message saying what they lack.
In practice that means OpenSSH 10.6 or newer with an ML-DSA host key.

macSSH is in early development.

## Building

You need a C compiler, make and OpenSSL 3.5 or newer with its headers.

    make
    make check

`make interop` builds OpenSSH 10.6p2 and Dropbear 2026.95 from their
signed sources under `tests/ext/build` and runs macSSH against their
servers. See `doc/design.md` for the design and the rules for
contributions.

## Use

    macssh [-qtTv] [-F file] [-l user] [-o option] [-p port] [--probe]
           [user@]host [command]

As with `ssh`: a command is run, or a shell on a pseudo-terminal;
stdin, stdout, stderr and the exit status are the command's. git works
over it with `GIT_SSH_COMMAND=macssh` and `GIT_SSH_VARIANT=ssh` (or
`git config ssh.variant ssh`), so that git passes ports and protocol
version 2 as it does to OpenSSH: macssh has no `-G` for git to probe
with yet.

You log in with an `ssh-mldsa44-ed25519` key, made by OpenSSH 10.6's
`ssh-keygen -t mldsa44-ed25519`: from ssh-agent, or from
`~/.ssh/id_mldsa44_ed25519` and other `IdentityFile`s. A key with a
passphrase is used through ssh-agent (`ssh-add`).

Host keys are checked against `~/.ssh/known_hosts`, shared with
OpenSSH. A new host is asked about on the terminal; `--probe` prints a
host's key line without asking or writing anything. Each connection
says on stderr what protected it, in one line (`-q` hides it).

The configuration is `~/.config/macssh/config` (or `-F file`), in
`ssh_config` syntax, with Host blocks. It takes HostName, Port, User,
ProxyCommand, ConnectTimeout, UserKnownHostsFile, GlobalKnownHostsFile,
StrictHostKeyChecking (ask, yes, accept-new), HashKnownHosts,
UpdateHostKeys, LogLevel, IdentityFile, IdentityAgent, SendEnv,
RequestTTY, ServerAliveInterval and ServerAliveCountMax. Keywords that
choose algorithms are refused.

The exit status is the remote command's; otherwise 1 when a server is
refused before login, by what it offers or by its host key, and 255
for other errors. `doc/macssh.1` has the details: `man doc/macssh.1`.

## Licence

GPL-3.0-or-later; see `COPYING`.
