# macSSH

A small, strictly post-quantum SSH client in C.

macSSH connects only when the connection is protected by post-quantum
key exchange (mlkem768x25519-sha256) and the server proves its
identity with a post-quantum host key (ssh-mldsa44-ed25519). Servers
that cannot do both are refused, with a message saying what they lack.
In practice that means OpenSSH 10.6 or newer with an ML-DSA host key.

macSSH 0.1 is the first release. Its supported features are below; the
manual page, `man doc/macssh.1`, has every option and keyword.

## Supported features

### Protocol and cryptography

- Key exchange with mlkem768x25519-sha256 (RFC 10042), and nothing else
- Host keys and login keys of type ssh-mldsa44-ed25519, and no other
- Ciphers aes256-gcm@openssh.com and chacha20-poly1305@openssh.com
- Strict key exchange, required, against the Terrapin attack
- Rekeying, started by either side
- Cryptography from OpenSSL 3.5, self-tested before it connects

### Host keys

- `~/.ssh/known_hosts` and the system-wide files, shared with OpenSSH
- New hosts are asked about; changed and revoked keys are refused
- Host key rotation: a known server's new keys are learnt after login
- `--probe` prints a host's known_hosts line, writing nothing

### Login

- Public keys from ssh-agent
- Public keys from files without a passphrase
- The server's banner, with control characters escaped

### Sessions

- Remote commands, with their exit status
- Interactive shells on a pseudo-terminal
- Variables sent to the server, with SendEnv
- Keepalives, with ServerAliveInterval
- git over macSSH: clone, fetch and push

### Connections and configuration

- TCP to each address of a host in turn, IPv4 and IPv6
- ProxyCommand
- A configuration file in `ssh_config` syntax, with Host, Match and Include
- One for every user of the machine, `/etc/macssh/config`
- Tokens such as %h and %C, and ${VARIABLE}, where OpenSSH has them
- `-G` prints the configuration for a host, as `ssh -G` does
- One line on stderr for each connection says what protected it
- Refusals say what the server offers instead, and what that means

### Not yet

- Password and keyboard-interactive login
- Key files with a passphrase
- OpenSSH certificates
- Port, agent and X11 forwarding
- Jump hosts (`-J`)
- Escape sequences (`~.`)
- Connection sharing
- sftp and scp
- Rekeying after a time
- `ssh://` addresses
- Compression
- Classical algorithms of any kind (curve25519, Ed25519, ECDSA, RSA,
  sntrup761)

Most of these are planned after 0.1, each within the post-quantum rule.

## Servers

Tested on 21 December 2026: Codeberg, Hugging Face, the AUR and GitLab
are reached with full post-quantum protection. GitHub is refused: it
offers mlkem768x25519-sha256 but has no ML-DSA host key. Dropbear
2026.95 is refused for the same reason, and OpenSSH before 10.6 has no
ssh-mldsa44-ed25519 (before 9.9, no ML-KEM either).

## Building

You need a C compiler, make and OpenSSL 3.5 or newer with its headers.

    make
    make check

`make SAN=1 check` runs the tests with AddressSanitizer and UBSan, and
`make fuzz` runs a libFuzzer harness for each parser. `make interop`
builds OpenSSH 10.7p1 and Dropbear 2026.95 from their signed sources
under `tests/ext/build` and runs macSSH against their servers. `make
ct` checks under valgrind that no secret decides a branch or a memory
access in macSSH's own code. `make cross TRIPLET=arm-linux-gnueabihf`
(or `aarch64-linux-gnu`, or `s390x-linux-gnu` for a big-endian host)
builds macSSH and OpenSSL for that architecture and runs every test
there under QEMU. See `doc/design.md` for the design and the rules for
contributions.

## Use

    macssh [options] [user@]host [command]

As with `ssh`: a command is run, or a shell on a pseudo-terminal;
stdin, stdout, stderr and the exit status are the command's. git works
over it with `GIT_SSH_COMMAND=macssh`: git probes it with `macssh -G`,
and then passes ports and protocol version 2 as it does to OpenSSH.

You log in with an `ssh-mldsa44-ed25519` key, made by OpenSSH 10.6's
`ssh-keygen -t mldsa44-ed25519`: from ssh-agent, or from
`~/.ssh/id_mldsa44_ed25519` and other `IdentityFile`s. A key with a
passphrase is used through ssh-agent (`ssh-add`).

Host keys are checked against `~/.ssh/known_hosts`, shared with
OpenSSH. A new host is asked about on the terminal; `--probe` prints a
host's key line without asking or writing anything. Each connection
says on stderr what protected it, in one line (`-q` hides it).

The configuration is `~/.config/macssh/config` and then
`/etc/macssh/config`, or only the file that `-F` names, in `ssh_config`
syntax. Keywords that choose algorithms are refused.

The exit status is the remote command's; otherwise 1 when a server is
refused before login, by what it offers or by its host key, and 255
for other errors. `doc/macssh.1` has the details: `man doc/macssh.1`.

## Licence

GPL-3.0-or-later; see `COPYING`.
