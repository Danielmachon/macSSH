# macSSH

A small, strictly post-quantum SSH client in C.

macSSH connects only when the connection is protected by post-quantum
key exchange (mlkem768x25519-sha256) and the server proves its
identity with a post-quantum host key (ssh-mldsa44-ed25519). Servers
that cannot do both are refused, with a message saying what they lack.
In practice that means OpenSSH 10.6 or newer with an ML-DSA host key.

macSSH 0.1 is the first release. Its supported features are below.

## Supported features

### Protocol and cryptography

- Key exchange: mlkem768x25519-sha256 (RFC 10042), and nothing else.
- Host keys and login keys: ssh-mldsa44-ed25519
  (draft-ietf-sshm-composite-sigs), and nothing else.
- Ciphers: aes256-gcm@openssh.com and chacha20-poly1305@openssh.com,
  both authenticated encryption, so no separate MAC; no compression.
- Strict key exchange, required, against the Terrapin attack
  (CVE-2023-48795): kex-strict-c-v00@openssh.com and kex-strict-c.
- Extension negotiation (RFC 8308): ext-info-c and server-sig-algs.
- Rekeying both ways: macSSH starts one after 1 GiB or 2^31 packets
  in either direction, and takes one from the server at any time.
- After the first key exchange, messages the client does not know are
  answered with UNIMPLEMENTED, as RFC 4253 asks; during it, strict key
  exchange makes them fatal. The server's DISCONNECT reason is shown.
- The cryptography is OpenSSL 3.5's, behind macSSH's own interface.
  Known-answer and pairwise self-tests run at every start, and macSSH
  refuses to run if one fails; `macssh --selftest` shows them.

### Host keys

- `~/.ssh/known_hosts`, shared with OpenSSH: plain and hashed names,
  `[host]:port`, patterns with `*`, `?` and `!`, `@revoked` lines, and
  the system-wide files in `/etc/ssh`.
- A new host is asked about on the terminal: answer yes, or paste the
  fingerprint you got by other means. StrictHostKeyChecking `ask`,
  `yes` or `accept-new`; HashKnownHosts for hashed names.
- A changed key is always refused, naming both fingerprints and the
  line to remove; a revoked one, naming its @revoked line. A host
  known only by older key types is never taken without asking, since
  it may be an attack.
- Host key rotation (hostkeys-00@openssh.com): after login, keys the
  server proves it holds are added, and ML-DSA keys it no longer lists
  are removed (UpdateHostKeys, on by default).
- `--probe` connects, checks the host key and prints its known_hosts
  line, asking and writing nothing.

### Login

- Public key only, with ssh-mldsa44-ed25519 keys: from ssh-agent
  first, then from unencrypted OpenSSH key files (`IdentityFile`).
  A key with a passphrase is used through ssh-agent (`ssh-add`).
- The server's banner is shown, with control characters escaped. In
  a UTF-8 locale its UTF-8 text is shown as it is, but for characters
  that could reorder or break the line.

### Sessions

- A remote command, or an interactive shell on a pseudo-terminal with
  the local terminal's modes and size, which follows resizes.
  `-t`, `-tt`, `-T` and RequestTTY as in OpenSSH.
- stdin, stdout and stderr are passed through, with EOF; the exit
  status is the remote command's, and a signal that ended it is named.
- SendEnv, for example git's GIT_PROTOCOL.
- `-W host:port`, or `-W path` for a Unix socket: stdin and stdout go
  there from the server, with no session.
- An OpenSSH server is told to open no more sessions on the connection
  than ours.
- Keepalives: ServerAliveInterval and ServerAliveCountMax
  (keepalive@openssh.com).
- git over macSSH: clone, fetch and push, protocol version 2 (see Use).

### Connections and configuration

- TCP to each address of a host in turn, IPv4 and IPv6, with
  ConnectTimeout; or a ProxyCommand.
- Jump hosts, with `-J` or ProxyJump: each connection runs inside the
  one before and is checked and protected on its own (see Use).
- A configuration file in `ssh_config` syntax, with Host blocks; see
  Use for its keywords. Keywords that would choose algorithms, and
  StrictHostKeyChecking `no`, are refused.
- One line on stderr for each connection says what protected it.
  Refusals say what the server offers instead, and what that means,
  such as an OpenSSH release too old for ML-KEM.
- Exit status 1 for a server refused by policy, 255 for other errors.

### Not in 0.1

Classical algorithms of any kind (curve25519, Ed25519, ECDSA, RSA,
sntrup761); password and keyboard-interactive login; port, agent and
X11 forwarding; escape sequences (`~.`); connection sharing; sftp and
scp; OpenSSH certificates; compression; rekeying after a time; `-G`;
`ssh://` addresses; reading key files with a passphrase.
Most of these are planned after 0.1, each within the post-quantum
rule.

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
builds OpenSSH 10.6p2 and Dropbear 2026.95 from their signed sources
under `tests/ext/build` and runs macSSH against their servers. `make
ct` checks under valgrind that no secret decides a branch or a memory
access in macSSH's own code. `make cross TRIPLET=arm-linux-gnueabihf`
(or `aarch64-linux-gnu`, or `s390x-linux-gnu` for a big-endian host)
builds macSSH and OpenSSL for that architecture and runs every test
there under QEMU. See `doc/design.md` for the design and the rules for
contributions.

## Use

    macssh [-qtTv] [-F file] [-J jump] [-l user] [-o option] [-p port]
           [--probe] [user@]host [command]
    macssh [-qvT] [-F file] [-J jump] [-l user] [-o option] [-p port]
           -W host:port [user@]host

As with `ssh`: a command is run, or a shell on a pseudo-terminal;
stdin, stdout, stderr and the exit status are the command's. git works
over it with `GIT_SSH_COMMAND=macssh` and `GIT_SSH_VARIANT=ssh` (or
`git config ssh.variant ssh`), so that git passes ports and protocol
version 2 as it does to OpenSSH: macssh has no `-G` for git to probe
with yet.

To reach a host through others, name them in order:

    macssh -J me@first,second:2222 host

`me@first,second^2222,host`, as Dropbear has it, says the same without
an option, for tools that pass on only the host.

Each connection runs inside the one before. Each is checked and
protected on its own, so every jump host needs its ML-DSA host key too,
and sees only the encrypted bytes of what goes through it.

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
ProxyCommand, ProxyJump, ConnectTimeout, UserKnownHostsFile,
GlobalKnownHostsFile, StrictHostKeyChecking (ask, yes, accept-new),
HashKnownHosts, UpdateHostKeys, LogLevel, IdentityFile, IdentityAgent,
SendEnv, RequestTTY, ServerAliveInterval and ServerAliveCountMax.
Keywords that choose algorithms are refused.

The exit status is the remote command's; otherwise 1 when a server is
refused before login, by what it offers or by its host key, and 255
for other errors. `doc/macssh.1` has the details: `man doc/macssh.1`.

## Licence

GPL-3.0-or-later; see `COPYING`.
