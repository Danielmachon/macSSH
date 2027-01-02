# Changelog

## 0.1.1 (January 2027)

Corrections to 0.1, without new features.

Sessions:

- `^C` and the other terminal signals reach a remote command with `-t`
- A transfer of more than 1 GiB no longer ends at the key renewal
- Many changes of the window's size no longer end the session
- macssh runs under `nohup`, also with a ProxyCommand
- The last output and the exit status are kept if the connection ends
  right after the command
- The exit status is 255 if the output cannot be written, as on a full
  disk

Connections:

- The reason a server gives for ending the connection is shown
- An error of the network is no longer taken for a refusal
- After the login, a server that is dead but for stray bytes is given
  up, if ServerAliveInterval is set
- A ProxyCommand that starts macssh again and again is stopped
- A server with unusual characters in its version comment is accepted

known_hosts:

- A key revoked for a host is refused on every port
- An empty value in the configuration is an error, also in a Host block
  for another host. An empty UserKnownHostsFile or GlobalKnownHostsFile
  hid the known keys, so with `StrictHostKeyChecking accept-new` a changed
  key was taken as new
- Lines of up to 1 MiB are read; a longer one is an error
- A line for the host whose key cannot be read is no longer ignored:
  macssh asks, or refuses the host if the line is `@revoked`
- Updating a host's keys never loses the old ones, and leaves a file that
  is a symbolic link alone

## 0.1 (December 2026)

The first release: remote commands, shells and git, with post-quantum
key exchange and host keys only.
