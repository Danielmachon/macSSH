/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef MACSSH_CLIENT_CONFIG_H
#define MACSSH_CLIENT_CONFIG_H

/*
 * The client's configuration: lines of "Keyword value" or
 * "Keyword=value" as in OpenSSH's ssh_config(5), grouped under Host
 * lines whose patterns name the hosts they apply to. -o options take
 * the same form and come first. The first value given for a keyword is
 * the one used. Keywords are a subset of OpenSSH's. Those that would
 * choose algorithms, or turn host key checks off, are refused: macSSH
 * has no such choice.
 *
 * Functions return 0, -EINVAL with config.err set for a mistake in the
 * configuration, or another error.
 */

#include <limits.h>
#include <stdbool.h>
#include <stddef.h>

#include "client/hostspec.h"

#define CONFIG_FILES_MAX	4
#define CONFIG_LINE_MAX		8192
#define CONFIG_SIZE_MAX		(1024 * 1024)
/* Most words on a line, with the keyword. */
#define CONFIG_ARGS_MAX		64
#define CONFIG_ERR_MAX		256
#define CONFIG_DEFAULT_PORT	22
#define CONFIG_PORT_MAX		65535
/* Room for a port number and a NUL. */
#define CONFIG_PORT_SIZE	sizeof("65535")
/* ConnectTimeout is in seconds, and must fit in ms in an int. */
#define CONFIG_TIMEOUT_MAX	(INT_MAX / 1000)
/* Most IdentityFile and SendEnv values, from all lines together. */
#define CONFIG_LIST_MAX		16
/* OpenSSH's file for the one key type macSSH takes. */
#define CONFIG_DEFAULT_IDENTITY	"~/.ssh/id_mldsa44_ed25519"
/* IdentityAgent's value for the agent $SSH_AUTH_SOCK names. */
#define CONFIG_AGENT_FROM_ENV	"SSH_AUTH_SOCK"
#define CONFIG_ALIVE_COUNT_DEFAULT	3

enum config_strict {
	CONFIG_STRICT_UNSET,
	CONFIG_STRICT_ASK,		/* about a new host key */
	CONFIG_STRICT_YES,		/* refuse a new host key */
	CONFIG_STRICT_ACCEPT_NEW,	/* add a new host key */
};

/* RequestTTY. */
enum config_tty {
	CONFIG_TTY_UNSET,
	CONFIG_TTY_AUTO,	/* for a shell on a terminal */
	CONFIG_TTY_YES,
	CONFIG_TTY_NO,
	CONFIG_TTY_FORCE,	/* even without a terminal here */
};

/* Values that add up, over all the lines that give them. */
struct config_list {
	char *item[CONFIG_LIST_MAX];
	size_t n;
};

/* A list of known_hosts files; set with none in it for "none". */
struct config_files {
	char *path[CONFIG_FILES_MAX];
	size_t n;
	bool set;
};

struct config {
	char *host_name;
	unsigned int port;		/* 0 until set */
	char *user;
	bool user_from_option;		/* -o, not a file: it is checked */
	char *proxy_command;		/* NULL for "none" or until set */
	char *proxy_jump;		/* the same; for config_jump() */
	char *proxy_url;		/* the same; for proxyurl_parse() */
	/* One of the three is given: only the first of them counts. */
	bool proxy_set;
	/* "ProxyJump none" is: only the other two can count after it. */
	bool jump_none;
	int connect_timeout;		/* seconds, 0 for none; -1 until set */
	struct config_files user_known_hosts, global_known_hosts;
	enum config_strict strict;
	int hash_known_hosts;		/* 0 or 1; -1 until set */
	int log_level;			/* an enum log_level; -1 until set */
	struct config_list identities;	/* IdentityFile */
	struct config_list send_env;	/* SendEnv patterns */
	/* IdentityAgent: a socket, CONFIG_AGENT_FROM_ENV, NULL for none. */
	char *identity_agent;
	bool identity_agent_set;
	enum config_tty request_tty;
	int alive_interval;		/* seconds, 0 for none; -1 until set */
	int alive_count_max;		/* -1 until set */
	int update_host_keys;		/* 0 or 1; -1 until set */
	/* What is wrong, and where, after -EINVAL. */
	char err[CONFIG_ERR_MAX];
};

void config_init(struct config *c);
void config_free(struct config *c);

/* One option, as given to -o. Host lines are not taken here. */
int config_option(struct config *c, const char *opt);

/*
 * Take the @len bytes of @text, named @file in messages, for the host
 * given as @host.
 */
int config_parse(struct config *c, const char *text, size_t len,
		 const char *file, const char *host);

/*
 * Read @path for @host. A missing file is no error unless @required.
 * The file must be ours or root's and writable by no one else, since
 * it can name a command to run.
 */
int config_read(struct config *c, const char *path, const char *host,
		bool required);

/*
 * Fill in what was not set, with @host and @user (NULL if none) as the
 * command line gave them, our @home directory and @login name: @user
 * is taken over any User, HostName is @host, Port 22, User @login, the
 * known_hosts files OpenSSH reads, StrictHostKeyChecking ask,
 * IdentityFile CONFIG_DEFAULT_IDENTITY, IdentityAgent from the
 * environment, RequestTTY auto, no ServerAliveInterval, UpdateHostKeys
 * yes unless UserKnownHostsFile names other files than the user's
 * known_hosts, as OpenSSH decides. Expand %h and
 * %% in HostName, %h %n %p %r and %% in ProxyCommand, and a leading ~/
 * in file names. @host and @user are refused if they have
 * characters a shell treats apart, before they go into ProxyCommand.
 */
int config_finish(struct config *c, const char *host, const char *user,
		  const char *home, const char *login);

/* Where configurations come from: the same for a host and its jump hosts. */
struct config_source {
	/*
	 * The file -F names, "none" for none; NULL for the user's own, in
	 * $XDG_CONFIG_HOME or else in ~/.config.
	 */
	const char *file;
	const char *home, *login;	/* as config_finish() takes them */
};

/*
 * Read the file of @src for @host into @c, which may hold options from
 * the command line already, and finish it.
 */
int config_load(struct config *c, const struct config_source *src,
		const char *host, const char *user);

/*
 * A jump host on the way to @host, whose finished configuration @c is:
 * the @n'th from the last. The tokens of ProxyJump are expanded in its
 * user and its host each, so that no value of theirs can name another
 * host. @h has no host if there are fewer; to hostspec_free().
 */
int config_jump(struct config *c, const char *host, size_t n,
		struct hostspec *h);

/*
 * How much of a line or an option, from its keyword on, a message may
 * repeat: only that word, as the rest may have a password in it.
 */
int config_keyword_len(const char *s);

/* What is wrong after @err, which a function above returned for @c. */
const char *config_strerror(const struct config *c, int err);

#endif
