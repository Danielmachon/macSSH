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
#include <stdio.h>

#include "util/log.h"

#define CONFIG_FILES_MAX	4
#define CONFIG_LINE_MAX		8192
#define CONFIG_SIZE_MAX		(1024 * 1024)
/* Most words on a line, with the keyword. */
#define CONFIG_ARGS_MAX		64
#define CONFIG_ERR_MAX		256
/* How deep Include may go, as with OpenSSH. */
#define CONFIG_DEPTH_MAX	16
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
#define CONFIG_MAX_DOTS_DEFAULT	1
/* A number, a yes or no, or a choice that no line has given yet. */
#define CONFIG_UNSET		(-1)

enum config_strict {
	CONFIG_STRICT_ASK,		/* about a new host key */
	CONFIG_STRICT_YES,		/* refuse a new host key */
	CONFIG_STRICT_ACCEPT_NEW,	/* add a new host key */
};

/* LogLevel, with OpenSSH's levels, which -G names. */
enum config_log {
	CONFIG_LOG_QUIET,
	CONFIG_LOG_FATAL,
	CONFIG_LOG_ERROR,
	CONFIG_LOG_INFO,
	CONFIG_LOG_VERBOSE,
	CONFIG_LOG_DEBUG1,
	CONFIG_LOG_DEBUG2,
	CONFIG_LOG_DEBUG3,
};

/* CanonicalizeHostname. */
enum config_canonical {
	CONFIG_CANONICAL_NO,
	CONFIG_CANONICAL_YES,		/* but not for a ProxyCommand */
	CONFIG_CANONICAL_ALWAYS,
};

/* RequestTTY. */
enum config_tty {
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
	/* As config_target() was given them. */
	const char *host, *home, *login;
	bool user_given;
	/* The command line's command, for Match; NULL for none. Not copied. */
	const char *command;
	/* HostName, which from the second reading on is the host itself. */
	char *host_name;
	/*
	 * What canonical_name() found it by, to connect to: with its last
	 * dot it is no other host's in a search list. NULL for host_name.
	 */
	char *lookup_name;
	bool second, second_wanted;	/* is read again, or is to be */
	char *tag;			/* for Match tagged */
	unsigned int port;		/* 0 until set */
	char *user;
	bool user_from_option;		/* -o, not a file: it is checked */
	char *proxy_command;		/* NULL for "none" or until set */
	bool proxy_command_set;
	/* Numbers, yes or no (1, 0) and choices: CONFIG_UNSET until set. */
	int connect_timeout;		/* seconds; unset or 0 for none */
	struct config_files user_known_hosts, global_known_hosts;
	int strict;			/* an enum config_strict */
	int hash_known_hosts;
	int log_level;			/* an enum config_log */
	struct config_list identities;	/* IdentityFile */
	struct config_list send_env;	/* SendEnv patterns */
	/* IdentityAgent: a socket, CONFIG_AGENT_FROM_ENV, NULL for none. */
	char *identity_agent;
	bool identity_agent_set;
	int request_tty;		/* an enum config_tty */
	int alive_interval;		/* seconds, 0 for none */
	int alive_count_max;
	int update_host_keys;
	char *ignore_unknown;		/* IgnoreUnknown's patterns */
	char *remote_command;		/* NULL for none */
	int batch_mode;			/* never ask anything */
	int canonicalize_hostname;	/* an enum config_canonical */
	int canonicalize_max_dots, canonicalize_fallback_local;
	struct config_list canonical_domains;
	/* CanonicalizePermittedCNAMEs: "sources:targets", or none. */
	struct config_list permitted_cnames;
	/*
	 * What tools such as scp turn off, which macSSH does not do yet:
	 * 0, as the only value taken but for ClearAllForwardings.
	 */
	int clear_forwardings, compression, control_master, forward_agent;
	int forward_x11, permit_local_command;
	/* What is wrong, and where, after -EINVAL. */
	char err[CONFIG_ERR_MAX];
};

void config_init(struct config *c);
void config_free(struct config *c);

/* Say in @c->err what is wrong with a value: -EINVAL. */
int config_error(struct config *c, const char *fmt, ...)
	__attribute__((format(printf, 2, 3)));

/* What log.c shows at LogLevel @level, an enum config_log. */
enum log_level config_log_level(int level);

/* The name of keyword @i, in the order they are kept; NULL past them. */
const char *config_keyword(size_t i);

/*
 * Say whose configuration it is to be, before any of it is taken: the
 * @host and @user (NULL if none) the command line gives, our @home
 * directory and @login name. They are not copied, and must stay. @user
 * is taken over any User. -EINVAL if @host or @user has characters a
 * shell treats apart, before they go into ProxyCommand.
 */
int config_target(struct config *c, const char *host, const char *user,
		  const char *home, const char *login);

/* The tag of -P, unless there is one: any text, even none. */
int config_tag(struct config *c, const char *tag);

/* One option, as given to -o. Host lines are not taken here. */
int config_option(struct config *c, const char *opt);

/*
 * Take the @len bytes of @text, named @file in messages. An Include in it
 * takes relative names from the current directory.
 */
int config_parse(struct config *c, const char *text, size_t len,
		 const char *file);

/*
 * Read @path. A missing file is no error unless @required. The file must
 * be ours or root's and writable by no one else, since it can name a
 * command to run; so must those it includes. These are taken from the
 * directory of @path if their names are relative.
 */
int config_read(struct config *c, const char *path, bool required);

/*
 * Once all files are read: *@again if they must be read a second time,
 * for CanonicalizeHostname or a Match final. The host then has its name
 * for good, which Host and Match lines now see; the first value of each
 * keyword still counts. This may ask the DNS.
 */
int config_again(struct config *c, bool *again);

/*
 * Fill in what was not set: HostName is the host given, Port 22, User
 * the login name, the known_hosts files OpenSSH reads,
 * StrictHostKeyChecking ask, IdentityFile CONFIG_DEFAULT_IDENTITY,
 * IdentityAgent from the environment, RequestTTY auto, no
 * ServerAliveInterval, UpdateHostKeys yes unless UserKnownHostsFile
 * names other files than the user's known_hosts, as OpenSSH decides. A
 * command of none is NULL. Expand the tokens, the ${VARIABLE}s and the
 * leading ~/ where OpenSSH does.
 */
int config_finish(struct config *c);

/*
 * Print @c, once finished, to @f as OpenSSH's ssh -G prints its
 * configuration: a line for each keyword, lowercase, with its value, in
 * OpenSSH's order. The fixed algorithms are given as macSSH uses them.
 * -EIO if @f fails.
 */
int config_dump(const struct config *c, FILE *f);

#endif
