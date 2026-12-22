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
/* The largest byte IPQoS takes, and what none is. */
#define CONFIG_TOS_MAX		255
#define CONFIG_TOS_NONE		256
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

/* TCPKeepAlive. */
enum config_keepalive {
	CONFIG_KEEPALIVE_OFF,
	CONFIG_KEEPALIVE_TRANSPORT,	/* on the connection to the server */
	CONFIG_KEEPALIVE_ALL,		/* and on those forwarded over it */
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
	char *host_name;
	unsigned int port;		/* 0 until set */
	char *user;
	bool user_from_option;		/* -o, not a file: it is checked */
	char *proxy_command;		/* NULL for "none" or until set */
	bool proxy_command_set;
	/* Numbers, yes or no (1, 0) and choices: CONFIG_UNSET until set. */
	int address_family;		/* AF_INET, AF_INET6 or AF_UNSPEC */
	char *bind_address, *bind_interface;	/* NULL for any */
	int connect_timeout;		/* seconds; unset or 0 for none */
	int connection_attempts;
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
	/* IPQoS: TOS bytes, or CONFIG_TOS_NONE to leave it to the system. */
	int tos_interactive, tos_bulk;
	int tcp_keep_alive;		/* an enum config_keepalive */
	int alive_interval;		/* seconds, 0 for none */
	int alive_count_max;
	int update_host_keys;
	char *ignore_unknown;		/* IgnoreUnknown's patterns */
	char *remote_command;		/* NULL for none */
	int batch_mode;			/* never ask anything */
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

/* What log.c shows at LogLevel @level, an enum config_log. */
enum log_level config_log_level(int level);

/* The name of keyword @i, in the order they are kept; NULL past them. */
const char *config_keyword(size_t i);

/* One option, as given to -o. Host lines are not taken here. */
int config_option(struct config *c, const char *opt);

/*
 * The one value of @keyword, which is no command, from an option of its
 * own, such as -4: @value as it is, whatever is in it.
 */
int config_set(struct config *c, const char *keyword, const char *value);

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
 * known_hosts, as OpenSSH decides. A command of none is NULL. Expand %h
 * and %% in HostName, %h %n %p %r and %% in ProxyCommand and
 * RemoteCommand, and a leading ~/ in file names. @host and @user are
 * refused if they have characters a shell treats apart, before they go
 * into ProxyCommand.
 */
int config_finish(struct config *c, const char *host, const char *user,
		  const char *home, const char *login);

/*
 * Print @c, once finished, to @f as OpenSSH's ssh -G prints its
 * configuration, for the @host the command line gave: a line for each
 * keyword, lowercase, with its value, in OpenSSH's order. The fixed
 * algorithms are given as macSSH uses them. -EIO if @f fails.
 */
int config_dump(const struct config *c, const char *host, FILE *f);

#endif
