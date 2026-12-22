// SPDX-License-Identifier: GPL-3.0-or-later

#include <errno.h>
#include <stdlib.h>
#include <string.h>

#include "client/hosts.h"
#include "client/knownhosts.h"
#include "util/log.h"
#include "util/mem.h"

#define NAME_CHARS \
	"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-"
/* The array of names has room for this many more each time. */
#define HOSTS_STEP	64

void hosts_add(void *arg, const char *name)
{
	struct hosts *h = arg;

	if (h->err || !*name || *name == '-' || name[strspn(name, NAME_CHARS)])
		return;

	if (h->n == h->cap) {
		size_t cap = h->cap + HOSTS_STEP;
		char **more;

		more = reallocarray(h->name, cap, sizeof(*more));
		if (!more) {
			h->err = -ENOMEM;
			return;
		}

		h->name = more;
		h->cap = cap;
	}

	h->name[h->n] = strdup(name);
	if (h->name[h->n])
		h->n++;
	else
		h->err = -ENOMEM;
}

/* A name of a known_hosts line; of [host]:port, the host. */
static void add_known(void *arg, const char *name, size_t len)
{
	struct hosts *h = arg;
	const char *end;
	char *copy;

	if (len && *name == '[') {
		name++;
		len--;
		end = memchr(name, ']', len);
		len = end ? (size_t)(end - name) : 0;
	}

	copy = strndup(name, len);
	if (!copy) {
		h->err = -ENOMEM;
		return;
	}

	hosts_add(h, copy);
	free(copy);
}

int hosts_add_known(struct hosts *h, const struct config *cfg)
{
	const struct config_files *lists[] = {
		&cfg->user_known_hosts, &cfg->global_known_hosts,
	};
	int err;

	for (size_t i = 0; i < ARRAY_SIZE(lists); i++) {
		for (size_t j = 0; j < lists[i]->n; j++) {
			const char *path = lists[i]->path[j];

			err = kh_each_name(path, add_known, h);
			if (err) {
				log_err("cannot read %s: %s", path,
					strerror(-err));
				return err;
			}
		}
	}

	return h->err;
}

static int compare(const void *a, const void *b)
{
	return strcmp(*(char *const *)a, *(char *const *)b);
}

int hosts_print(struct hosts *h, FILE *f)
{
	if (h->n)
		qsort(h->name, h->n, sizeof(*h->name), compare);

	for (size_t i = 0; i < h->n; i++) {
		if (!i || strcmp(h->name[i], h->name[i - 1]))
			fprintf(f, "%s\n", h->name[i]);
	}

	return fflush(f) || ferror(f) ? -EIO : 0;
}

void hosts_free(struct hosts *h)
{
	for (size_t i = 0; i < h->n; i++)
		free(h->name[i]);

	free(h->name);
	memset(h, 0, sizeof(*h));
}
