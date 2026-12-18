// SPDX-License-Identifier: GPL-3.0-or-later

#include <getopt.h>
#include <stdio.h>
#include <stdlib.h>

static void print_usage(FILE *f)
{
	fprintf(f, "usage: macssh [-h] [-V]\n");
}

int main(int argc, char **argv)
{
	static const struct option opts[] = {
		{ "help", no_argument, NULL, 'h' },
		{ "version", no_argument, NULL, 'V' },
		{ 0 }
	};
	int c;

	while ((c = getopt_long(argc, argv, "hV", opts, NULL)) != -1) {
		switch (c) {
		case 'h':
			print_usage(stdout);
			return EXIT_SUCCESS;
		case 'V':
			printf("macssh %s\n", MACSSH_VERSION);
			return EXIT_SUCCESS;
		default:
			print_usage(stderr);
			return EXIT_FAILURE;
		}
	}

	print_usage(stderr);

	return EXIT_FAILURE;
}
