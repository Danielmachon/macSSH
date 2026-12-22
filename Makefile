# SPDX-License-Identifier: GPL-3.0-or-later
#
# make                 build $(O)/macssh
# make check           build and run the unit tests and macssh --selftest
# make SAN=1 check     the same with AddressSanitizer and UBSan, in build-san/
# make fuzz            build the fuzzers with clang and run each for FUZZ_TIME s
# make interop         build OpenSSH and Dropbear under tests/ext/build and
#                      test against them
# make ct              check under valgrind that no secret decides a branch
#                      or a memory access in macSSH's glue
# make cross TRIPLET=t build for another architecture and run every test
#                      there under QEMU (tests/ext/cross.sh)
# make checkpatch      run the kernel's checkpatch.pl on each commit of
#                      CHECKPATCH_RANGE (master..HEAD); any output fails
# make V=1             show the full commands

VERSION := 0.1

SAN	?= 0
WERROR	?= 1
# make ct's build, apart, with the marks of util/ct.h.
CT_MARKS ?= 0
O_SAN	:= $(if $(filter 1,$(SAN)),build-san,build)
O	?= $(if $(filter 1,$(CT_MARKS)),build-ct,$(O_SAN))

FUZZ_CC		?= clang
FUZZ_TIME	?= 60
CHECKPATCH	?= checkpatch.pl
CHECKPATCH_RANGE ?= master..HEAD

# Where make interop builds the servers it tests against.
EXT		:= tests/ext/build

CFLAGS	?= -O2 -g

# Implementations of an ops table need not use every argument.
WARNINGS := -Wall -Wextra -Wshadow -Wstrict-prototypes -Wmissing-prototypes \
	    -Wvla -Wformat=2 -Wundef -Wimplicit-fallthrough -Wpointer-arith \
	    -Wno-unused-parameter

override CPPFLAGS += -Iinclude -DMACSSH_VERSION='"$(VERSION)"'
override CFLAGS += -std=gnu11 $(WARNINGS) -fPIE -fstack-protector-strong \
		   -fstack-clash-protection -MMD -MP
override LDFLAGS += -pie -Wl,-z,relro,-z,now,-z,noexecstack
override LDLIBS += -lcrypto

ifeq ($(WERROR),1)
override CFLAGS += -Werror
endif

ifeq ($(CT_MARKS),1)
override CPPFLAGS += -DMACSSH_CT
endif

ifeq ($(SAN),1)
SANITIZE := -fsanitize=address,undefined -fno-sanitize-recover=all
override CFLAGS += $(SANITIZE) -fno-omit-frame-pointer
override LDFLAGS += $(SANITIZE)
else
override CPPFLAGS += -D_FORTIFY_SOURCE=3
endif

ifeq ($(V),1)
Q :=
quiet = @true
else
Q := @
quiet = @printf '  %-7s %s\n' $(1) $(2)
endif

LIB_SRCS	:= $(wildcard src/util/*.c src/core/*.c src/crypto/*.c \
			      src/transport/*.c)
CLIENT_SRCS	:= $(wildcard src/client/*.c)
# All of the client but main(), for tests and fuzzers.
CLIENT_LIB_SRCS	:= $(filter-out src/client/main.c,$(CLIENT_SRCS))
TEST_SRCS	:= $(wildcard tests/unit/test_*.c)
PEER_SRCS	:= $(wildcard tests/peer/*.c)
TLIB_SRCS	:= $(wildcard tests/lib/*.c)
INTEROP_SRCS	:= $(wildcard tests/interop/interop_*.c)
FUZZ_SRCS	:= $(wildcard tests/fuzz/fuzz_*.c)
CT_SRCS		:= tests/ct/ct_glue.c
HEADERS		:= $(wildcard include/*/*.h src/*/*.h)

LIB_OBJS	:= $(LIB_SRCS:%.c=$(O)/%.o)
CLIENT_OBJS	:= $(CLIENT_SRCS:%.c=$(O)/%.o)
# All of the client but main(), so that tests can link it.
CLIENT_LIB_OBJS	:= $(filter-out $(O)/src/client/main.o,$(CLIENT_OBJS))
TESTS		:= $(TEST_SRCS:tests/unit/%.c=$(O)/tests/%)
FUZZERS		:= $(FUZZ_SRCS:tests/fuzz/%.c=$(O)/fuzz/%)
PEER_OBJS	:= $(PEER_SRCS:%.c=$(O)/%.o)
# Code that tests share.
TLIB_OBJS	:= $(TLIB_SRCS:%.c=$(O)/%.o)
INTEROPS	:= $(INTEROP_SRCS:tests/interop/%.c=$(O)/interop/%)
# The scripted peer, which tests run next to themselves.
PEER		:= $(O)/tests/macssh-peer
# macssh for test_cli, with a file for every user of the machine that the
# test can write: below the directory it runs in.
TEST_CLIENT	:= $(O)/tests/macssh
TEST_CONFIG	:= etc/macssh/config

LIB := $(O)/libmacssh.a
CLIENT_LIB := $(O)/libclient.a

.PHONY: all check fuzz interop ct ct-run cross checkpatch clean
.DELETE_ON_ERROR:
.SECONDARY:

all: $(O)/macssh

$(O)/%.o: %.c
	$(call quiet,CC,$@)
	@mkdir -p $(@D)
	$(Q)$(CC) $(CPPFLAGS) $(CFLAGS) -c -o $@ $<

$(LIB): $(LIB_OBJS)
	$(call quiet,AR,$@)
	@mkdir -p $(@D)
	$(Q)rm -f $@ && $(AR) rcs $@ $^

$(CLIENT_LIB): $(CLIENT_LIB_OBJS)
	$(call quiet,AR,$@)
	@mkdir -p $(@D)
	$(Q)rm -f $@ && $(AR) rcs $@ $^

$(O)/macssh: $(O)/src/client/main.o $(CLIENT_LIB) $(LIB)
	$(call quiet,LD,$@)
	$(Q)$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

$(O)/tests/%: $(O)/tests/unit/%.o $(TLIB_OBJS) $(CLIENT_LIB) $(LIB)
	$(call quiet,LD,$@)
	@mkdir -p $(@D)
	$(Q)$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

$(PEER): $(PEER_OBJS) $(LIB)
	$(call quiet,LD,$@)
	@mkdir -p $(@D)
	$(Q)$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

$(O)/tests/main.o: src/client/main.c
	$(call quiet,CC,$@)
	@mkdir -p $(@D)
	$(Q)$(CC) $(CPPFLAGS) -DSYSTEM_CONFIG='"$(TEST_CONFIG)"' $(CFLAGS) \
		-c -o $@ $<

$(TEST_CLIENT): $(O)/tests/main.o $(CLIENT_LIB) $(LIB)
	$(call quiet,LD,$@)
	$(Q)$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

check: all $(PEER) $(TEST_CLIENT) $(TESTS)
	@fail=0; for t in $(TESTS); do \
		if $$t; then printf '  %-7s %s\n' PASS $$t; \
		else printf '  %-7s %s\n' FAIL $$t; fail=1; fi; \
	done; \
	if $(O)/macssh --selftest >$(O)/selftest.log; then \
		printf '  %-7s %s\n' PASS '$(O)/macssh --selftest'; \
	else cat $(O)/selftest.log; \
		printf '  %-7s %s\n' FAIL '$(O)/macssh --selftest'; fail=1; fi; \
	exit $$fail

# Fuzzers are built from source with their own flags, apart from $(O)'s objects.
FUZZ_FLAGS := -std=gnu11 -g -O1 -Iinclude -DMACSSH_VERSION='"$(VERSION)"' \
	      -fsanitize=fuzzer,address,undefined \
	      -fno-sanitize-recover=all

$(O)/fuzz/%: tests/fuzz/%.c $(LIB_SRCS) $(CLIENT_LIB_SRCS) $(HEADERS)
	$(call quiet,FUZZ,$@)
	@mkdir -p $(@D)
	$(Q)$(FUZZ_CC) $(FUZZ_FLAGS) -o $@ $(filter %.c,$^) $(LDLIBS)

fuzz: $(FUZZERS)
	@for f in $(FUZZERS); do \
		mkdir -p $$f.corpus && \
		$$f -max_total_time=$(FUZZ_TIME) -print_final_stats=1 \
			-artifact_prefix=$$f- $$f.corpus \
			|| exit 1; \
	done

$(O)/interop/%: $(O)/tests/interop/%.o $(TLIB_OBJS) $(CLIENT_LIB) $(LIB)
	$(call quiet,LD,$@)
	@mkdir -p $(@D)
	$(Q)$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

interop: $(INTEROPS) $(PEER) $(O)/macssh
	$(call quiet,EXT,$(EXT))
	$(Q)tests/ext/openssh.sh $(EXT)
	$(Q)tests/ext/dropbear.sh $(EXT)
	@fail=0; for t in $(INTEROPS); do \
		if $$t $(abspath $(EXT)); then printf '  %-7s %s\n' PASS $$t; \
		else printf '  %-7s %s\n' FAIL $$t; fail=1; fi; \
	done; exit $$fail

# The accepted reports, each with its reason, are in ct.supp.
VALGRIND	?= valgrind
CT_BIN		:= $(O)/ct/ct_glue

$(CT_BIN): $(CT_SRCS:%.c=$(O)/%.o) $(CLIENT_LIB) $(LIB)
	$(call quiet,LD,$@)
	@mkdir -p $(@D)
	$(Q)$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

ct:
	$(Q)$(MAKE) --no-print-directory CT_MARKS=1 ct-run

ct-run: $(CT_BIN)
	$(call quiet,EXT,$(EXT))
	$(Q)tests/ext/openssh.sh $(EXT)
	@if $(VALGRIND) -q --error-exitcode=1 --suppressions=tests/ct/ct.supp \
		$(CT_BIN) $(EXT)/keys/user_mldsa; then \
		printf '  %-7s %s\n' PASS $(CT_BIN); \
	else printf '  %-7s %s\n' FAIL $(CT_BIN); exit 1; fi

cross:
	$(call quiet,EXT,$(EXT))
	$(Q)tests/ext/openssh.sh $(EXT)
	$(Q)tests/ext/dropbear.sh $(EXT)
	$(Q)tests/ext/cross.sh $(EXT) $(TRIPLET)

# Kernel-only rules (strscpy is the kernel's; C wants a signal handler's
# flag volatile), wire bytes written as split strings in tests, and
# OpenSSL's own CamelCase names.
CHECKPATCH_IGNORE := FILE_PATH_CHANGES SPDX_LICENSE_TAG PREFER_KERNEL_TYPES \
		     MISSING_SIGN_OFF PREFER_DEFINED_ATTRIBUTE_MACRO STRING_FRAGMENTS \
		     SPLIT_STRING MISSING_SPACE CAMELCASE STRCPY VOLATILE
comma := ,
empty :=
space := $(empty) $(empty)

checkpatch:
	$(Q)fail=0; for c in $$(git rev-list --reverse --no-merges $(CHECKPATCH_RANGE)); do \
		out=$$(git format-patch -1 --stdout $$c -- . ':!doc/rfc' | \
		       $(CHECKPATCH) --no-tree --strict --show-types --quiet \
			--ignore $(subst $(space),$(comma),$(strip $(CHECKPATCH_IGNORE))) -); \
		if [ -n "$$out" ]; then git log -1 --format='%h %s' $$c; \
			printf '%s\n' "$$out"; fail=1; fi; \
	done; exit $$fail

clean:
	$(Q)rm -rf build build-san build-ct

-include $(LIB_OBJS:.o=.d) $(CLIENT_OBJS:.o=.d) $(PEER_OBJS:.o=.d) \
	 $(O)/tests/main.d \
	 $(TLIB_OBJS:.o=.d) $(INTEROP_SRCS:%.c=$(O)/%.d) \
	 $(CT_SRCS:%.c=$(O)/%.d) \
	 $(TEST_SRCS:tests/unit/%.c=$(O)/tests/unit/%.d)
