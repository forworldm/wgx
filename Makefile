# SPDX-License-Identifier: MIT
# Makefile for wgx

CC      := gcc
TARGET  := wgx
SRCDIR  := src
OBJDIR  := build

SRCS := \
	$(SRCDIR)/main.c        \
	$(SRCDIR)/blake2s.c     \
	$(SRCDIR)/crypto.c      \
	$(SRCDIR)/tai64n.c      \
	$(SRCDIR)/replay.c      \
	$(SRCDIR)/allowedips.c  \
	$(SRCDIR)/ip_gso.c      \
	$(SRCDIR)/noise.c       \
	$(SRCDIR)/tun.c         \
	$(SRCDIR)/tun_reader.c  \
	$(SRCDIR)/tun_writer.c  \
	$(SRCDIR)/device.c      \
	$(SRCDIR)/timers.c      \
	$(SRCDIR)/uapi.c        \
	$(SRCDIR)/tcpstack.c    \
	$(SRCDIR)/tcp_worker.c  \
	$(SRCDIR)/socks5.c      \
	$(SRCDIR)/forward.c     \
	$(SRCDIR)/conf.c

OBJS := $(SRCS:$(SRCDIR)/%.c=$(OBJDIR)/%.o)

CFLAGS := \
	-std=c11 \
	-Wall \
	-Wextra \
	-Wpedantic \
	-Wshadow \
	-Wstrict-prototypes \
	-O2 \
	-g \
	-MMD \
	-MP \
	-D_GNU_SOURCE \
	-I$(SRCDIR)

LDFLAGS := \
    -lcares \
	-luv \
	-lpthread \
	-lsodium \
	-ldl \
	-lrt \
	-lm

# Optional Linux TUN batching; WITH_IO_URING=0 keeps plain write().
WITH_IO_URING ?= $(shell pkg-config --atleast-version=2.0 liburing 2>/dev/null && echo 1 || echo 0)
ifeq ($(WITH_IO_URING),1)
CPPFLAGS += -DWGX_HAVE_LIBURING=1 $(shell pkg-config --cflags liburing)
LDLIBS += $(shell pkg-config --libs liburing)
TEST_LDFLAGS += -Wl,--wrap=io_uring_submit
TEST_READER_LDFLAGS += -Wl,--wrap=io_uring_register -Wl,--wrap=uv_hrtime
endif

.PHONY: all clean asan test

all: $(OBJDIR) $(TARGET)

$(OBJDIR):
	mkdir -p $(OBJDIR)

$(TARGET): $(OBJS)
	$(CC) $(OBJS) -o $@ $(LDFLAGS) $(LDLIBS)
	@echo "Built: $@"

$(OBJDIR)/%.o: $(SRCDIR)/%.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -c $< -o $@

-include $(OBJS:.o=.d)

# Unit tests for the TUN reader and writer.  They drive the backends over a
# socketpair, so they need neither privileges nor /dev/net/tun.
TEST_BIN := $(OBJDIR)/test_tun_writer
TEST_SRCS := tests/test_tun_writer.c $(SRCDIR)/tun_writer.c
TEST_READER_BIN := $(OBJDIR)/test_tun_reader
TEST_READER_SRCS := tests/test_tun_reader.c $(SRCDIR)/tun_reader.c
TEST_CFLAGS := $(CPPFLAGS) $(CFLAGS)

test: $(TEST_BIN) $(TEST_READER_BIN)
	./$(TEST_BIN)
	./$(TEST_READER_BIN)

$(TEST_BIN): $(TEST_SRCS) $(SRCDIR)/tun_writer.h
	@mkdir -p $(OBJDIR)
	$(CC) $(TEST_CFLAGS) $(TEST_SRCS) -o $@ $(TEST_LDFLAGS) -luv -lpthread $(LDLIBS)

$(TEST_READER_BIN): $(TEST_READER_SRCS) $(SRCDIR)/tun_reader.h
	@mkdir -p $(OBJDIR)
	$(CC) $(TEST_CFLAGS) $(TEST_READER_SRCS) -o $@ $(TEST_LDFLAGS) $(TEST_READER_LDFLAGS) -luv -lpthread $(LDLIBS)

clean:
	rm -rf $(OBJDIR) $(TARGET)

asan:
	$(MAKE) clean
	$(MAKE) \
		CFLAGS='-std=c11 -Wall -Wextra -Wpedantic -Wshadow -Wstrict-prototypes -O1 -g -fsanitize=address -fno-omit-frame-pointer -D_GNU_SOURCE -I$(SRCDIR)' \
		LDFLAGS='-fsanitize=address -lcares -luv -lpthread -lsodium -ldl -lrt -lm' \
		all test

install: $(TARGET)
	install -m 0755 $(TARGET) /usr/bin/

.PHONY: fmt
fmt:
	clang-format -i $(SRCDIR)/*.c $(SRCDIR)/*.h
