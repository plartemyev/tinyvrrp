CC ?= cc
CFLAGS ?= -O2 -g
override CFLAGS += -std=c23 -Wall -Wextra -Wpedantic -Werror
override CPPFLAGS += -D_GNU_SOURCE
LDFLAGS ?=

PREFIX ?= /usr/local
SBINDIR ?= $(PREFIX)/sbin

CORE_SOURCES := src/config.c src/machine.c src/packet.c
DAEMON_SOURCES := $(CORE_SOURCES) src/tinyvrrpd.c
UNIT_SOURCES := $(CORE_SOURCES) tests/unit_tests.c
UNIT_BINARY := tmp/unit_tests

.PHONY: all clean install check

all: tinyvrrpd

tinyvrrpd: $(DAEMON_SOURCES) src/config.h src/machine.h src/packet.h
	$(CC) $(CPPFLAGS) $(CFLAGS) -Isrc -o $@ $(DAEMON_SOURCES) $(LDFLAGS)

$(UNIT_BINARY): $(UNIT_SOURCES) src/config.h src/machine.h src/packet.h
	mkdir -p tmp
	$(CC) $(CPPFLAGS) $(CFLAGS) -Isrc -o $@ $(UNIT_SOURCES) $(LDFLAGS)

check: tinyvrrpd $(UNIT_BINARY)
	./$(UNIT_BINARY)
	./tests/integration.sh ./tinyvrrpd

install: tinyvrrpd
	install -D -m 0755 tinyvrrpd $(DESTDIR)$(SBINDIR)/tinyvrrpd

clean:
	rm -f tinyvrrpd $(UNIT_BINARY)
