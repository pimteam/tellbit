# libtinybot / tinybotd. Portable C11; builds on x86_64 and aarch64 (no arch flags).
CC      ?= cc
CFLAGS  ?= -O2
WARN    = -std=c11 -Wall -Wextra -Wpedantic -Wshadow
OUT     ?= build
LDFLAGS ?=

all: $(OUT)/libtinybot.so $(OUT)/libtinybot.a $(OUT)/tinybotd $(OUT)/test_flood

$(OUT):
	mkdir -p $(OUT)

$(OUT)/tinybot.o: tinybot.c tinybot.h tb_tables.h | $(OUT)
	$(CC) $(CFLAGS) $(WARN) -fPIC -c tinybot.c -o $@

$(OUT)/libtinybot.so: $(OUT)/tinybot.o
	$(CC) -shared -o $@ $< -lm

$(OUT)/libtinybot.a: $(OUT)/tinybot.o
	$(AR) rcs $@ $<

$(OUT)/tinybotd: tinybotd.c $(OUT)/libtinybot.a tinybot.h
	$(CC) $(CFLAGS) $(WARN) -D_POSIX_C_SOURCE=200809L tinybotd.c $(OUT)/libtinybot.a -lm $(LDFLAGS) -o $@

$(OUT)/test_flood: test_flood.c $(OUT)/libtinybot.a tinybot.h
	$(CC) $(CFLAGS) $(WARN) test_flood.c $(OUT)/libtinybot.a -lm -o $@

# sanitizer build for the tests (address + undefined behaviour)
san:
	$(MAKE) OUT=build-san CFLAGS="-O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer" all

clean:
	rm -rf build build-san

.PHONY: all san clean
