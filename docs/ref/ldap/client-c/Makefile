# EIDMP C 语言客户端通用 Makefile (支持原生与交叉编译)

CC ?= gcc
AR ?= ar
CFLAGS ?= -std=c99 -Wall -Wextra -Werror -fPIC -O2 -Iinclude -Isrc
LDFLAGS ?= -lldap -llber -lssl -lcrypto

LIB_STATIC = libeidmp-ldap.a
LIB_SHARED = libeidmp-ldap.so
BIN_CLI = eidmp-ldap-client
BIN_DEMO = ac_auth_demo
BIN_TEST = tests/test_device_utils

SRCS = src/eidmp_client.c \
       src/eidmp_conn.c \
       src/eidmp_bind.c \
       src/eidmp_search.c \
       src/eidmp_device_parse.c \
       src/eidmp_device_search.c \
       src/eidmp_heartbeat.c \
       src/eidmp_mem.c

OBJS = $(SRCS:.c=.o)

.PHONY: all cli demo test clean

all: $(LIB_STATIC) $(LIB_SHARED)

$(LIB_STATIC): $(OBJS)
	$(AR) rcs $@ $^

$(LIB_SHARED): $(OBJS)
	$(CC) -shared -o $@ $^ $(LDFLAGS)

%.o: %.c
	$(CC) $(CFLAGS) -c $< -o $@

cli: $(LIB_STATIC) cmd/main.c
	$(CC) $(CFLAGS) cmd/main.c -o $(BIN_CLI) $(LIB_STATIC) $(LDFLAGS)

demo: $(LIB_STATIC) examples/ac_auth_demo.c
	$(CC) $(CFLAGS) examples/ac_auth_demo.c -o $(BIN_DEMO) $(LIB_STATIC) $(LDFLAGS)

test: $(LIB_STATIC) tests/test_device_utils.c
	$(CC) $(CFLAGS) tests/test_device_utils.c -o $(BIN_TEST) $(LIB_STATIC) $(LDFLAGS)
	./$(BIN_TEST)

clean:
	rm -f $(OBJS) $(LIB_STATIC) $(LIB_SHARED) $(BIN_CLI) $(BIN_DEMO) $(BIN_TEST) cmd/*.o examples/*.o tests/*.o

