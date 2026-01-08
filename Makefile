CC      := gcc
CFLAGS  := -std=c99 -D_POSIX_C_SOURCE=200809L -D_XOPEN_SOURCE=700 -Wall -Wextra -O2
LDFLAGS := -lcrypto

all: server client

server: server.c sham.h
	$(CC) $(CFLAGS) -o $@ server.c $(LDFLAGS)

client: client.c sham.h
	$(CC) $(CFLAGS) -o $@ client.c

clean:
	rm -f server client *.o server_log.txt client_log.txt
