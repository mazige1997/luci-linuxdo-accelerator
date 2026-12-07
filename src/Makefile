CC ?= cc
CFLAGS ?= -O2
override CFLAGS += -std=gnu99 -Wall -Wextra -pthread
LDFLAGS ?=

TARGET := linuxdo-accelerator
OBJS := main.o util.o uci.o dns.o doh.o net.o hosts.o dnsproxy.o dnsmasq.o

all: compile

compile: $(TARGET)

$(TARGET): $(OBJS)
	$(CC) $(LDFLAGS) -pthread -o $@ $(OBJS)

%.o: %.c lac.h
	$(CC) $(CFLAGS) -c -o $@ $<

clean:
	rm -f $(OBJS) $(TARGET)

install: $(TARGET)
	install -d $(DESTDIR)/usr/sbin
	install -m 755 $(TARGET) $(DESTDIR)/usr/sbin/linuxdo-accelerator

.PHONY: all compile clean install
