CC ?= cc
CFLAGS ?= -O2 -Wall -Wextra -std=gnu11

# The JSON metadata uses the trafficgen JSON writer
JSON_DIR = ../attacker/trafficgen
JSON_SOURCES = $(JSON_DIR)/json_writer.c $(JSON_DIR)/json_writer.h

CLIENT_SOURCES = wan_burst_client.c wan_burst_run.c wan_burst_output.c

PROGRAMS = wan_echo_server wan_burst_client

all: $(PROGRAMS)

wan_echo_server: wan_echo_server.c wan_common.c wan_common.h $(JSON_SOURCES)
	$(CC) $(CFLAGS) -I$(JSON_DIR) -o $@ wan_echo_server.c wan_common.c $(JSON_DIR)/json_writer.c

wan_burst_client: $(CLIENT_SOURCES) wan_burst_client.h wan_common.c wan_common.h $(JSON_SOURCES)
	$(CC) $(CFLAGS) -I$(JSON_DIR) -o $@ $(CLIENT_SOURCES) wan_common.c $(JSON_DIR)/json_writer.c

test: all
	python3 -m unittest discover -s tests

clean:
	rm -f $(PROGRAMS)

.PHONY: all test clean
