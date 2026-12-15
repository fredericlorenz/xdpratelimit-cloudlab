CC ?= gcc
CFLAGS ?= -O3 -Wall -Wextra -std=gnu11

OBJS = main.o options.o report.o rss.o profiles.o net_tx.o timing_probe.o timing_order.o \
	timing_trial.o timing_oracle.o timing_report.o timing_profile.o json_writer.o

all: trafficgen

trafficgen: $(OBJS)
	$(CC) $(CFLAGS) -o $@ $(OBJS)

%.o: %.c trafficgen.h cli_internal.h tx_internal.h timing_internal.h json_writer.h
	$(CC) $(CFLAGS) -c $< -o $@

clean:
	rm -f $(OBJS) trafficgen test_schedule

test_schedule: tests/test_schedule.c net_tx.c
	$(CC) $(CFLAGS) -I. $^ -o $@

check: test_schedule
	./test_schedule

test:
	python3 -m unittest discover -s tests

.PHONY: all check clean test
