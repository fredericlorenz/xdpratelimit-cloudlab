// SPDX-License-Identifier: GPL-2.0
#ifndef JSON_WRITER_H
#define JSON_WRITER_H

#include <stdint.h>
#include <stdio.h>

// Writes JSON field by field, compact unless an indent is set. The first write error is kept and
// later writes are skipped. Keys and strings are written without escaping. Array elements take a
// NULL key.
struct json_writer {
	FILE *output;
	const char *separator;
	int failed;
	unsigned int indent; // Spaces per nesting level, 0 for compact output
	unsigned int depth;
};

void json_init(struct json_writer *json, FILE *output);

void json_set_indent(struct json_writer *json, unsigned int spaces);

void json_begin_object(struct json_writer *json, const char *key);

void json_end_object(struct json_writer *json);

void json_begin_array(struct json_writer *json, const char *key);

void json_end_array(struct json_writer *json);

void json_newline(struct json_writer *json);

void json_bool(struct json_writer *json, const char *key, int value);

void json_u64(struct json_writer *json, const char *key, uint64_t value);

void json_optional_u64(struct json_writer *json, const char *key, int present, uint64_t value);

void json_string(struct json_writer *json, const char *key, const char *value);

void json_optional_string(struct json_writer *json, const char *key, const char *value);

int json_finish(struct json_writer *json);

#endif
