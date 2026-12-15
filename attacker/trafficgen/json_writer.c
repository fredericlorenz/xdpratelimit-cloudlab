// SPDX-License-Identifier: GPL-2.0
#include <stdarg.h>

#include "json_writer.h"

__attribute__((format(printf, 2, 3))) static void json_printf(struct json_writer *json,
		const char *format, ...) {
	va_list args;

	if (json->failed)
		return;
	va_start(args, format);
	if (vfprintf(json->output, format, args) < 0)
		json->failed = 1;
	va_end(args);
}

static void json_break_line(struct json_writer *json, unsigned int depth) {
	json_printf(json, "\n%*s", (int)(depth * json->indent), "");
}

static void json_key(struct json_writer *json, const char *key) {
	json_printf(json, "%s", json->separator);
	if (json->indent && json->depth)
		json_break_line(json, json->depth);
	if (key)
		json_printf(json, "\"%s\":%s", key, json->indent ? " " : "");
	json->separator = ",";
}

static void json_open(struct json_writer *json, const char *key, const char *bracket) {
	json_key(json, key);
	json_printf(json, "%s", bracket);
	json->separator = "";
	json->depth++;
}

static void json_close(struct json_writer *json, const char *bracket) {
	json->depth--;

	// Indented output puts the closing bracket of a non-empty object or array on its own line
	if (json->indent && *json->separator)
		json_break_line(json, json->depth);
	json_printf(json, "%s", bracket);
	json->separator = ",";
}

void json_init(struct json_writer *json, FILE *output) {
	*json = (struct json_writer){ .output = output, .separator = "" };
}

void json_set_indent(struct json_writer *json, unsigned int spaces) {
	json->indent = spaces;
}

void json_begin_object(struct json_writer *json, const char *key) {
	json_open(json, key, "{");
}

void json_end_object(struct json_writer *json) {
	json_close(json, "}");
}

void json_begin_array(struct json_writer *json, const char *key) {
	json_open(json, key, "[");
}

void json_end_array(struct json_writer *json) {
	json_close(json, "]");
}

// Starts the next field or element of compact output on a new line
void json_newline(struct json_writer *json) {
	if (!json->indent)
		json->separator = *json->separator ? ",\n" : "\n";
}

void json_bool(struct json_writer *json, const char *key, int value) {
	json_key(json, key);
	json_printf(json, "%s", value ? "true" : "false");
}

void json_u64(struct json_writer *json, const char *key, uint64_t value) {
	json_key(json, key);
	json_printf(json, "%llu", (unsigned long long)value);
}

// Writes null when the value is not present
void json_optional_u64(struct json_writer *json, const char *key, int present, uint64_t value) {
	if (present) {
		json_u64(json, key, value);
		return;
	}
	json_key(json, key);
	json_printf(json, "null");
}

void json_string(struct json_writer *json, const char *key, const char *value) {
	json_key(json, key);
	json_printf(json, "\"%s\"", value);
}

// Writes null when the value is NULL
void json_optional_string(struct json_writer *json, const char *key, const char *value) {
	if (value) {
		json_string(json, key, value);
		return;
	}
	json_key(json, key);
	json_printf(json, "null");
}

// Ends the document with a newline and flushes it. Returns -1 if any write failed.
int json_finish(struct json_writer *json) {
	json_printf(json, "\n");
	if (!json->failed && fflush(json->output) != 0)
		json->failed = 1;
	return json->failed ? -1 : 0;
}
