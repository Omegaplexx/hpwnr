#include "singbox.h"
#ifndef HPWNR_NO_SINGBOX
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

const char *sbm_get(const struct SbMap *m, const char *key)
{
	size_t i;
	if (!m) return NULL;
	for (i = m->n; i > 0; i--) if (!strcmp(m->key[i - 1], key)) return m->value[i - 1];
	return NULL;
}

void sbm_set(struct SbMap *m, const char *key, const char *value)
{
	size_t i;
	for (i = 0; i < m->n; i++) if (!strcmp(m->key[i], key)) { m->value[i] = xdup(value); return; }
	if (m->n == m->cap) {
		m->cap = m->cap ? m->cap * 2 : 8;
		m->key = xrealloc(m->key, m->cap * sizeof *m->key);
		m->value = xrealloc(m->value, m->cap * sizeof *m->value);
	}
	m->key[m->n] = xdup(key);
	m->value[m->n] = xdup(value);
	m->n++;
}

int sb_has(const struct StrList *items, const char *text)
{
	size_t i;
	for (i = 0; items && i < items->n; i++) if (!strcmp(items->v[i], text)) return 1;
	return 0;
}

void sb_add(struct StrList *items, const char *text) { sl_add(items, text); }
void sb_add_unique(struct StrList *items, const char *text) { if (!sb_has(items, text)) sl_add(items, text); }
char *sb_lower(const char *text) { return lower(text ? text : ""); }
char *sb_trimmed(const char *text) { return trim(text ? text : ""); }

char *sb_value_text(const Json *value)
{
	if (!value || value->t == J_NULL) return xdup("");
	if (value->t == J_STR) return xdupn(value->s, value->sl);
	if (value->t == J_BOOL) return xdup(value->b ? "true" : "false");
	if (value->t == J_NUM) return i64s(f2i(value->n));
	return j_compact(value);
}

struct JVec sb_list(const Json *value)
{
	struct JVec out = {0, 0, 0};
	size_t i;
	if (!value || value->t == J_NULL) return out;
	if (value->t == J_ARR) for (i = 0; i < value->len; i++) VPUSH(&out, value->v[i]);
	else VPUSH(&out, (Json *)value);
	return out;
}

struct StrList sb_string_list(const Json *value)
{
	struct StrList out = {0, 0, 0};
	struct JVec list = sb_list(value);
	size_t i;
	for (i = 0; i < list.n; i++) {
		char *text;
		if (!list.v[i] || list.v[i]->t == J_NULL) continue;
		text = sb_value_text(list.v[i]);
		sl_add(&out, text);
	}
	return out;
}

Json *sb_str_array(const struct StrList *items)
{
	Json *a = j_arr();
	size_t i;
	for (i = 0; items && i < items->n; i++) j_push(a, j_str(items->v[i]));
	return a;
}

Json *sb_int_array(const struct IntList *items)
{
	Json *a = j_arr();
	size_t i;
	for (i = 0; items && i < items->n; i++) j_push(a, j_int(items->v[i]));
	return a;
}

Json *sb_obj_array(const struct JVec *items)
{
	Json *a = j_arr();
	size_t i;
	for (i = 0; items && i < items->n; i++) j_push(a, items->v[i]);
	return a;
}

char *sb_duration(const Json *value)
{
	int seconds;
	if (!value || value->t == J_NULL || value->t == J_BOOL) return NULL;
	if (value->t == J_NUM) {
		seconds = (int)value->n;
		return seconds > 0 ? fmt("%ds", seconds) : NULL;
	}
	if (value->t != J_STR) return NULL;
	seconds = xh_duration_seconds(value->s);
	return seconds > 0 ? fmt("%ds", seconds) : NULL;
}

char *sb_unique_tag(const char *base, const struct StrList *used)
{
	int position = 2;
	char *candidate;
	if (!sb_has(used, base)) return xdup(base);
	for (;; position++) {
		candidate = fmt("%s (%d)", base, position);
		if (!sb_has(used, candidate)) return candidate;
	}
}

Json *sb_direct(void)
{
	Json *o = j_obj();
	j_set(o, "type", j_str("direct"));
	j_set(o, "tag", j_str("direct"));
	return o;
}

void sb_drop_empty_direct_detours(Json *config)
{
	struct JVec outbounds = sb_list(j_get(config, "outbounds"));
	struct JVec endpoints = sb_list(j_get(config, "endpoints"));
	Json *dns = xj_obj(config, "dns");
	struct JVec resolvers = sb_list(j_get(dns, "servers"));
	struct StrList empty = {0, 0, 0};
	size_t i;
	int has_direct = 0;
	for (i = 0; i < outbounds.n; i++) {
		Json *o = outbounds.v[i];
		if (o->t != J_OBJ) continue;
		if (!strcmp(j_opt_str(o, "tag", ""), "direct")) has_direct = 1;
		if (!strcmp(j_opt_str(o, "type", ""), "direct") && o->len == 2)
			sb_add_unique(&empty, j_opt_str(o, "tag", ""));
	}
	if (!has_direct) sb_add_unique(&empty, "direct");
	for (i = 0; i < outbounds.n + endpoints.n + resolvers.n; i++) {
		Json *o = i < outbounds.n ? outbounds.v[i] : i < outbounds.n + endpoints.n ?
			endpoints.v[i - outbounds.n] : resolvers.v[i - outbounds.n - endpoints.n];
		int resolver = i >= outbounds.n + endpoints.n;
		const char *detour;
		char *server;
		if (!o || o->t != J_OBJ) continue;
		detour = j_opt_str(o, "detour", "");
		if (!sb_has(&empty, detour)) continue;
		j_remove(o, "detour");
		server = xj_str(o, "server");
		if (resolver && *server && !cv_is_ip_literal(server) && !j_has(o, "domain_resolver"))
			j_set(o, "domain_resolver", j_str("local"));
	}
}

static void canonical_into(struct Buf *b, const Json *value)
{
	size_t i, j;
	if (!value) { bputs(b, "null"); return; }
	if (value->t == J_OBJ) {
		size_t *order = xmalloc((value->len ? value->len : 1) * sizeof *order);
		bputc(b, '{');
		for (i = 0; i < value->len; i++) order[i] = i;
		for (i = 0; i < value->len; i++) for (j = i + 1; j < value->len; j++)
			if (strcmp(value->k[order[i]], value->k[order[j]]) > 0) {
				size_t t = order[i]; order[i] = order[j]; order[j] = t;
			}
		for (i = 0; i < value->len; i++) {
			Json key = {0};
			char *quoted;
			if (i) bputc(b, ',');
			key.t = J_STR; key.s = value->k[order[i]]; key.sl = value->kl[order[i]];
			quoted = j_compact(&key);
			bputs(b, quoted); bputc(b, ':'); canonical_into(b, value->v[order[i]]);
		}
		bputc(b, '}');
		return;
	}
	if (value->t == J_ARR) {
		bputc(b, '[');
		for (i = 0; i < value->len; i++) { if (i) bputc(b, ','); canonical_into(b, value->v[i]); }
		bputc(b, ']');
		return;
	}
	{ char *text = j_compact(value); bputs(b, text); }
}

char *sb_canonical_json(const Json *value)
{
	struct Buf b = {0, 0, 0};
	canonical_into(&b, value);
	return b.p ? b.p : xdup("");
}

int sb_json_same(const Json *one, const Json *other)
{
	return !strcmp(sb_canonical_json(one), sb_canonical_json(other));
}

void sb_jv_remove(struct JVec *items, size_t at)
{
	if (at >= items->n) return;
	memmove(items->v + at, items->v + at + 1, (items->n - at - 1) * sizeof *items->v);
	items->n--;
}

void sb_jv_append(struct JVec *to, const struct JVec *from)
{
	size_t i;
	for (i = 0; from && i < from->n; i++) VPUSH(to, from->v[i]);
}

#endif
