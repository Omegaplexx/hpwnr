#include "mihomo.h"
#ifndef HPWNR_NO_MIHOMO
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

void yv_push(struct YVec *items, struct YVal *value) { if (value) VPUSH(items, value); }
void yv_remove(struct YVec *items, struct YVal *value)
{
	size_t i;
	for (i = 0; i < items->n; i++) if (items->v[i] == value) {
		memmove(items->v + i, items->v + i + 1, (items->n - i - 1) * sizeof *items->v);
		items->n--;
		return;
	}
}

int mh_has(const struct StrList *items, const char *text)
{
	size_t i;
	for (i = 0; items && i < items->n; i++) if (!strcmp(items->v[i], text)) return 1;
	return 0;
}
void mh_add_unique(struct StrList *items, const char *text) { if (!mh_has(items, text)) sl_add(items, text); }
char *mh_trim(const char *text) { return trim(text ? text : ""); }
char *mh_lower(const char *text) { return lower(text ? text : ""); }
char *mh_upper(const char *text)
{
	char *out = xdup(text ? text : "");
	size_t i;
	for (i = 0; out[i]; i++) if (out[i] >= 'a' && out[i] <= 'z') out[i] = (char)(out[i] - 'a' + 'A');
	return out;
}
size_t *mh_name_order(size_t n, char *const *names)
{
	size_t *order = xmalloc((n ? n : 1) * sizeof *order), i, j;
	for (i = 0; i < n; i++) order[i] = i;
	for (i = 0; i < n; i++) for (j = i + 1; j < n; j++) if (strcmp(names[order[i]], names[order[j]]) > 0) {
		size_t t = order[i]; order[i] = order[j]; order[j] = t;
	}
	return order;
}
struct JVec mh_list(const Json *value)
{
	struct JVec out = {0};
	size_t i;
	if (!value || value->t == J_NULL) return out;
	if (value->t == J_ARR) for (i = 0; i < value->len; i++) VPUSH(&out, value->v[i]);
	else VPUSH(&out, (Json *)value);
	return out;
}
struct YVal *mh_strings(const struct StrList *items, int flow)
{
	struct YVal *out = y_seq(flow);
	size_t i;
	for (i = 0; items && i < items->n; i++) ys_push(out, y_str(items->v[i]));
	return out;
}
struct YVal *mh_flow(const struct StrList *items) { return mh_strings(items, 1); }

struct MhTagName *mh_tag(struct MhTagNames *tags, const char *name, int create)
{
	size_t i;
	for (i = 0; tags && i < tags->n; i++) if (!strcmp(tags->v[i].tag, name)) return &tags->v[i];
	if (!create) return NULL;
	if (tags->n == tags->cap) {
		tags->cap = tags->cap ? tags->cap * 2 : 8;
		tags->v = xrealloc(tags->v, tags->cap * sizeof *tags->v);
	}
	memset(&tags->v[tags->n], 0, sizeof *tags->v);
	tags->v[tags->n].tag = xdup(name);
	return &tags->v[tags->n++];
}
void mh_tag_add(struct MhTagNames *tags, const char *tag, const char *name)
{
	struct MhTagName *item;
	if (!*tag) return;
	item = mh_tag(tags, tag, 1);
	sl_add(&item->names, name);
}

static void diag(struct MhConversion *c, const char *message, int fatal)
{
	struct MhDiagnostic *d;
	if (c->diagnostics.n == c->diagnostics.cap) {
		c->diagnostics.cap = c->diagnostics.cap ? c->diagnostics.cap * 2 : 16;
		c->diagnostics.v = xrealloc(c->diagnostics.v, c->diagnostics.cap * sizeof *c->diagnostics.v);
	}
	d = &c->diagnostics.v[c->diagnostics.n++];
	d->source = xdup(c->src ? c->src : "");
	d->message = xdup(message ? message : "");
	d->fatal = fatal;
}
void mh_warn(struct MhConversion *c, const char *message) { if (message) diag(c, message, 0); }
void mh_warnf(struct MhConversion *c, const char *format, ...)
{
	va_list ap, copy;
	char *text;
	int n;
	va_start(ap, format); va_copy(copy, ap);
	n = vsnprintf(NULL, 0, format, copy); va_end(copy);
	text = xmalloc((size_t)n + 1); vsnprintf(text, (size_t)n + 1, format, ap); va_end(ap);
	mh_warn(c, text);
}
void mh_skip(struct MhConversion *c, const char *message) { diag(c, message, 1); c->skipped++; }
void mh_fail(struct MhConversion *c, const char *message) { if (!c->refusal) c->refusal = xdup(message ? message : ""); }
void mh_failf(struct MhConversion *c, const char *format, ...)
{
	va_list ap, copy;
	char *text;
	int n;
	if (c->refusal) return;
	va_start(ap, format); va_copy(copy, ap);
	n = vsnprintf(NULL, 0, format, copy); va_end(copy);
	text = xmalloc((size_t)n + 1); vsnprintf(text, (size_t)n + 1, format, ap); va_end(ap);
	c->refusal = text;
}
void mh_diag_truncate(struct MhConversion *c, size_t size) { if (size < c->diagnostics.n) c->diagnostics.n = size; }
void mh_render_notes(struct MhConversion *c, struct XNotes *notes)
{
	size_t pass, i;
	for (pass = 0; pass < 2; pass++) for (i = 0; i < c->diagnostics.n; i++) {
		struct MhDiagnostic *d = &c->diagnostics.v[i];
		if ((pass == 0) != (d->fatal != 0)) continue;
		if (*d->source) xn_addf(notes, "%s%s: %s", d->fatal ? "skipped: " : "", d->source, d->message);
		else xn_addf(notes, "%s%s", d->fatal ? "skipped: " : "", d->message);
	}
}

void mh_init(struct MhConversion *c)
{
	static const char *const reserved[] = {
		MIHOMO_SELECT_GROUP, MIHOMO_AUTO_GROUP, "DIRECT", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE", "GLOBAL", NULL
	};
	size_t i;
	memset(c, 0, sizeof *c);
	for (i = 0; reserved[i]; i++) un_reserve(&c->names, reserved[i]);
}
void mh_place(struct MhConversion *c, int config_index, const char *path)
{
	if (c->config_count > 1 && path && *path) c->src = fmt("config[%d].%s", config_index, path);
	else if (c->config_count > 1) c->src = fmt("config[%d]", config_index);
	else c->src = xdup(path ? path : "");
}

static int utf8_one(const unsigned char *s, size_t left, size_t *used, unsigned *code)
{
	unsigned c = s[0];
	if (c < 0x80) { *used = 1; *code = c; return 1; }
	if ((c & 0xe0) == 0xc0 && left >= 2) { *used = 2; *code = ((c & 31) << 6) | (s[1] & 63); return 1; }
	if ((c & 0xf0) == 0xe0 && left >= 3) { *used = 3; *code = ((c & 15) << 12) | ((s[1] & 63) << 6) | (s[2] & 63); return 1; }
	if ((c & 0xf8) == 0xf0 && left >= 4) {
		*used = 4; *code = ((c & 7) << 18) | ((s[1] & 63) << 12) | ((s[2] & 63) << 6) | (s[3] & 63); return 1;
	}
	*used = 1; *code = c; return 1;
}
char *mh_sanitize_name(const char *raw)
{
	struct Buf clean = {0};
	char *name = mh_trim(raw), *p;
	size_t i = 0, n = strlen(name), units = 0;
	int previous_space = 0;
	while (i < n) {
		size_t used;
		unsigned code;
		utf8_one((const unsigned char *)name + i, n - i, &used, &code);
		if (code >= 0x20 && code != 0x7f) bput(&clean, name + i, used);
		i += used;
	}
	name = mh_trim(clean.p ? clean.p : "");
	clean.n = 0;
	for (p = name; *p; p++) {
		char c = *p == ',' ? ' ' : *p;
		if (c == ' ') {
			if (previous_space) continue;
			previous_space = 1;
		} else previous_space = 0;
		bputc(&clean, c);
	}
	name = mh_trim(clean.p ? clean.p : "");
	if (!strcasecmp(name, "no-resolve") || !strcasecmp(name, "src")) name = fmt("%s node", name);
	if (!*name) return xdup("proxy");
	clean.n = 0; n = strlen(name); i = 0;
	while (i < n) {
		size_t used;
		unsigned code;
		int add;
		utf8_one((const unsigned char *)name + i, n - i, &used, &code);
		add = code > 0xffff ? 2 : 1;
		if (units + (size_t)add > 120) break;
		units += (size_t)add;
		bput(&clean, name + i, used);
		i += used;
	}
	name = mh_trim(clean.p ? clean.p : "");
	return *name ? name : xdup("proxy");
}

static int usable_host(const char *address)
{
	char *host = mh_trim(address);
	size_t i, n;
	if (*host == '[') host = cv_strip_brackets(host);
	n = strlen(host);
	if (!n) return 0;
	if (strchr(host, ':')) {
		for (i = 0; i < n; i++) if (!(host[i] >= '0' && host[i] <= '9') &&
			!strchr("abcdefABCDEF:.%", host[i])) return 0;
		return 1;
	}
	for (i = 0; i < n; i++) {
		unsigned char c = (unsigned char)host[i];
		if (c >= 128) continue;
		if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || strchr("-._", c))) return 0;
	}
	return 1;
}
char *mh_name(struct MhConversion *c, const char *preferred, const char *tag,
	const char *proto, const char *host, int port)
{
	char *candidate = mh_trim(preferred);
	if (!*candidate) candidate = xj_meaningful_tag(tag);
	if (!*candidate) candidate = xj_address_name(proto, host, port);
	return un_take(&c->names, mh_sanitize_name(candidate));
}
struct YVal *mh_base(struct MhConversion *c, const char *name, const char *type,
	const char *server, int port)
{
	char *address = mh_trim(server);
	const char *proto = !strcmp(type, "ss") ? "shadowsocks" : !strcmp(type, "socks5") ? "socks" : type;
	struct YVal *proxy;
	if (!usable_host(address) || port < 1 || port > 65535) {
		mh_fail(c, xj_unusable_server(proto, address, port));
		return NULL;
	}
	proxy = y_map();
	ym_set(proxy, "name", y_str(name));
	ym_set(proxy, "type", y_str(type));
	ym_set(proxy, "server", y_str(cv_strip_brackets(address)));
	ym_set(proxy, "port", y_int(port));
	return proxy;
}
void mh_udp(struct YVal *proxy) { ym_set(proxy, "udp", y_bool(1)); }

void mh_apply_dialer(struct MhConversion *c, struct YVal *proxy, const Json *outbound)
{
	static const char *const unsupported[] = {
		"tcpNoDelay", "tcpUserTimeout", "tcpWindowClamp", "tcpMaxSeg", "V6Only", "penetrate", "addressPortStrategy", "happyEyeballs", NULL
	};
	Json *stream = xj_obj(outbound, "streamSettings"), *sockopt = xj_obj(stream, "sockopt");
	struct StrList features;
	size_t i;
	char *chain;
	if (xj_binds_local_address(outbound))
		mh_warn(c, "sendThrough is set per outbound, which mihomo has no place for, and was dropped");
	features = xs_finalmask_features(outbound, 0);
	for (i = 0; i < features.n; i++) mh_warnf(c, "%s is Xray's own and has no mihomo equivalent, so it was dropped", features.v[i]);
	if (*xj_str(outbound, "targetStrategy"))
		mh_warn(c, "targetStrategy picks the address family this outbound dials with, which mihomo decides for the whole client, so it was dropped");
	if (xj_has(stream, "downloadSettings")) mh_warn(c, XS_MISPLACED_DOWNLOAD_SETTINGS);
	if (xj_has(stream, "dialerProxy")) mh_warn(c, XS_MISPLACED_DIALER_PROXY);
	{
		struct StrList older = xs_older_config_leniencies(outbound);
		for (i = 0; i < older.n; i++) mh_warn(c, older.v[i]);
	}
	if (sockopt) {
		char *strategy, *tproxy;
		ym_set_bool_true(proxy, "tfo", xj_bool(sockopt, "tcpFastOpen"));
		ym_set_bool_true(proxy, "mptcp", xj_bool(sockopt, "tcpMptcp"));
		ym_set_string(proxy, "interface-name", xj_str(sockopt, "interface"));
		ym_set_int(proxy, "routing-mark", xj_int(sockopt, "mark"));
		strategy = mh_lower(xj_str(sockopt, "domainStrategy"));
		if (in_list(strategy, "useip4|useipv4|forceip4|forceipv4")) ym_set(proxy, "ip-version", y_str("ipv4"));
		else if (in_list(strategy, "useip6|useipv6|forceip6|forceipv6")) ym_set(proxy, "ip-version", y_str("ipv6"));
		else if (in_list(strategy, "useipv4v6|forceipv4v6")) ym_set(proxy, "ip-version", y_str("ipv4-prefer"));
		else if (in_list(strategy, "useipv6v4|forceipv6v4")) ym_set(proxy, "ip-version", y_str("ipv6-prefer"));
		tproxy = xj_str(sockopt, "tproxy");
		if (*tproxy && strcmp(tproxy, "off")) mh_warn(c, "sockopt.tproxy is an inbound-side option and was dropped");
		if (xj_asks_keepalive(sockopt))
			mh_warn(c, "sockopt.tcpKeepAliveIdle / tcpKeepAliveInterval have no mihomo equivalent and were dropped");
		if (*xj_str(sockopt, "tcpcongestion")) mh_warn(c, "sockopt.tcpcongestion has no mihomo equivalent and was dropped");
		for (i = 0; unsupported[i]; i++) if (xj_truthy(xj_opt(sockopt, unsupported[i])))
			mh_warnf(c, "sockopt.%s has no mihomo equivalent and was dropped", unsupported[i]);
		if (xj_truthy(xj_opt(sockopt, "customSockopt")))
			mh_warn(c, "sockopt.customSockopt sets raw socket options, which mihomo cannot express");
	}
	chain = xj_chain_tag(outbound);
	if (*chain) {
		if (c->chains.n == c->chains.cap) {
			c->chains.cap = c->chains.cap ? c->chains.cap * 2 : 8;
			c->chains.v = xrealloc(c->chains.v, c->chains.cap * sizeof *c->chains.v);
		}
		c->chains.v[c->chains.n].proxy = proxy;
		c->chains.v[c->chains.n].tag = chain;
		c->chains.v[c->chains.n].source = xdup(c->src);
		c->chains.n++;
	}
}
void mh_apply_mux(struct MhConversion *c, struct YVal *proxy, const Json *outbound, const char *proto)
{
	Json *mux = xj_obj(outbound, "mux");
	if (!mux || !xj_bool(mux, "enabled")) return;
	if (in_list(proto, "vless|vmess")) {
		if (xj_int(mux, "xudpConcurrency") != 0) ym_set(proxy, "packet-encoding", y_str("xudp"));
		mh_warn(c, "mux.cool is enabled but mihomo does not implement it; only the XUDP packet encoding was carried over");
	} else mh_warn(c, "mux.cool is enabled but mihomo does not implement it; it was dropped");
}

#endif
