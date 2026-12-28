#include "hpwnr.h"
#ifndef HPWNR_CFG_NO_CONVERT
#include <string.h>
#include <stdlib.h>
#include <stdarg.h>
#include <strings.h>
#include <math.h>
#include "xray.h"

/* XrayJson.kt and XrayNames.kt. */

Json *xj_opt(const Json *o, const char *key)
{
	Json *v = j_get(o, key);
	return v && v->t != J_NULL ? v : NULL;
}
Json *xj_obj(const Json *o, const char *key) { Json *v = xj_opt(o, key); return v && v->t == J_OBJ ? v : NULL; }
Json *xj_arr(const Json *o, const char *key) { Json *v = xj_opt(o, key); return v && v->t == J_ARR ? v : NULL; }
const char *xj_scalar(const Json *v)
{
	if (!v || v->t == J_NULL || v->t == J_OBJ || v->t == J_ARR) return "";
	return j_to_string(v);
}
char *xj_str_raw(const Json *o, const char *key) { return xdup(xj_scalar(xj_opt(o, key))); }
char *xj_str(const Json *o, const char *key) { return trim(xj_scalar(xj_opt(o, key))); }
static char *str_of(const Json *o, va_list ap, int raw)
{
	const char *key;
	while ((key = va_arg(ap, const char *)) != NULL) {
		char *v = raw ? xj_str_raw(o, key) : xj_str(o, key);
		if (*v) return v;
	}
	return xdup("");
}
char *xj_str_of(const Json *o, ...)
{
	va_list ap;
	char *r;
	va_start(ap, o); r = str_of(o, ap, 0); va_end(ap);
	return r;
}
char *xj_str_raw_of(const Json *o, ...)
{
	va_list ap;
	char *r;
	va_start(ap, o); r = str_of(o, ap, 1); va_end(ap);
	return r;
}
static char *unquote_trim(const char *s)
{
	char *t = trim(s);
	size_t n = strlen(t), a = 0;
	while (a < n && t[a] == '"') a++;
	while (n > a && t[n - 1] == '"') n--;
	return xdupn(t + a, n - a);
}
static int whole_double(const char *s, double *out)
{
	char *end;
	if (!*s) return 0;
	*out = strtod(s, &end);
	return end != s && !*end;
}
int xj_int(const Json *o, const char *key)
{
	Json *v = xj_opt(o, key);
	double d;
	char *t;
	if (!v || v->t == J_BOOL || v->t == J_OBJ || v->t == J_ARR) return 0;
	if (v->t == J_NUM) d = v->n;
	else {
		t = unquote_trim(v->s);
		if (!whole_double(t, &d)) return 0;
	}
	if (d != floor(d) || d > 2147483647.0 || d < -2147483648.0) return 0;
	return (int)d;
}
int64_t xj_long(const Json *o, const char *key)
{
	Json *v = xj_opt(o, key);
	int64_t i;
	double d;
	char *t;
	if (!v || v->t == J_BOOL || v->t == J_OBJ || v->t == J_ARR) return 0;
	if (v->t == J_NUM) return f2i(v->n);
	t = unquote_trim(v->s);
	if (parse_i64(t, &i)) return i;
	return whole_double(t, &d) ? f2i(d) : 0;
}
int xj_bool(const Json *o, const char *key)
{
	Json *v = xj_opt(o, key);
	char *t;
	if (!v) return 0;
	if (v->t == J_BOOL) return v->b;
	if (v->t == J_NUM) return v->n != 0;
	if (v->t != J_STR) return 0;
	t = lower(unquote_trim(v->s));
	return !strcmp(t, "true") || !strcmp(t, "1") || !strcmp(t, "yes") || !strcmp(t, "on");
}
int xj_has(const Json *o, const char *key) { return xj_opt(o, key) != NULL; }
int xj_binds_local_address(const Json *o)
{
	char *a = xj_str(o, "sendThrough");
	return *a && strcmp(a, "0.0.0.0") && strcmp(a, "::");
}
int xj_asks_keepalive(const Json *o) { return xj_int(o, "tcpKeepAliveIdle") != 0 || xj_int(o, "tcpKeepAliveInterval") != 0; }
struct StrList xj_str_list(const Json *o, const char *key)
{
	struct StrList out = {0, 0, 0};
	Json *v = xj_opt(o, key);
	size_t i;
	if (!v) return out;
	if (v->t == J_ARR) {
		for (i = 0; i < v->len; i++) {
			char *s = trim(xj_scalar(v->v[i]));
			if (*s) sl_add(&out, s);
		}
		return out;
	}
	if (v->t == J_OBJ) return out;
	{
		const char *s = xj_scalar(v), *p = s, *e;
		do {
			char *item;
			e = strchr(p, ',');
			item = trim(e ? xdupn(p, (size_t)(e - p)) : p);
			if (*item) sl_add(&out, item);
			p = e ? e + 1 : NULL;
		} while (p);
	}
	return out;
}
struct JVec xj_obj_list(const Json *o, const char *key)
{
	struct JVec out = {0, 0, 0};
	Json *a = xj_arr(o, key);
	size_t i;
	if (a) for (i = 0; i < a->len; i++) if (a->v[i]->t == J_OBJ) VPUSH(&out, a->v[i]);
	return out;
}
const char *xj_protocol(const Json *o) { return lower(xj_str(o, "protocol")); }
int xj_truthy(const Json *v)
{
	if (!v || v->t == J_NULL) return 0;
	if (v->t == J_BOOL) return v->b;
	if (v->t == J_NUM) return v->n != 0;
	if (v->t == J_STR) return v->sl > 0;
	return v->len > 0;
}
char *xj_unusable_server(const char *proto, const char *address, int port)
{
	return fmt("the %s outbound has no usable server address (\"%s\", port %d)", proto, address, port);
}
char *xj_missing_credential(const char *proto, const char *credential)
{
	return fmt("the %s outbound has no %s", proto, credential);
}

/* A numeric IPv6 rendering helper: InetAddress.hostAddress uses eight hexadecimal groups. */
static int ipv6_groups(const char *text, unsigned g[8])
{
	char *canon = cv_canonical_ip(text), *copy, *p, *zone;
	int i;
	if (!canon || cv_parse_inet4(text)) return 0;
	zone = strchr(canon, '%'); if (zone) *zone = 0;
	copy = canon;
	for (i = 0; i < 8; i++) {
		p = strchr(copy, ':');
		if (p) *p = 0;
		g[i] = (unsigned)strtoul(copy, NULL, 10);
		copy = p ? p + 1 : copy + strlen(copy);
	}
	return 1;
}
char *xj_client_subnet(const char *raw)
{
	char *text = trim(raw);
	if (!cv_is_ip_literal(text)) return NULL;
	if (cv_parse_inet4(text)) {
		unsigned a, b, c, d;
		if (sscanf(text, "%u.%u.%u.%u", &a, &b, &c, &d) != 4) return NULL;
		return fmt("%u.%u.%u.0/24", a, b, c);
	} else {
		unsigned g[8];
		struct Buf b = {0, 0, 0};
		int i;
		if (!ipv6_groups(text, g)) return NULL;
		for (i = 0; i < 6; i++) { if (i) bputc(&b, ':'); bputs(&b, fmt("%x", g[i])); }
		bputs(&b, ":0:0/96");
		return b.p;
	}
}
int xj_reserved_byte(const Json *v)
{
	if (!v || v->t != J_NUM || v->n != floor(v->n) || v->n < 0 || v->n > 255) return -1;
	return (int)v->n;
}
char *xj_reserved_note(const Json *v)
{
	if (v && v->t == J_NUM)
		return fmt("wireguard reserved holds %s, which is not a byte, so it was dropped", j_to_string(v));
	return xdup("wireguard reserved holds something that is not a byte, so it was dropped");
}
unsigned char *xj_parse_reserved(const Json *raw, size_t *outn, struct XNotes *notes)
{
	unsigned char *out;
	size_t i;
	*outn = 0;
	if (!raw) return NULL;
	if (raw->t == J_ARR) {
		out = xmalloc(raw->len ? raw->len : 1);
		memset(out, 0, raw->len ? raw->len : 1);
		*outn = raw->len;
		if (raw->len != WG_RESERVED_BYTES) return out;
		for (i = 0; i < raw->len; i++) {
			int b = xj_reserved_byte(raw->v[i]);
			if (b < 0) { if (notes) xn_add(notes, xj_reserved_note(raw->v[i])); return NULL; }
			out[i] = (unsigned char)b;
		}
		return out;
	}
	{
		char *text = trim(xj_scalar(raw));
		if (!*text) return NULL;
		out = cv_b64_decode_any(text, outn);
		if (!out && notes) xn_add(notes, xj_reserved_note(raw));
		return out;
	}
}
struct StrList xj_expected_ips(const Json *o)
{
	struct StrList r = xj_str_list(o, "expectedIPs");
	return r.n ? r : xj_str_list(o, "expectIPs");
}
int xj_asks_first_alone(const Json *dns)
{
	Json *servers;
	size_t i;
	if (xj_bool(dns, "disableFallback")) return 1;
	servers = xj_arr(dns, "servers");
	if (!servers || !servers->len) return 0;
	for (i = 0; i < servers->len; i++) {
		Json *s = servers->v[i];
		if (s->t != J_OBJ || !xj_bool(s, "skipFallback")) return 0;
	}
	return 1;
}
char *xj_first_server(const Json *dns)
{
	Json *a = xj_arr(dns, "servers"), *first;
	if (!a || !a->len) return xdup("");
	first = a->v[0];
	if (first->t == J_OBJ) return xj_str(first, "address");
	return first->t == J_STR ? trim(first->s) : xdup("");
}
char *xj_first_server_note(const char *raw)
{
	return fmt("dns server \"%s\" is the only one Xray asks about a name no domains match, and it cannot be the default here, so the default is chosen as when Xray moves on", raw);
}
const char XJ_FINAL_QUERY_FILTER_REASON[] = "with finalQuery Xray asks no server after this one, so a failed answer returns nothing, which has no form here, and the answer is taken as it comes";
char *xj_first_alone_filter_reason(int first)
{
	return xdup(first ? "Xray asks this server alone about a name no domains match and returns nothing for an answer that fails it, which has no form here, so the answer is taken as it comes" :
		"Xray asks only its first server about a name no domains match, so it never decides");
}
char *xj_unreadable_client_ip(const char *field, const char *raw)
{
	return fmt("%s \"%s\" is not an address - Xray sends only an address as the client subnet - so it was dropped", field, raw);
}
const char XJ_MISSING_HYSTERIA2_PASSWORD_REFUSAL[] = "the hysteria2 outbound has no password (Xray keeps it in streamSettings.hysteriaSettings.auth)";
const char XJ_MISSING_SS_METHOD_REFUSAL[] = "shadowsocks method is empty, and Xray has no default for it";
const char XJ_UNUSED_VLESS_SEED[] = "vless settings.seed is read by Xray but never used, so it does nothing, in Xray as here";
const char XJ_WIREGUARD_ASSUMED_ADDRESS[] = "10.0.0.2/32";

char *xj_chain_tag(const Json *outbound)
{
	char *tag = xj_str(xj_obj(outbound, "proxySettings"), "tag");
	return *tag ? tag : xj_str(xj_obj(xj_obj(outbound, "streamSettings"), "sockopt"), "dialerProxy");
}
char *xj_chain_conflict_note(const Json *outbound)
{
	char *by_tag = xj_str(xj_obj(outbound, "proxySettings"), "tag");
	char *by_sock = xj_str(xj_obj(xj_obj(outbound, "streamSettings"), "sockopt"), "dialerProxy");
	if (!*by_tag || !*by_sock) return NULL;
	return fmt("proxySettings.tag and sockopt.dialerProxy both name a chain - Xray refuses the configuration over it - so proxySettings.tag \"%s\" was followed", by_tag);
}
static Json *tagged(const struct JVec *list, const char *tag)
{
	size_t i;
	for (i = list->n; i > 0; i--) {
		char *t = xj_str(list->v[i - 1], "tag");
		if (*t && !strcmp(t, tag)) return list->v[i - 1];
	}
	return NULL;
}
char *xj_dead_chain_reason(const Json *outbound, const struct JVec *outbounds)
{
	struct JVec passed = {0, 0, 0};
	char *first = xj_chain_tag(outbound), *via = first, *never;
	size_t i;
	if (!*first) return NULL;
	never = fmt("its chain through \"%s\" never connects in Xray:", first);
	VPUSH(&passed, (Json *)outbound);
	for (;;) {
		Json *next = tagged(outbounds, via);
		const char *proto;
		if (!next) return fmt("%s \"%s\" is no outbound here", never, via);
		proto = xj_protocol(next);
		if (strcmp(proto, "freedom") && !in_list(proto, XS_PROTOCOLS_PROXY)) return fmt("%s \"%s\" is a %s outbound", never, via, proto);
		if (strcmp(proto, "freedom") && xs_security_refusal(xj_obj(next, "streamSettings"))) return fmt("%s \"%s\" is refused itself", never, via);
		for (i = 0; i < passed.n; i++) if (passed.v[i] == next) return fmt("%s it comes back round", never);
		VPUSH(&passed, next);
		via = xj_chain_tag(next);
		if (!*via) return NULL;
	}
}

int xj_credentialed_server(const Json *settings, struct CredentialedServer *out)
{
	Json *server, *user, *users;
	memset(out, 0, sizeof *out);
	if (!settings) return 0;
	server = j_arr_obj(j_get(settings, "servers"), 0);
	if (!server) {
		const char *u;
		if (!*xj_str(settings, "address")) return 0;
		out->address = xdup(j_opt_str(settings, "address", ""));
		out->port = (int)j_opt_int(settings, "port", 0);
		u = j_opt_str(settings, "user", "");
		out->username = xdup(u);
		out->has_user = *u != 0;
		out->password = xdup(out->has_user ? j_opt_str(settings, "pass", "") : "");
		return 1;
	}
	users = j_get(server, "users");
	user = j_arr_obj(users, 0);
	out->address = xdup(j_opt_str(server, "address", ""));
	out->port = (int)j_opt_int(server, "port", 0);
	out->username = xdup(user ? j_opt_str(user, "user", "") : "");
	out->password = xdup(user ? j_opt_str(user, "pass", "") : "");
	out->has_user = users && users->t == J_ARR && users->len > 0;
	return 1;
}
static int cmp_cstr(const void *a, const void *b) { return strcmp(*(char *const *)a, *(char *const *)b); }
char *xj_dns_outbound_note(const Json *outbound)
{
	Json *settings = xj_obj(outbound, "settings");
	struct StrList keys = {0, 0, 0};
	size_t i;
	if (!settings) return NULL;
	for (i = 0; i < settings->len; i++) if (strcmp(settings->k[i], "userLevel")) sl_add(&keys, settings->k[i]);
	if (!keys.n) return NULL;
	qsort(keys.v, keys.n, sizeof *keys.v, cmp_cstr);
	return fmt("%s of the dns outbound have no form in the core's own DNS handling, so they were dropped", sl_join(&keys, ", "));
}

static const char *flat_list(const char *proto)
{
	if (!strcmp(proto, "vless") || !strcmp(proto, "vmess")) return "vnext";
	if (!strcmp(proto, "trojan") || !strcmp(proto, "shadowsocks") || !strcmp(proto, "http") || !strcmp(proto, "socks")) return "servers";
	return NULL;
}
int xj_core_shaped(const Json *outbound)
{
	const char *p = xj_protocol(outbound);
	return !xj_obj(outbound, "settings") && *xj_str(outbound, "server") &&
		(!strcmp(p, "vless") || !strcmp(p, "trojan") || !strcmp(p, "hysteria2"));
}
static char *core_stream_block(const Json *outbound, const char *proto)
{
	Json *stream;
	if (strcmp(proto, "vmess") && strcmp(proto, "vless") && strcmp(proto, "trojan")) return NULL;
	char *transport;
	if (strcmp(proto, "vmess") && strcmp(proto, "vless") && strcmp(proto, "trojan")) return NULL;
	stream = xj_obj(outbound, "streamSettings");
	if (xj_bool(xj_obj(outbound, "tls"), "enabled") && !strcmp(xs_security(stream), "none"))
		return fmt("its TLS is in a tls block as sing-box writes it, which no mode translates for %s, and without it the node would connect without TLS", proto);
	transport = xj_str(xj_obj(outbound, "transport"), "type");
	if (!strcasecmp(transport, "tcp") || !strcasecmp(transport, "raw")) transport = xdup("");
	if (*transport && !strcmp(xs_network(stream), "tcp"))
		return fmt("its transport is in a transport block as sing-box writes it, which no mode translates, and without it the node would connect over raw TCP rather than %s", transport);
	return NULL;
}
static Json *core_as_xray(const Json *outbound)
{
	Json *read, *server, *settings;
	const char *proto = xj_protocol(outbound);
	size_t i;
	static const char *const hyfields[] = {"password","up_mbps","down_mbps","obfs","tls","hop_interval",NULL};
	if (!xj_core_shaped(outbound) || core_stream_block(outbound, proto)) return (Json *)outbound;
	read = j_clone(outbound);
	server = j_obj();
	j_set(server, "address", j_get(read, "server") ? j_clone(j_get(read, "server")) : j_null()); j_remove(read, "server");
	j_set(server, "port", j_get(read, "server_port") ? j_clone(j_get(read, "server_port")) : j_null()); j_remove(read, "server_port");
	settings = j_obj();
	if (!strcmp(proto, "vless")) {
		Json *user = j_obj(), *users = j_arr(), *vnext = j_arr();
		Json *enc = j_get(read, "encryption");
		j_set(user, "id", j_get(read, "uuid") ? j_clone(j_get(read, "uuid")) : j_null()); j_remove(read, "uuid");
		j_set(user, "flow", j_get(read, "flow") ? j_clone(j_get(read, "flow")) : j_null()); j_remove(read, "flow");
		j_set(user, "encryption", enc ? j_clone(enc) : j_str("none")); j_remove(read, "encryption");
		j_push(users, user); j_set(server, "users", users); j_push(vnext, server); j_set(settings, "vnext", vnext);
	} else if (!strcmp(proto, "trojan")) {
		Json *servers = j_arr();
		j_set(server, "password", j_get(read, "password") ? j_clone(j_get(read, "password")) : j_null()); j_remove(read, "password");
		j_push(servers, server); j_set(settings, "servers", servers);
	} else {
		Json *ports = j_get(read, "server_ports");
		struct Buf hops = {0, 0, 0};
		for (i = 0; hyfields[i]; i++) {
			Json *v = j_get(read, hyfields[i]);
			j_set(server, hyfields[i], v ? j_clone(v) : j_null());
			j_remove(read, hyfields[i]);
		}
		if (ports && ports->t != J_NULL) {
			if (ports->t == J_ARR) {
				for (i = 0; i < ports->len; i++) { if (i) bputc(&hops, ','); bputs(&hops, xj_scalar(ports->v[i])); }
			} else bputs(&hops, xj_scalar(ports));
		}
		j_remove(read, "server_ports");
		if (hops.n) {
			char *h = hops.p;
			for (i = 0; h[i]; i++) if (h[i] == ':') h[i] = '-';
			j_set(server, "ports", j_str(h));
		}
		{
			int low = xh_duration_seconds(xj_str(server, "hop_interval"));
			int high = xh_duration_seconds(xj_str(read, "hop_interval_max"));
			if (low >= 0 && high > low) j_set(server, "hop_interval", j_str(fmt("%d-%d", low, high)));
		}
		settings = server;
	}
	j_set(read, "settings", settings);
	return read;
}
Json *xj_as_read(const Json *outbound)
{
	Json *written = core_as_xray(outbound), *read = written, *settings, *stream;
	const char *list = flat_list(xj_protocol(written));
	char *method;
	settings = j_opt_obj(written, "settings");
	if (list && settings && *xj_str(settings, "address") && j_has(settings, list)) {
		read = j_clone(written);
		j_remove(j_get(read, "settings"), list);
	}
	stream = j_opt_obj(written, "streamSettings");
	method = xj_str(stream, "method");
	if (*method) {
		if (read == written) read = j_clone(written);
		stream = j_get(read, "streamSettings");
		j_set(stream, "network", j_str(method));
		j_remove(stream, "method");
	}
	return read;
}
static int xray_whole(const Json *outbound)
{
	Json *settings = xj_obj(outbound, "settings");
	const char *proto = xj_protocol(outbound);
	if (!settings) return 0;
	if (xj_has(settings, "address") && !*xj_str(settings, "address")) return 0;
	if (!strcmp(proto, "vmess") || !strcmp(proto, "vless")) {
		struct XEndpoints e = xj_endpoints(settings);
		return e.n && *e.v[0].address && e.v[0].port >= 1 && e.v[0].port <= 65535 && *xj_str(e.v[0].user, "id");
	}
	if (!strcmp(proto, "trojan")) {
		struct JVec s = xj_servers(settings, "address", NULL);
		return s.n && *xj_str(s.v[0], "address") && xj_int(s.v[0], "port") >= 1 && xj_int(s.v[0], "port") <= 65535 && *xj_str_raw(s.v[0], "password");
	}
	return 0;
}
char *xj_core_block_of(const Json *outbound)
{
	const char *proto = xj_protocol(outbound);
	if (!*proto) proto = lower(xj_str(outbound, "type"));
	if (!strcmp(proto, "hysteria2")) {
		Json *settings = xj_obj(outbound, "settings"), *block;
		struct HysteriaTls tls;
		int trusted;
		if (!settings) return NULL;
		block = xj_obj(settings, "tls");
		trusted = xj_str_list(block, "certificate").n || *xj_str(block, "certificate_path") ||
			xj_str_list(block, "certificate_sha256").n || xj_str_list(block, "certificate_public_key_sha256").n;
		tls = xh_tls(settings, xj_obj(outbound, "streamSettings"));
		if (!trusted || tls.insecure || (tls.pin && *tls.pin)) return NULL;
		return xdup("its tls block names a CA or pin of its own as sing-box writes it, which no mode translates for hysteria2, and without it the server would be checked against the system's roots");
	}
	if (xray_whole(outbound)) return NULL;
	return core_stream_block(outbound, proto);
}
char *xj_ignored_server_list_note(const Json *outbound)
{
	const char *list = flat_list(xj_protocol(outbound));
	Json *settings;
	if (!list) return NULL;
	settings = j_opt_obj(outbound, "settings");
	if (!settings || !*xj_str(settings, "address") || !xj_obj_list(settings, list).n) return NULL;
	return fmt("settings.%s is not read by Xray when an address is written beside it, so that address was used", list);
}
static Json *with_settings(const Json *outbound, Json *settings)
{
	Json *copy = j_clone(outbound);
	j_set(copy, "settings", settings);
	return copy;
}
struct JVec xj_expand_endpoints(const Json *original)
{
	struct JVec out = {0, 0, 0};
	Json *outbound = xj_as_read(original), *settings = j_opt_obj(outbound, "settings"), *list;
	size_t i, j;
	if (!settings) { VPUSH(&out, outbound); return out; }
	list = j_opt_arr(settings, "vnext");
	if (list && list->len) {
		for (i = 0; i < list->len; i++) {
			Json *entry = j_arr_obj(list, i), *users;
			size_t count;
			if (!entry) continue;
			users = j_opt_arr(entry, "users");
			count = users && users->len ? users->len : 1;
			for (j = 0; j < count; j++) {
				Json *one_entry = j_clone(entry), *one_settings = j_clone(settings), *one_list = j_arr();
				if (users && users->len) {
					Json *one_users = j_arr(), *u = j_arr_obj(users, j);
					j_push(one_users, u ? u : j_obj());
					j_set(one_entry, "users", one_users);
				}
				j_push(one_list, one_entry); j_set(one_settings, "vnext", one_list);
				VPUSH(&out, with_settings(outbound, one_settings));
			}
		}
		if (out.n <= 1) { out.n = 0; VPUSH(&out, outbound); }
		return out;
	}
	list = j_opt_arr(settings, "servers");
	if (list && list->len > 1) {
		for (i = 0; i < list->len; i++) {
			Json *one = j_arr_obj(list, i), *one_settings, *one_list;
			if (!one) continue;
			one_settings = j_clone(settings); one_list = j_arr();
			j_push(one_list, one); j_set(one_settings, "servers", one_list);
			VPUSH(&out, with_settings(outbound, one_settings));
		}
		if (out.n <= 1) { out.n = 0; VPUSH(&out, outbound); }
		return out;
	}
	VPUSH(&out, outbound);
	return out;
}

static const struct { const char *name, *value; } strategies[] = {
	{"AsIs",""},{"UseIP","prefer_ipv4"},{"UseIPv4","ipv4_only"},{"UseIPv4v6","prefer_ipv4"},
	{"UseIPv6","ipv6_only"},{"UseIPv6v4","prefer_ipv6"},{"ForceIP","prefer_ipv4"},
	{"ForceIPv4","ipv4_only"},{"ForceIPv4v6","prefer_ipv4"},{"ForceIPv6","ipv6_only"},
	{"ForceIPv6v4","prefer_ipv6"},{"IPIfNonMatch","prefer_ipv4"},{"IPOnDemand","prefer_ipv4"},{NULL,NULL}
};
char *xj_domain_strategy_name(const char *name)
{
	char *trimmed = trim(name);
	struct Buf b = {0, 0, 0};
	size_t i;
	for (i = 0; trimmed[i]; i++) {
		if ((unsigned char)trimmed[i] == 0xc4 && (unsigned char)trimmed[i + 1] == 0xb0) { bputc(&b, 'i'); i++; }
		else bputc(&b, (char)(trimmed[i] >= 'A' && trimmed[i] <= 'Z' ? trimmed[i] + 32 : trimmed[i]));
	}
	for (i = 0; strategies[i].name; i++) if (!strcasecmp(strategies[i].name, b.p ? b.p : "")) return xdup(strategies[i].name);
	return trimmed;
}
const char *xj_domain_strategy(const char *name)
{
	char *canonical = xj_domain_strategy_name(name);
	size_t i;
	for (i = 0; strategies[i].name; i++) if (!strcmp(canonical, strategies[i].name)) return strategies[i].value;
	return NULL;
}
int xj_routing_resolves(const char *domain_strategy)
{
	char *name = xj_domain_strategy_name(domain_strategy);
	return !strcmp(name, "IPIfNonMatch") || !strcmp(name, "IPOnDemand");
}
char *xj_balancer_note(const Json *balancer, const char *core, const char *group)
{
	char *named = xj_str(xj_obj(balancer, "strategy"), "type"), *fastest = fmt("it became a %s group that picks the fastest node", group);
	if (!*named) return fmt("names no strategy, so it ran Xray's default, random, which spreads traffic; %s", fastest);
	if (!strcasecmp(named, "random") || !strcasecmp(named, "roundrobin")) return fmt("uses the %s strategy, which spreads traffic; %s", named, fastest);
	if (!strcasecmp(named, "leastload")) return fmt("picks by load, which %s does not measure; it became a %s group that picks by latency instead", core, group);
	if (!strcasecmp(named, "leastping")) return NULL;
	return fmt("names the strategy \"%s\", which Xray does not have - it refuses such a configuration - so the balancer never ran; %s", named, fastest);
}
struct XProbe xj_probe(const Json *config)
{
	struct XProbe p = {xdup(""), 0, 0};
	Json *burst = xj_obj(xj_obj(config, "burstObservatory"), "pingConfig"), *plain;
	const char *interval;
	if (burst) {
		p.url = xj_str(burst, "destination"); interval = xj_str(burst, "interval");
	} else {
		plain = xj_obj(config, "observatory");
		if (!plain) return p;
		p.url = xj_str(plain, "probeURL"); interval = xj_str(plain, "probeInterval");
	}
	p.interval = xh_duration_seconds(interval);
	p.has_interval = p.interval >= 0;
	if (!p.has_interval) p.interval = 0;
	return p;
}
const char *xj_vmess_security(const Json *holder)
{
	Json *v = xj_opt(holder, "security");
	char *raw = v && v->t == J_STR ? lower(v->s) : xdup("");
	return !strcmp(raw, "aes-128-gcm") || !strcmp(raw, "chacha20-poly1305") || !strcmp(raw, "auto") ? raw : "auto";
}
char *xj_vmess_security_note(const Json *holder)
{
	Json *v = xj_opt(holder, "security");
	char *written = v && v->t == J_STR ? trim(v->s) : xdup(""), *low = lower(written);
	if (!*written || !strcmp(low, xj_vmess_security(holder))) return NULL;
	return fmt("vmess security \"%s\" runs as auto: %s", written,
		!strcmp(low, "none") || !strcmp(low, "zero") ? "an up-to-date Xray server refuses it from a client" : "Xray knows no such security");
}
char *xj_vmess_alterid_note(const Json *holder)
{
	int written = xj_int(holder, "alterId");
	if (!written) written = xj_int(holder, "alter_id");
	if (written <= 0) return NULL;
	return fmt("vmess alterId %d asks for the legacy header, which Xray dropped in 1.8.3 for AEAD alone, on its server as on its client; 0 was written", written);
}
struct JVec xj_servers(const Json *settings, ...)
{
	struct JVec out = xj_obj_list(settings, "servers");
	va_list ap;
	const char *key;
	int named = 0;
	if (out.n || !settings) return out;
	va_start(ap, settings);
	while ((key = va_arg(ap, const char *)) != NULL) if (*xj_str(settings, key)) { named = 1; break; }
	va_end(ap);
	if (*xj_str(settings, "password")) named = 1;
	if (named) VPUSH(&out, (Json *)settings);
	return out;
}
struct JVec xj_ss_servers(const Json *outbound)
{
	Json *settings = xj_obj(outbound, "settings");
	struct JVec out = xj_servers(settings ? settings : outbound, "address", "server", NULL);
	if (!out.n && j_has(outbound, "server")) VPUSH(&out, (Json *)outbound);
	return out;
}
Json *xj_with_outbounds(const Json *config)
{
	Json *single, *copy, *list;
	if (xj_arr(config, "outbounds")) return (Json *)config;
	single = xj_obj(config, "outbound");
	if (!single) return (Json *)config;
	copy = j_clone(config); j_remove(copy, "outbound");
	list = j_arr(); j_push(list, single); j_set(copy, "outbounds", list);
	return copy;
}
struct XEndpoints xj_endpoints(const Json *settings)
{
	struct XEndpoints out = {0, 0, 0};
	struct JVec servers = xj_obj_list(settings, "vnext");
	size_t i, j;
	for (i = 0; i < servers.n; i++) {
		struct JVec users = xj_obj_list(servers.v[i], "users");
		if (!users.n) VPUSH(&out, ((struct XEndpoint){xj_str(servers.v[i],"address"),xj_int(servers.v[i],"port"),j_obj()}));
		for (j = 0; j < users.n; j++) VPUSH(&out, ((struct XEndpoint){xj_str(servers.v[i],"address"),xj_int(servers.v[i],"port"),users.v[j]}));
	}
	if (!out.n && settings && (*xj_str(settings, "address") || *xj_str(settings, "id")))
		VPUSH(&out, ((struct XEndpoint){xj_str(settings,"address"),xj_int(settings,"port"),(Json *)settings}));
	return out;
}

/* XrayNames.kt */
char *xj_labelled_name(const char *label, const char *tag, int single_proxy)
{
	if (!*label) return xdup("");
	return single_proxy || !*tag ? xdup(label) : fmt("%s #%s", label, tag);
}
char *xj_config_label(const Json *cfg) { return xj_str_of(cfg, "remarks", "remark", "name", "ps", "tag", NULL); }
int xj_non_proxy(const char *proto)
{
	return !*proto || !strcmp(proto,"freedom") || !strcmp(proto,"blackhole") || !strcmp(proto,"dns") || !strcmp(proto,"loopback");
}
int xj_proxy_count(const Json *outbounds)
{
	int count = 0;
	size_t i;
	if (!outbounds || outbounds->t != J_ARR) return 0;
	for (i = 0; i < outbounds->len; i++) if (outbounds->v[i]->t == J_OBJ) {
		const char *p = j_opt_str(outbounds->v[i], "protocol", NULL);
		if (!p) p = j_opt_str(outbounds->v[i], "type", "");
		if (!xj_non_proxy(lower(trim(p)))) count++;
	}
	return count;
}
char *xj_address_name(const char *proto, const char *host, int port)
{
	char *bare = cv_strip_brackets(host), *shown = strchr(bare, ':') ? fmt("[%s]", bare) : bare;
	if (!*shown) return xdup(proto);
	return port > 0 ? fmt("%s-%s:%d", proto, shown, port) : fmt("%s-%s", proto, shown);
}
char *xj_meaningful_tag(const char *tag)
{
	static const char *const generic[] = {"proxy","proxies","out","outbound","default","direct","block","blocked","agentout","main","node",NULL};
	char *t = trim(tag), *l = lower(t);
	size_t i;
	if (!*t) return xdup("");
	for (i = 0; generic[i]; i++) if (!strcmp(l, generic[i])) return xdup("");
	return t;
}
static long un_find(const struct UniqueNames *u, const char *name)
{
	size_t i;
	for (i = 0; i < u->n; i++) if (!strcmp(u->name[i], name)) return (long)i;
	return -1;
}
void un_reserve(struct UniqueNames *u, const char *name)
{
	long at = un_find(u, name);
	if (at < 0) {
		size_t nc = u->cap, cc = u->cap;
		u->name = vec_room(u->name, u->n, &nc, sizeof *u->name);
		u->count = vec_room(u->count, u->n, &cc, sizeof *u->count);
		u->cap = nc; u->name[u->n] = xdup(name); u->count[u->n] = 1; u->n++;
	} else u->count[at] = 1;
}
char *un_take(struct UniqueNames *u, const char *candidate)
{
	long at = un_find(u, candidate);
	int suffix;
	if (at < 0) { un_reserve(u, candidate); return xdup(candidate); }
	suffix = u->count[at];
	for (;;) {
		char *next = fmt("%s #%d", candidate, ++suffix);
		if (un_find(u, next) < 0) {
			u->count[at] = suffix;
			un_reserve(u, next);
			return next;
		}
	}
}
#endif
