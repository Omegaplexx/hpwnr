#include "hpwnr.h"

#ifndef HPWNR_NO_URI
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include "convert.h"
#include "xray.h"

struct KV { const char *k; const char *v; };
#define KV_MAX 48

/* ---------- URL encoding and query helpers ---------- */

/* like Java URLEncoder: [A-Za-z0-9.*_-] stay, space is '+' (%20 in remarks), the rest %XX per byte */
static char *url_enc(const char *s, int remarks)
{
	static const char hx[] = "0123456789ABCDEF";
	struct Buf b = {0, 0, 0};
	for (; *s; s++) {
		unsigned char c = (unsigned char)*s;
		if (c == 0xC0) { bputs(&b, "%00"); s++; continue; }
		if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '-' ||
			c == '*' || c == '_') {
			bputc(&b, (char)c);
		} else if (c == ' ') {
			if (remarks) bputs(&b, "%20");
			else bputc(&b, '+');
		} else {
			bputc(&b, '%');
			bputc(&b, hx[c >> 4]);
			bputc(&b, hx[c & 15]);
		}
	}
	return b.p ? b.p : xdup("");
}

static void query_add(struct Buf *q, const char *key, const char *value)
{
	if (value && *value) {
		bputc(q, '&'); bputs(q, key); bputc(q, '='); bputs(q, url_enc(value, 0));
	}
}

static Json *xhttp_uri_extra(const Json *source)
{
	Json *nested = xj_obj(source, "extra");
	Json *extra = j_clone(nested ? nested : source);
	static const char *const separate[] = {"host", "path", "mode", "extra"};
	size_t i;
	for (i = 0; i < sizeof separate / sizeof *separate; i++) j_remove(extra, separate[i]);
	{
		Json *padding = j_get(extra, "xPaddingBytes");
		if (padding && padding->t == J_NUM) {
			char *number = j_compact(padding);
			j_set(extra, "xPaddingBytes", j_str(number));
		}
	}
	return extra;
}

static int uri_pin_count(const char *pins)
{
	int count = 0;
	const char *p = pins ? pins : "";
	while (*p) {
		const char *end = strchr(p, ',');
		char *part = trim(end ? xdupn(p, (size_t)(end - p)) : p);
		if (*part) count++;
		if (!end) break;
		p = end + 1;
	}
	return count;
}

static char *hysteria2_uri_pin(const Json *settings, const Json *stream)
{
	Json *own = xj_obj(settings, "tls"), *tls = xj_obj(stream, "tlsSettings");
	char *pin = xj_str_of(own, "pinSHA256", "pinnedPeerCertSha256", NULL);
	struct StrList values;
	if (*pin) return pin;
	values = xj_str_list(own, "pinnedPeerCertSha256");
	if (values.n) return sl_join(&values, ",");
	values = xj_str_list(tls, "pinnedPeerCertSha256");
	return values.n ? sl_join(&values, ",") : xdup("");
}

/* The Hysteria 2 URI has one obfuscator and one TLS pin field, not Xray's layer/list forms. */
static int hysteria2_uri_refused(const Json *outbound)
{
	Json *settings = xj_obj(outbound, "settings"), *stream = xj_obj(outbound, "streamSettings");
	Json *finalmask = xj_obj(stream, "finalmask");
	Json *udp = j_get(finalmask, "udp");
	char *pin;
	if (strcmp(xj_protocol(outbound), "hysteria2") && !xh_is_hysteria2(settings, stream)) return 0;
	pin = hysteria2_uri_pin(settings, stream);
	if (uri_pin_count(pin) > 1) return 1;
	if (udp && (udp->t != J_ARR || udp->len > 1)) return 1;
	if (udp && udp->len) {
		Json *mask = udp->v[0], *mask_settings;
		if (!mask || mask->t != J_OBJ) return 1;
		mask_settings = xj_obj(mask, "settings");
		const char *type = xj_str(mask, "type");
		if (!strcasecmp(type, "salamander")) {
			struct XRange packet = xj_range(mask_settings, "packetSize");
			if (packet.set && packet.to > 0) return 1;
		} else if (strcasecmp(type, "udphop")) return 1;
	}
	return 0;
}

/* URI authorities are ASCII and use brackets around IPv6 literals. */
#define uri_host xs_uri_host

static int uri_usable_host(const char *address)
{
	char *host = uri_host(address);
	size_t i, n = strlen(host);
	if (!n) return 0;
	if (*host == '[') {
		if (n <= 2 || host[n - 1] != ']') return 0;
		for (i = 1; i + 1 < n; i++) if (!isdig((unsigned char)host[i]) && !strchr("abcdefABCDEF:.%", host[i])) return 0;
	} else for (i = 0; i < n; i++) {
		unsigned char c = (unsigned char)host[i];
		if (c < 128 && !isalnum_(c) && !strchr("-._", c)) return 0;
	}
	return 1;
}

static void set_kv(struct KV *q, size_t *nq, const char *k, const char *v)
{
	size_t i;
	for (i = 0; i < *nq; i++) if (!strcmp(q[i].k, k)) { q[i].v = v; return; }
	if (*nq == KV_MAX) return;
	q[*nq].k = k;
	q[*nq].v = v;
	(*nq)++;
}

static char *query_string(struct KV *q, size_t nq)
{
	struct Buf b = {0, 0, 0};
	size_t i, j;
	for (i = 1; i < nq; i++) {
		struct KV t = q[i];
		for (j = i; j > 0 && strcmp(q[j - 1].k, t.k) > 0; j--) q[j] = q[j - 1];
		q[j] = t;
	}
	for (i = 0; i < nq; i++) {
		bputc(&b, i ? '&' : '?');
		bputs(&b, q[i].k);
		bputc(&b, '=');
		bputs(&b, url_enc(q[i].v, 0));
	}
	return b.p ? b.p : xdup("");
}

/* ---------- JSON outbound to proxy link ---------- */

static Json *first_el(const Json *arr) { return arr && arr->t == J_ARR && arr->len ? arr->v[0] : NULL; }

static Json *first_obj(const Json *arr)
{
	Json *f = first_el(arr);
	return f && f->t == J_OBJ ? f : NULL;
}

static Json *nested_first(const Json *ob, const char *key, const char *arr)
{
	Json *o = j_opt_obj(ob, key);
	return o ? first_obj(j_opt_arr(o, arr)) : NULL;
}

static int is_shadowsocks(const Json *obj)
{
	Json *settings, *servers, *s;
	if (j_has(obj, "server") && j_has(obj, "server_port") && j_has(obj, "password") && j_has(obj, "method")) return 1;
	settings = j_opt_obj(obj, "settings");
	servers = settings ? j_opt_arr(settings, "servers") : NULL;
	s = first_el(servers);
	return s && j_has(s, "address") && j_has(s, "port") && j_has(s, "password") && j_has(s, "method");
}

static char *build_vless(const Json *ob, const char *rem)
{
	struct XEndpoints endpoints = xj_endpoints(xj_obj(ob, "settings"));
	Json *u = endpoints.n ? endpoints.v[0].user : NULL;
	Json *ss = j_opt_obj(ob, "streamSettings"), *rs = ss ? j_opt_obj(ss, "realitySettings") : NULL, *tls;
	const char *id, *address;
	int64_t port;
	if (!u) return NULL;
	id = xj_str_raw(u, "id");
	address = endpoints.v[0].address;
	port = endpoints.v[0].port;
	if (port < 1 || port > 65535 || !*id || !uri_usable_host(address)) return NULL;
	if (ss && (xs_security_refusal(ss) || xs_flow_refusal(j_opt_str(u, "flow", ""),
		j_opt_str(u, "encryption", ""), ss) || xs_mask_refusal(ob, 1))) return NULL;
	if (xs_encryption_refusal(xj_str(u, "encryption"))) return NULL;
	{
		char *host = uri_host(address), *result;
		struct Buf query = {0};
		const char *network = xs_network(ss);
		const char *security = xs_security(ss);
		Json *secured = !strcmp(security, "reality") ? rs : xs_tls(ss);
		const char *sni = rs && !strcmp(security, "reality") ? xs_reality_sni(rs) : xj_str(secured, "serverName");
		if (!*sni && !strcmp(security, "tls") && (!strcmp(network, "ws") || !strcmp(network, "httpupgrade"))) {
			Json *transport = !strcmp(network, "ws") ? xs_ws(ss) : xj_obj(ss, "httpupgradeSettings");
			const char *host = xj_str(transport, "host");
			if (!*host) host = xs_header_host(transport);
			if (host && *host && !xs_same_name_sent(host, address)) sni = cv_strip_brackets(uri_host(address));
		}
		bputs(&query, "?encryption="); bputs(&query, url_enc(j_opt_str(u, "encryption", "none"), 0));
		bputs(&query, "&flow="); bputs(&query, url_enc(j_opt_str(u, "flow", ""), 0));
		bputs(&query, "&fp="); bputs(&query, url_enc(xj_str(secured, "fingerprint"), 0));
		bputs(&query, "&pbk="); bputs(&query, url_enc(rs ? xs_reality_public_key(rs) : "", 0));
		bputs(&query, "&security="); bputs(&query, url_enc(security, 0));
		bputs(&query, "&sid="); bputs(&query, url_enc(rs ? xs_reality_short_id(rs) : "", 0));
		bputs(&query, "&sni="); bputs(&query, url_enc(sni, 0));
		bputs(&query, "&type="); bputs(&query, url_enc(network, 0));
		if (ss) {
			Json *transport = NULL;
			if (!strcmp(network, "ws")) transport = xs_ws(ss);
			else if (!strcmp(network, "httpupgrade")) transport = xj_obj(ss, "httpupgradeSettings");
			else if (!strcmp(network, "grpc")) transport = xs_grpc(ss);
			else if (!strcmp(network, "xhttp")) transport = xs_xhttp(ss);
			if (transport) {
				const char *path = xj_str(transport, "path"), *transport_host = xj_str(transport, "host");
				if (!*transport_host) transport_host = xs_header_host(transport);
				query_add(&query, "path", path);
				query_add(&query, "host", transport_host);
				if (!strcmp(network, "grpc")) {
					query_add(&query, "serviceName", xj_str(transport, "serviceName"));
					if (xj_bool(transport, "multiMode")) query_add(&query, "mode", "multi");
				} else if (!strcmp(network, "xhttp")) {
					query_add(&query, "mode", xj_str(transport, "mode"));
					{
						Json *source = xj_obj(ss, "xhttpSettings");
						if (!source) source = xj_obj(ss, "splithttpSettings");
						Json *extra = source ? xhttp_uri_extra(source) : NULL;
						if (extra && extra->len) { char *text = j_compact(extra); query_add(&query, "extra", text); }
					}
				}
			}
			tls = xs_tls(ss);
			if (tls && !strcmp(security, "tls")) {
				struct StrList pins = xj_str_list(tls, "pinnedPeerCertSha256");
				struct StrList names = xs_verify_peer_cert_names(tls);
				struct StrList alpn = xj_str_list(tls, "alpn");
				if (alpn.n) query_add(&query, "alpn", sl_join(&alpn, ","));
				if (xj_bool(tls, "allowInsecure")) query_add(&query, "allowInsecure", "1");
				if (pins.n) query_add(&query, "pcs", sl_join(&pins, ","));
				if (names.n) query_add(&query, "vcn", sl_join(&names, ","));
				query_add(&query, "ech", xj_str(tls, "echConfigList"));
			}
			if (rs && !strcmp(security, "reality")) {
				query_add(&query, "pqv", xj_str(rs, "mldsa65Verify"));
				query_add(&query, "spx", xj_str(rs, "spiderX"));
				query_add(&query, "support-x25519mlkem768", "true");
			}
			{
				Json *fm = j_opt_obj(ss, "finalmask");
				if (fm) { char *text = j_compact(fm); query_add(&query, "fm", text); }
			}
		}
		result = fmt("vless://%s@%s:%s%s#%s", url_enc(id, 0), host, i64s(port), query.p ? query.p : "", url_enc(rem, 1));
		xfree(host);
		return result;
	}
}

static const char *final_rem(const Json *ob, int with_tag, const char *rem)
{
	if (with_tag && j_has(ob, "tag")) return j_get_str(ob, "tag");
	if (j_has(ob, "remarks")) return j_get_str(ob, "remarks");
	return rem;
}

/* Shared link fields: never emit TLS/REALITY or a transport without its dial settings. */
static void stream_query(const Json *stream, struct KV *q, size_t *nq, int mirror_sni)
{
	const char *net = xs_network(stream), *security = xs_security(stream);
	Json *tls = !strcmp(security, "reality") ? xj_obj(stream, "realitySettings") : xs_tls(stream);
	Json *transport = NULL;
	struct StrList values;
	set_kv(q, nq, "type", net); set_kv(q, nq, "security", security);
	if (tls && strcmp(security, "none")) {
		const char *sni = !strcmp(security, "reality") ? xs_reality_sni(tls) : xj_str(tls, "serverName");
		if (*sni) { set_kv(q, nq, "sni", sni); if (mirror_sni) set_kv(q, nq, "host", sni); }
		if (*xj_str(tls, "fingerprint")) set_kv(q, nq, "fp", xj_str(tls, "fingerprint"));
		values = xj_str_list(tls, "alpn"); if (values.n) set_kv(q, nq, "alpn", sl_join(&values, ","));
		if (xj_bool(tls, "allowInsecure")) set_kv(q, nq, "allowInsecure", "1");
		values = xj_str_list(tls, "pinnedPeerCertSha256"); if (values.n) set_kv(q, nq, "pcs", sl_join(&values, ","));
		values = xs_verify_peer_cert_names(tls); if (values.n) set_kv(q, nq, "vcn", sl_join(&values, ","));
		if (*xj_str(tls, "echConfigList")) set_kv(q, nq, "ech", xj_str(tls, "echConfigList"));
		if (!strcmp(security, "reality")) {
			set_kv(q, nq, "pbk", xs_reality_public_key(tls));
			set_kv(q, nq, "sid", xs_reality_short_id(tls));
			if (*xj_str(tls, "spiderX")) set_kv(q, nq, "spx", xj_str(tls, "spiderX"));
			if (*xj_str(tls, "mldsa65Verify")) set_kv(q, nq, "pqv", xj_str(tls, "mldsa65Verify"));
			set_kv(q, nq, "support-x25519mlkem768", "true");
		}
	}
	if (!strcmp(net, "ws")) transport = xs_ws(stream);
	else if (!strcmp(net, "grpc")) transport = xs_grpc(stream);
	else if (!strcmp(net, "xhttp")) transport = xs_xhttp(stream);
	else if (!strcmp(net, "httpupgrade")) transport = xj_obj(stream, "httpupgradeSettings");
	else if (!strcmp(net, "http")) transport = xj_obj(stream, "httpSettings");
	if (transport) {
		const char *host = xj_str(transport, "host");
		if (!*host) host = xs_header_host(transport);
		if (host && *host) set_kv(q, nq, "host", host);
		if (*xj_str(transport, "path")) set_kv(q, nq, "path", xj_str(transport, "path"));
		if (!strcmp(net, "grpc")) {
			if (*xj_str(transport, "serviceName")) set_kv(q, nq, "serviceName", xj_str(transport, "serviceName"));
			if (xj_bool(transport, "multiMode")) set_kv(q, nq, "mode", "multi");
			if (*xj_str(transport, "authority")) set_kv(q, nq, "authority", xj_str(transport, "authority"));
		} else if (!strcmp(net, "xhttp")) {
			Json *written = xj_obj(stream, "xhttpSettings"), *extra;
			if (!written) written = xj_obj(stream, "splithttpSettings");
			extra = xj_obj(written, "extra");
			if (*xj_str(transport, "mode")) set_kv(q, nq, "mode", xj_str(transport, "mode"));
			if (extra) set_kv(q, nq, "extra", j_compact(extra));
		}
	}
	if (!strcmp(net, "tcp")) {
		Json *header = xj_obj(xs_tcp(stream), "header");
		if (*xj_str(header, "type")) set_kv(q, nq, "headerType", xj_str(header, "type"));
	} else if (!strcmp(net, "kcp")) {
		struct KcpMask mask = xs_kcp_mask(stream);
		if (*mask.seed) set_kv(q, nq, "seed", mask.seed);
		if (*mask.header_type) set_kv(q, nq, "headerType", mask.header_type);
	} else if (!strcmp(net, "quic")) {
		Json *quic = xj_obj(stream, "quicSettings");
		if (*xj_str(quic, "security")) set_kv(q, nq, "quicSecurity", xj_str(quic, "security"));
		if (*xj_str(quic, "key")) set_kv(q, nq, "key", xj_str(quic, "key"));
		if (*xj_str(xj_obj(quic, "header"), "type")) set_kv(q, nq, "headerType", xj_str(xj_obj(quic, "header"), "type"));
	}
	if (xj_obj(stream, "finalmask")) set_kv(q, nq, "fm", j_compact(xj_obj(stream, "finalmask")));
}

static const char *query_value(const struct KV *q, size_t nq, const char *key)
{
	size_t i;
	for (i = 0; i < nq; i++) if (!strcmp(q[i].k, key)) return q[i].v;
	return "";
}

static void vmess_transport(const Json *ob, Json *obj)
{
	Json *transport = j_opt_obj(ob, "transport"), *stream = j_opt_obj(ob, "streamSettings"), *tlsobj = j_opt_obj(ob, "tls");
	const char *net = transport ? j_opt_str(transport, "type", "") : stream ? j_opt_str(stream, "network", "") : "tcp";
	int is_tls = tlsobj ? j_opt_bool(tlsobj, "enabled", 0) : stream && !strcmp(j_opt_str(stream, "security", ""), "tls");
	j_set(obj, "net", j_str(net));
	j_set(obj, "tls", j_str(is_tls ? "tls" : ""));
	if (!strcmp(net, "ws")) {
		Json *ws = transport ? transport : j_opt_obj(stream, "wsSettings");
		if (ws) {
			Json *hd = j_opt_obj(ws, "headers");
			j_set(obj, "path", j_str(j_opt_str(ws, "path", "")));
			j_set(obj, "host", j_str(hd ? j_opt_str(hd, "Host", "") : j_opt_str(ws, "headers", "")));
		}
	}
}

static char *build_vmess(const Json *ob, const char *rem)
{
	struct XEndpoints endpoints = xj_endpoints(xj_obj(ob, "settings"));
	Json *u = endpoints.n ? endpoints.v[0].user : NULL, *obj;
	Json *stream = xj_obj(ob, "streamSettings");
	struct KV q[KV_MAX]; size_t nq = 0;
	const char *address = endpoints.n ? endpoints.v[0].address : xj_str(ob, "server");
	const char *id = u ? xj_str_raw(u, "id") : xj_str_raw(ob, "uuid");
	const char *fr;
	int64_t port = endpoints.n ? endpoints.v[0].port : xj_int(ob, "server_port");
	char *raw;
	if (j_has(ob, "server_port") && !j_get_int(ob, "server_port", &port)) return NULL;
	if (!uri_usable_host(address) || !*id || port < 1 || port > 65535 || !strcmp(xs_security(stream), "reality") || xs_finalmask_refusal(ob)) return NULL;
	fr = final_rem(ob, 0, rem);
	if (!fr) return NULL;
	obj = j_obj();
	j_set(obj, "v", j_str("2"));
	j_set(obj, "add", j_str(address));
	j_set(obj, "port", j_str(i64s(port)));
	j_set(obj, "id", j_str(id));
	j_set(obj, "aid", j_str("0"));
	j_set(obj, "scy", j_str(xj_vmess_security(u)));
	vmess_transport(ob, obj);
	stream_query(stream, q, &nq, 0);
	j_set(obj, "net", j_str(query_value(q, nq, "type")));
	j_set(obj, "tls", j_str(!strcmp(xs_security(stream), "tls") ? "tls" : ""));
	j_set(obj, "type", j_str(!strcmp(xs_network(stream), "grpc") ? (xj_bool(xs_grpc(stream), "multiMode") ? "multi" : "gun") : *query_value(q, nq, "headerType") ? query_value(q, nq, "headerType") : "none"));
	j_set(obj, "host", j_str(query_value(q, nq, "host")));
	j_set(obj, "path", j_str(cv_firstn(5, query_value(q,nq,"path"),query_value(q,nq,"serviceName"),query_value(q,nq,"key"),query_value(q,nq,"seed"),NULL)));
	j_set(obj, "sni", j_str(query_value(q, nq, "sni")));
	j_set(obj, "fp", j_str(query_value(q, nq, "fp")));
	if (*query_value(q,nq,"alpn")) j_set(obj,"alpn",j_str(query_value(q,nq,"alpn")));
	if (*query_value(q,nq,"pcs")) j_set(obj,"pcs",j_str(query_value(q,nq,"pcs")));
	if (*query_value(q,nq,"vcn")) j_set(obj,"vcn",j_str(query_value(q,nq,"vcn")));
	if (xj_bool(xs_tls(stream), "allowInsecure")) j_set(obj,"insecure",j_str("1"));
	j_set(obj, "ps", j_str(fr));
	raw = j_compact(obj);
	return fmt("vmess://%s", b64_enc((const unsigned char *)raw, strlen(raw)));
}

static char *build_shadowsocks(const Json *ob, const char *rem)
{
	struct JVec servers = xj_ss_servers(ob);
	Json *server = servers.n ? servers.v[0] : NULL;
	struct ServerPlugin own, *plugin = NULL;
	struct TransportForm form;
	const char *address, *method, *password, *fr;
	int64_t port;
	char *cred, *ui, *query = "";
	size_t i;
	if (!server) return NULL;
	address = xj_str_of(server, "address", "server", NULL);
	port = xj_int(server, "port"); if (!port) port = xj_int(server, "server_port");
	method = xj_str(server, "method"); password = xj_str_raw(server, "password");
	if (!method || !password || !*password || !uri_usable_host(address) || port < 1 || port > 65535) return NULL;
	method = xs_canonical_ss_method(method);
	if (xs_unknown_ss_method_refusal(method) || xc_ss2022_key_refusal(method, password)) return NULL;
	if (xs_finalmask_refusal(ob)) return NULL;
	own = xs_server_plugin_of(server);
	form = xs_transport_form_of("shadowsocks", xj_obj(ob, "streamSettings"));
	if (own.refusal || form.refusal) return NULL;
	if (own.present) { xs_plugin_for_link(&own); plugin = &own; }
	else if (form.has_plugin) plugin = &form.plugin;
	if (plugin) query = fmt("/?plugin=%s", url_enc(sip_render(plugin->name, &plugin->options), 0));
	if (!strncmp(method, "2022-", 5)) ui = fmt("%s:%s", url_enc(method, 0), url_enc(password, 0));
	else {
		cred = fmt("%s:%s", method, password);
		ui = b64_enc((const unsigned char *)cred, unnul(cred, strlen(cred)));
		for (i = 0; ui[i]; i++) { if (ui[i] == '+') ui[i] = '-'; else if (ui[i] == '/') ui[i] = '_'; }
		while (*ui && ui[strlen(ui) - 1] == '=') ui[strlen(ui) - 1] = 0;
	}
	fr = final_rem(ob, 0, rem);
	if (!fr) return NULL;
	{
		char *host = uri_host(address), *result = fmt("ss://%s@%s:%s%s#%s", ui, host, i64s(port), query, url_enc(fr, 1));
		xfree(host);
		return result;
	}
}

static char *build_trojan(const Json *ob, const char *rem)
{
	struct JVec servers = xj_servers(xj_obj(ob, "settings"), "address", NULL);
	Json *server = servers.n ? servers.v[0] : NULL, *ss;
	const char *address, *password, *network, *security, *fr;
	int64_t port;
	struct KV q[KV_MAX];
	size_t nq = 0;
	if (!server) return NULL;
	address = j_opt_str(server, "address", "");
	port = j_opt_int(server, "port", 0);
	password = j_opt_str(server, "password", "");
	if (!uri_usable_host(address) || !*password || port < 1 || port > 65535 || xs_mask_refusal(ob, 1)) return NULL;
	ss = j_opt_obj(ob, "streamSettings");
	network = ss ? j_opt_str(ss, "network", "") : "";
	security = ss ? j_opt_str(ss, "security", "") : "";

	if (*network) set_kv(q, &nq, "type", network);
	if (!strcmp(security, "tls") || !strcmp(security, "reality")) {
		Json *tls = j_opt_obj(ss, "tlsSettings");
		const char *sni;
		if (!tls) tls = j_opt_obj(ss, "realitySettings");
		sni = tls ? j_opt_str(tls, "serverName", "") : "";
		if (*sni) {
			set_kv(q, &nq, "sni", sni);
			set_kv(q, &nq, "host", sni);
		}
	}
	if (!strcmp(network, "ws")) {
		Json *ws = j_opt_obj(ss, "wsSettings"), *hd = j_opt_obj(ws, "headers");
		const char *path = j_opt_str(ws, "path", ""), *host = j_opt_str(hd, "Host", "");
		if (*path) set_kv(q, &nq, "path", path);
		if (*host) set_kv(q, &nq, "host", host);
	}
	stream_query(ss, q, &nq, 1);
	fr = final_rem(ob, 0, rem);
	if (!fr) return NULL;
	{
		char *host = uri_host(address), *result = fmt("trojan://%s@%s:%s%s#%s", url_enc(password, 0), host, i64s(port), query_string(q, nq),
					url_enc(fr, 1));
		xfree(host);
		return result;
	}
}

static char *build_hysteria2(const Json *ob, const char *rem)
{
	Json *settings = xj_obj(ob, "settings"), *stream = xj_obj(ob, "streamSettings");
	Json *legacy = xj_obj(stream, "hy2Settings");
	struct HysteriaEndpoints endpoints = xh_endpoints(settings, stream);
	struct HysteriaParams params;
	struct HysteriaTls tls;
	char *pin;
	char *mode = NULL, *obfs_password = NULL;
	if (!settings) settings = j_obj();
	memset(&params, 0, sizeof params);
	xh_parsed_obfs_anywhere(settings, &mode, &obfs_password);
	if (!*mode && !*obfs_password) xh_parsed_obfs(legacy, &mode, &obfs_password);
	params.password = xj_str_raw(legacy, "password");
	xh_params_from_stream(&params, NULL, stream);
	if (!params.password) params.password = "";
	if (!params.ports) params.ports = "";
	if (!params.hop_interval) params.hop_interval = "";
	if (!params.obfs) params.obfs = "";
	if (!params.obfs_password) params.obfs_password = "";
		tls = xh_tls(settings, stream);
		pin = hysteria2_uri_pin(settings, stream);
	if (!endpoints.n) return NULL;
	{
		struct HysteriaEndpoint *ep = &endpoints.v[0];
		int port = ep->port;
		const char *password = *ep->password ? ep->password : params.password;
		const char *obfs = *mode ? mode : params.obfs;
		const char *opass = *obfs_password ? obfs_password : params.obfs_password;
		struct Buf q = {0};
		char *host, *name, *result;
		struct HopPorts hop;
		struct HopInterval interval;
		char *interval_note = NULL;
		if (!port && *ep->ports) port = xh_first_port_of_range(ep->ports);
		if (!port && *params.ports) port = xh_first_port_of_range(params.ports);
		if (port < 1 || port > 65535 || !*password || !uri_usable_host(ep->address)) return NULL;
		if (hysteria2_uri_refused(ob)) return NULL;
		if (*obfs && strcasecmp(obfs, "salamander") && strcasecmp(obfs, "gecko")) return NULL;
		if ((*obfs && xh_obfs_refusal(obfs, opass)) || xs_finalmask_refusal(ob)) return NULL;
		query_add(&q, "obfs", obfs);
		query_add(&q, "obfs-password", opass);
		query_add(&q, "sni", tls.sni);
		if (tls.insecure) query_add(&q, "insecure", "1");
		if (tls.alpn.n && (tls.alpn.n != 1 || strcmp(tls.alpn.v[0], "h3")))
			query_add(&q, "alpn", sl_join(&tls.alpn, ","));
		query_add(&q, "pinSHA256", pin);
		query_add(&q, "ech", tls.ech);
		hop = xh_hop_ports(*ep->ports ? ep->ports : params.ports);
		if (hop.ranges.n > 1 || (hop.ranges.n && hop.ranges.lo[0] < hop.ranges.hi[0])) {
			query_add(&q, "mport", xh_hop_ports_joined(&hop));
			interval = xh_dialable_hop_interval(*ep->hop_interval ? ep->hop_interval : params.hop_interval,
				&interval_note);
			query_add(&q, "mportHopInt", interval.low);
		}
		host = uri_host(ep->address);
		name = xj_address_name("hysteria2", ep->address, port);
		result = fmt("hysteria2://%s@%s:%d/%s#%s", url_enc(password, 0), host, port,
			q.p ? fmt("?%s", q.p + 1) : "", url_enc(*rem ? rem : name, 1));
		xfree(host);
		return result;
	}
	return NULL;
}

static char *build_hysteria_v1(const Json *ob, const char *rem)
{
	Json *settings = xj_obj(ob, "settings"), *stream = xj_obj(ob, "streamSettings");
	struct HysteriaEndpoints endpoints;
	struct HysteriaTls tls;
	char *mode = NULL, *obfs_password = NULL;
	size_t i;
	if (!settings) settings = j_obj();
	if (xh_is_hysteria2(settings, stream)) return build_hysteria2(ob, rem);
	endpoints = xh_endpoints(settings, stream);
	tls = xh_tls(settings, stream);
	xh_parsed_obfs_anywhere(settings, &mode, &obfs_password);
	for (i = 0; i < endpoints.n; i++) {
		struct HysteriaEndpoint *ep = &endpoints.v[i];
		int port = ep->port;
		int up = xh_mbps_number(ep->up, 1), down = xh_mbps_number(ep->down, 1);
		struct KV q[KV_MAX]; size_t nq = 0;
		char *refusal, *secret, *host, *name;
		if (!port && *ep->ports) port = xh_first_port_of_range(ep->ports);
		if (port < 1 || port > 65535 || !uri_usable_host(ep->address)) return NULL;
		refusal = xh_hysteria_v1_uri_refusal(settings, stream);
		if (refusal) return NULL;
		if (up <= 0 || down <= 0) return NULL; /* a working fractional-rate node has no v1 link form */
		set_kv(q, &nq, "protocol", "udp");
		set_kv(q, &nq, "upmbps", i64s(up)); set_kv(q, &nq, "downmbps", i64s(down));
		if (*ep->password) set_kv(q, &nq, "auth", ep->password);
		if (*tls.sni) set_kv(q, &nq, "peer", tls.sni);
		if (tls.insecure) set_kv(q, &nq, "insecure", "1");
		if (tls.alpn.n) set_kv(q, &nq, "alpn", sl_join(&tls.alpn, ","));
		secret = *obfs_password ? obfs_password : mode;
		if (*secret) { set_kv(q, &nq, "obfs", "xplus"); set_kv(q, &nq, "obfsParam", secret); }
		host = uri_host(ep->address); name = xj_address_name("hysteria", ep->address, port);
		{ char *uriq = query_string(q, nq); char *result = fmt("hysteria://%s:%d%s#%s", host, port,
				uriq, url_enc(*rem ? rem : name, 1)); xfree(host); return result; }
	}
	return NULL;
}

static char *build_http_proxy(const Json *ob, const char *rem)
{
	struct CredentialedServer server;
	Json *stream = xj_obj(ob, "streamSettings"), *tls = xs_tls(stream);
	struct KV q[KV_MAX]; size_t nq = 0;
	const char *proto = xj_protocol(ob), *scheme;
	char *userinfo = xdup(""), *host, *name, *result;
	if (!xj_credentialed_server(xj_obj(ob, "settings"), &server)) return NULL;
	if (!uri_usable_host(server.address) || server.port < 1 || server.port > 65535) return NULL;
	if (xs_transport_form_of("http", stream).refusal || xs_finalmask_refusal(ob)) return NULL;
	if (stream && xs_security_refusal(stream)) return NULL;
	scheme = xs_security(stream) && !strcmp(xs_security(stream), "tls") ? "https" : "http";
	if (server.has_user && (*server.username || *server.password))
		userinfo = fmt("%s:%s@", url_enc(server.username, 0), url_enc(server.password, 0));
	if (tls) {
		const char *sni = xj_str(tls, "serverName");
		if (*sni) set_kv(q, &nq, "sni", sni);
		if (xj_bool(tls, "allowInsecure")) set_kv(q, &nq, "allowInsecure", "1");
		struct StrList alpn = xj_str_list(tls, "alpn");
		if (alpn.n) set_kv(q, &nq, "alpn", sl_join(&alpn, ","));
	}
	host = uri_host(server.address); name = xj_address_name(proto && *proto ? proto : "http", server.address, server.port);
	result = fmt("%s://%s%s:%d%s#%s", scheme, userinfo, host, server.port, query_string(q, nq),
		url_enc(*rem ? rem : name, 1));
	xfree(host); return result;
}

static char *build_socks(const Json *ob, const char *rem)
{
	struct CredentialedServer server;
	char *userinfo = NULL, *host, *name, *result;
	if (!xj_credentialed_server(xj_obj(ob, "settings"), &server)) return NULL;
	if (!uri_usable_host(server.address) || server.port < 1 || server.port > 65535) return NULL;
	if (xs_transport_form_of("socks", xj_obj(ob,"streamSettings")).refusal ||
		!strcmp(xs_security(xj_obj(ob,"streamSettings")), "tls") || xs_finalmask_refusal(ob)) return NULL;
	if (*server.username || *server.password) {
		char *raw = fmt("%s:%s", server.username, server.password);
		userinfo = b64_enc((const unsigned char *)raw, strlen(raw));
		while (*userinfo && userinfo[strlen(userinfo) - 1] == '=') userinfo[strlen(userinfo) - 1] = 0;
		if (strchr(userinfo, '/')) {
			struct Buf escaped = {0};
			const char *p;
			for (p = userinfo; *p; p++) { if (*p == '/') bputs(&escaped, "%2F"); else bputc(&escaped, *p); }
			userinfo = escaped.p;
		}
		userinfo = fmt("%s@", userinfo);
	} else userinfo = xdup("");
	host = uri_host(server.address); name = xj_address_name("socks", server.address, server.port);
	result = fmt("socks://%s%s:%d#%s", userinfo, host, server.port,
		url_enc(*rem ? rem : name, 1));
	xfree(host); return result;
}

static char *build_tuic(const Json *ob, const char *rem)
{
	Json *settings = xj_obj(ob, "settings"), *server = j_arr_obj(xj_arr(settings, "servers"), 0);
	const char *address, *uuid, *password, *cc, *mode, *fr;
	int64_t port;
	struct HysteriaTls tls = xh_tuic_tls(ob, xj_obj(ob, "streamSettings"));
	struct KV q[KV_MAX];
	size_t nq = 0;
	if (!server) server = settings;
	address = cv_firstn(4, xj_str(server, "address"), xj_str(server, "server"), xj_str(ob, "server"), NULL);
	port = xj_int(server, "port"); if (!port) port = xj_int(ob, "server_port");
	uuid = cv_firstn(3, xj_str_raw(server, "uuid"), xj_str_raw(ob, "uuid"), NULL);
	password = cv_firstn(3, xj_str_raw(server, "password"), xj_str_raw(ob, "password"), NULL);
	if (!uri_usable_host(address) || port < 1 || port > 65535 || !*uuid || xh_tuic_uuid_refusal(uuid) || xs_finalmask_refusal(ob)) return NULL;
	cc = cv_firstn(3, xh_tuic_setting(server, settings, "congestion_control", "congestionController", "congestionControl", NULL), xj_str(ob, "congestion_control"), NULL);
	if (*cc) set_kv(q, &nq, "congestion_control", cc);
	mode = cv_firstn(3, xh_tuic_setting(server, settings, "udp_relay_mode", "udpRelayMode", NULL), xj_str(ob, "udp_relay_mode"), NULL);
	if (*mode) set_kv(q, &nq, "udp_relay_mode", mode);
	if (*tls.sni) set_kv(q, &nq, "sni", tls.sni);
	if (tls.alpn.n) set_kv(q, &nq, "alpn", sl_join(&tls.alpn, ","));
	if (tls.insecure) set_kv(q, &nq, "allow_insecure", "1");
	if (xh_tuic_flag(server, settings, XH_TUIC_DISABLE_SNI_NAMES)) set_kv(q, &nq, "disable_sni", "1");
	fr = final_rem(ob, 0, rem);
	if (!fr) return NULL;
	{
		char *host = uri_host(address), *result = fmt("tuic://%s:%s@%s:%s%s#%s", url_enc(uuid, 0), url_enc(password, 0), host, i64s(port), query_string(q, nq),
					url_enc(fr, 1));
		xfree(host);
		return result;
	}
}

static char *uri_outbound_name(const Json *outbound, const char *label, int single_proxy)
{
	const char *proto = xj_protocol(outbound);
	char *tag = xj_str(outbound, "tag"), *name = xj_labelled_name(label, tag, single_proxy);
	const char *own = xj_str_raw_of(outbound, "remarks", "remark", "name", "ps", NULL);
	if (*own) return xdup(own);
	if (*name) return name;
	name = xj_meaningful_tag(tag);
	if (*name) return name;
	if (!strcmp(proto, "vless") || !strcmp(proto, "vmess")) {
		struct XEndpoints eps = xj_endpoints(xj_obj(outbound, "settings"));
		if (eps.n) return xj_address_name(proto, cv_strip_brackets(xs_address_string(eps.v[0].address)), eps.v[0].port);
	}
	if (!strcmp(proto, "hysteria") || !strcmp(proto, "hysteria2")) {
		struct HysteriaEndpoints eps = xh_endpoints(xj_obj(outbound, "settings"), xj_obj(outbound, "streamSettings"));
		if (eps.n) return xj_address_name(xh_is_hysteria2(xj_obj(outbound, "settings"), xj_obj(outbound, "streamSettings")) ? "hysteria2" : "hysteria", cv_strip_brackets(xs_address_string(eps.v[0].address)), eps.v[0].port);
	}
	if (!strcmp(proto, "trojan") || !strcmp(proto, "shadowsocks") || !strcmp(proto, "socks") || !strcmp(proto, "http")) {
		struct JVec servers = xj_servers(xj_obj(outbound, "settings"), "address", "server", NULL);
		if (servers.n) return xj_address_name(proto, cv_strip_brackets(xs_address_string(xj_str(servers.v[0], "address"))), xj_int(servers.v[0], "port"));
	}
	if (*xj_str(outbound, "server")) return xj_address_name(proto, cv_strip_brackets(xs_address_string(xj_str(outbound, "server"))), xj_int(outbound, "server_port"));
	return xdup(proto && *proto ? proto : "proxy");
}

static char *build_uri_outbound(const Json *outbound, const char *name)
{
	const char *proto = xj_protocol(outbound);
	Json *as_read = xj_as_read(outbound);
	Json *settings = xj_obj(as_read, "settings"), *stream = xj_obj(as_read, "streamSettings");
	if (xj_core_block_of(outbound) || xs_security_refusal(stream) || xs_transport_refusal(outbound) || xs_own_transport_of(outbound)) return NULL;
	if (!strcmp(proto, "vless")) return build_vless(as_read, name);
	if (!strcmp(proto, "vmess")) return build_vmess(as_read, name);
	if (!strcmp(proto, "shadowsocks") || is_shadowsocks(as_read)) return build_shadowsocks(as_read, name);
	if (!strcmp(proto, "trojan")) return build_trojan(as_read, name);
	if (!strcmp(proto, "hysteria2")) return build_hysteria2(as_read, name);
	if (!strcmp(proto, "hysteria")) return xh_is_hysteria2(settings, stream) ? build_hysteria2(as_read, name) : build_hysteria_v1(as_read, name);
	if (!strcmp(proto, "tuic")) return build_tuic(as_read, name);
	if (!strcmp(proto, "socks") || !strcmp(proto, "socks5")) return build_socks(as_read, name);
	if (!strcmp(proto, "http") || !strcmp(proto, "https")) return build_http_proxy(as_read, name);
	return NULL;
}

static int uri_auxiliary(const Json *outbound)
{
	const char *proto = xj_protocol(outbound);
	return *proto && xj_non_proxy(proto);
}

static void uri_append_line(struct Buf *out, const char *line)
{
	if (out->n) bputc(out, '\n');
	bputs(out, line);
}

static char *uri_kept_outbound(const Json *root, const Json *outbound)
{
	Json *one = j_obj(), *list = j_arr();
	char *label = xj_str_raw_of(root, "remarks", "remark", "name", "ps", "tag", NULL);
	Json *read = xj_as_read(outbound);
	if (*label) j_set(one, "remarks", j_str(label));
	j_push(list, j_clone(read)); j_set(one, "outbounds", list);
	return j_compact(one);
}

static int uri_mihomo_keeps(const char *text, int mihomo)
{
#ifndef HPWNR_NO_MIHOMO
	return !mihomo || mh_uri_keeps(text);
#else
	(void)text;
	return !mihomo;
#endif
}

static int uri_mihomo_outbound_keeps(const Json *outbound, int mihomo)
{
	Json *config = j_obj(), *outbounds = j_arr();
	char *text;
	int keeps;
	if (!mihomo) return 1;
	j_push(outbounds, j_clone(outbound)); j_set(config, "outbounds", outbounds);
	text = j_compact(config);
	keeps = uri_mihomo_keeps(text, mihomo);
	xfree(text);
	return keeps;
}

static char *process_json(const Json *root, int mihomo)
{
	root = xj_with_outbounds(root);
	const char *proto = xj_protocol(root);
	Json *obs = xj_arr(root, "outbounds");
	struct Buf output = {0};
	char *label = xj_str_raw_of(root, "remarks", "remark", "name", "ps", "tag", NULL);
	int single_proxy = obs ? xj_proxy_count(obs) == 1 : 1;
	int refused = 0;
	size_t i;
	if (!obs) {
		struct JVec expanded;
		char *name;
		if (!*proto && !is_shadowsocks(root)) return NULL;
		expanded = xj_expand_endpoints(root);
		for (i = 0; i < expanded.n; i++) {
			struct XEndpoints endpoints = xj_endpoints(xj_obj(expanded.v[i], "settings"));
			if (hysteria2_uri_refused(expanded.v[i])) { refused = 1; continue; }
			if (endpoints.n > 1) {
				size_t k;
				for (k = 0; k < endpoints.n; k++) {
					Json *one = j_clone(expanded.v[i]), *settings = j_clone(xj_obj(expanded.v[i], "settings")), *vnext = j_arr(), *entry = j_obj(), *users = j_arr();
					Json *user = j_clone(endpoints.v[k].user);
					j_set(entry, "address", j_str(endpoints.v[k].address)); j_set(entry, "port", j_num(endpoints.v[k].port));
					j_push(users, user); j_set(entry, "users", users); j_push(vnext, entry); j_set(settings, "vnext", vnext); j_set(one, "settings", settings);
					{
						char *name = xj_address_name("vless", cv_strip_brackets(xs_address_string(endpoints.v[k].address)), endpoints.v[k].port);
						char *link = uri_mihomo_outbound_keeps(one, mihomo) ? build_uri_outbound(one, name) : NULL;
						if (link) uri_append_line(&output, link);
					}
				}
				continue;
			}
			name = uri_outbound_name(expanded.v[i], label, single_proxy);
			if (!uri_mihomo_outbound_keeps(expanded.v[i], mihomo)) continue;
			char *link = build_uri_outbound(expanded.v[i], name);
			if (link) uri_append_line(&output, link);
		}
		return output.p ? output.p : refused ? xdup("") : NULL;
	}
	for (i = 0; i < obs->len; i++) {
		Json *ob = j_arr_obj(obs, i);
		struct JVec expanded;
		size_t j;
		if (!ob) return NULL;
		if (uri_auxiliary(ob)) continue;
		expanded = xj_expand_endpoints(ob);
		for (j = 0; j < expanded.n; j++) {
			struct XEndpoints endpoints = xj_endpoints(xj_obj(expanded.v[j], "settings"));
			if (hysteria2_uri_refused(expanded.v[j])) { refused = 1; continue; }
			if (!strcmp(xj_protocol(ob), "vless") && endpoints.n > 1) {
				size_t k;
				for (k = 0; k < endpoints.n; k++) {
					Json *one = j_clone(expanded.v[j]), *settings = j_clone(xj_obj(expanded.v[j], "settings")), *vnext = j_arr(), *entry = j_obj(), *users = j_arr();
					Json *user = j_clone(endpoints.v[k].user);
					j_set(entry, "address", j_str(endpoints.v[k].address)); j_set(entry, "port", j_num(endpoints.v[k].port));
					j_push(users, user); j_set(entry, "users", users); j_set(settings, "vnext", vnext); j_push(vnext, entry); j_set(one, "settings", settings);
					{
						char *name = xj_address_name("vless", cv_strip_brackets(xs_address_string(endpoints.v[k].address)), endpoints.v[k].port);
						char *link = uri_mihomo_outbound_keeps(one, mihomo) ? build_uri_outbound(one, name) : NULL;
						if (link) uri_append_line(&output, link);
					}
				}
				continue;
			}
			char *name = uri_outbound_name(expanded.v[j], label, single_proxy);
			if (!uri_mihomo_outbound_keeps(expanded.v[j], mihomo)) continue;
			char *link = build_uri_outbound(expanded.v[j], name);
			if (link) uri_append_line(&output, link);
				else {
					char *kept = uri_kept_outbound(root, expanded.v[j]);
					if (uri_mihomo_keeps(kept, mihomo)) uri_append_line(&output, kept);
				}
		}
	}
	return output.p ? output.p : refused ? xdup("") : NULL;
}

void uri_emit_ex(const Json *v, Sv fallback, struct SvList *res, int mihomo)
{
	size_t i;
	if (v->t == J_ARR) {
		for (i = 0; i < v->len; i++) {
			Json *el = v->v[i];
			if (el->t == J_OBJ) {
				char *c = process_json(el, mihomo);
				if (!c) c = j_compact(el);
				VPUSH(res, sv_mk(c, strlen(c)));
			} else if (el->t == J_NULL) {
				continue;
			} else if (el->t == J_STR) {
				Sv st = sv_trim(sv_mk(el->s, el->sl));
				if (st.n) VPUSH(res, st);
			} else {
				char *c = j_compact(el);
				VPUSH(res, sv_mk(c, strlen(c)));
			}
		}
	} else {
		char *c = process_json(v, mihomo);
		VPUSH(res, c ? sv_mk(c, strlen(c)) : fallback);
	}
}

void uri_emit(const Json *v, Sv fallback, struct SvList *res)
{
	uri_emit_ex(v, fallback, res, 0);
}

#endif
