#include "mihomo.h"
#ifndef HPWNR_NO_MIHOMO
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

static Json *settings_of(struct MhConversion *c, const Json *outbound)
{
	Json *settings = xj_obj(outbound, "settings");
	if (!settings) mh_fail(c, xj_unusable_server(xj_protocol(outbound), "", 0));
	return settings;
}
struct VlessEndpoint { char *address, *id, *flow, *encryption; int port; };
void mh_vless(struct MhConversion *c, const Json *outbound, const char *preferred, struct YVec *out)
{
	Json *settings = settings_of(c, outbound), *stream = xj_obj(outbound, "streamSettings");
	struct JVec next;
	struct VlessEndpoint *endpoints = NULL;
	size_t n = 0, cap = 0, i, j;
	if (!settings) return;
	next = xj_obj_list(settings, "vnext");
	for (i = 0; i < next.n; i++) {
		Json *server = next.v[i];
		struct JVec users = xj_obj_list(server, "users");
		if (!users.n) {
			if (n == cap) { cap = cap ? cap * 2 : 4; endpoints = xrealloc(endpoints, cap * sizeof *endpoints); }
			endpoints[n].address = xj_str(server, "address"); endpoints[n].port = xj_int(server, "port");
			endpoints[n].id = xdup(""); endpoints[n].flow = xdup(""); endpoints[n].encryption = xdup(""); n++;
		}
		for (j = 0; j < users.n; j++) {
			if (n == cap) { cap = cap ? cap * 2 : 4; endpoints = xrealloc(endpoints, cap * sizeof *endpoints); }
			endpoints[n].address = xj_str(server, "address"); endpoints[n].port = xj_int(server, "port");
			endpoints[n].id = xj_str(users.v[j], "id"); endpoints[n].flow = xj_str(users.v[j], "flow");
			endpoints[n].encryption = xj_str(users.v[j], "encryption"); n++;
		}
	}
	if (!n && (*xj_str(settings, "address") || *xj_str(settings, "id"))) {
		endpoints = xmalloc(sizeof *endpoints); n = 1;
		endpoints[0].address = xj_str(settings, "address"); endpoints[0].port = xj_int(settings, "port");
		endpoints[0].id = xj_str(settings, "id"); endpoints[0].flow = xj_str(settings, "flow");
		endpoints[0].encryption = xj_str(settings, "encryption");
	}
	if (!n) { mh_fail(c, "the vless outbound has no server"); return; }
	if (*xj_str(settings, "seed")) mh_warn(c, XJ_UNUSED_VLESS_SEED);
	for (i = 0; i < n && !c->refusal; i++) {
		struct VlessEndpoint *endpoint = &endpoints[i];
		char *name, *flow, *refusal;
		struct YVal *proxy;
		if (!*endpoint->encryption) endpoint->encryption = xj_str(settings, "encryption");
		if (!*endpoint->flow) endpoint->flow = xj_str(settings, "flow");
		name = mh_name(c, preferred, xj_str(outbound, "tag"), "vless", endpoint->address, endpoint->port);
		proxy = mh_base(c, name, "vless", endpoint->address, endpoint->port); if (!proxy) break;
		if (!*endpoint->id) { mh_fail(c, xj_missing_credential("vless", "uuid")); break; }
		ym_set(proxy, "uuid", y_str(endpoint->id));
		refusal = xs_encryption_refusal(endpoint->encryption); if (refusal) { mh_fail(c, refusal); break; }
		if (*mh_trim(endpoint->encryption) && strcmp(mh_trim(endpoint->encryption), "none"))
			ym_set(proxy, "encryption", y_str(mh_trim(endpoint->encryption)));
		flow = xs_normalize_flow(endpoint->flow);
		if (*flow) {
			refusal = xs_flow_refusal(endpoint->flow, endpoint->encryption, stream);
			if (refusal) { mh_fail(c, refusal); break; }
			ym_set(proxy, "flow", y_str(flow));
		}
		mh_udp(proxy); mh_apply_mux(c, proxy, outbound, "vless");
		mh_apply_tls(c, proxy, stream, &MH_TLS_V2RAY); if (c->refusal) break;
		mh_apply_transport(c, proxy, stream, "vless"); if (c->refusal) break;
		mh_apply_dialer(c, proxy, outbound); yv_push(out, proxy);
	}
}

struct VmessEndpoint { char *address, *id, *security, *experiments; int port; Json *holder; };
void mh_vmess(struct MhConversion *c, const Json *outbound, const char *preferred, struct YVec *out)
{
	Json *settings = xj_obj(outbound, "settings"), *stream = xj_obj(outbound, "streamSettings");
	struct JVec next;
	struct VmessEndpoint *endpoints = NULL;
	size_t n = 0, cap = 0, i, j;
	if (!settings) settings = (Json *)outbound;
	next = xj_obj_list(settings, "vnext");
	for (i = 0; i < next.n; i++) {
		Json *server = next.v[i];
		struct JVec users = xj_obj_list(server, "users");
		for (j = 0; j < users.n; j++) {
			if (n == cap) { cap = cap ? cap * 2 : 4; endpoints = xrealloc(endpoints, cap * sizeof *endpoints); }
			endpoints[n].address = xj_str(server, "address"); endpoints[n].port = xj_int(server, "port");
			endpoints[n].id = xj_str(users.v[j], "id"); endpoints[n].security = xdup(xj_vmess_security(users.v[j]));
			endpoints[n].experiments = xj_str(users.v[j], "experiments"); endpoints[n].holder = users.v[j]; n++;
		}
	}
	if (!n && (*xj_str_of(settings, "address", "server", NULL) || *xj_str_of(settings, "id", "uuid", NULL))) {
		endpoints = xmalloc(sizeof *endpoints); n = 1;
		endpoints[0].address = xj_str_of(settings, "address", "server", NULL);
		endpoints[0].port = xj_int(settings, "port") > 0 ? xj_int(settings, "port") : xj_int(settings, "server_port");
		endpoints[0].id = xj_str_of(settings, "id", "uuid", NULL); endpoints[0].security = xdup(xj_vmess_security(settings));
		endpoints[0].experiments = xj_str(settings, "experiments"); endpoints[0].holder = settings;
	}
	if (!n) { mh_fail(c, "the vmess outbound has no server"); return; }
	for (i = 0; i < n; i++) {
		struct VmessEndpoint *endpoint = &endpoints[i];
		char *name = mh_name(c, preferred, xj_str(outbound, "tag"), "vmess", endpoint->address, endpoint->port), *note;
		struct YVal *proxy = mh_base(c, name, "vmess", endpoint->address, endpoint->port);
		if (!proxy) break;
		if (!*endpoint->id) { mh_fail(c, xj_missing_credential("vmess", "uuid")); break; }
		ym_set(proxy, "uuid", y_str(endpoint->id)); ym_set(proxy, "alterId", y_int(0));
		note = xj_vmess_alterid_note(endpoint->holder); if (note) mh_warn(c, note);
		ym_set(proxy, "cipher", y_str(endpoint->security));
		note = xj_vmess_security_note(endpoint->holder); if (note) mh_warn(c, note);
		if (strstr(endpoint->experiments, "AuthenticatedLength")) ym_set(proxy, "authenticated-length", y_bool(1));
		if (strstr(endpoint->experiments, "NoTerminationSignal"))
			mh_warn(c, "the vmess NoTerminationSignal experiment has no mihomo equivalent and was dropped");
		mh_udp(proxy); mh_apply_mux(c, proxy, outbound, "vmess");
		mh_apply_tls(c, proxy, stream, &MH_TLS_V2RAY); if (c->refusal) break;
		mh_apply_transport(c, proxy, stream, "vmess"); if (c->refusal) break;
		mh_apply_dialer(c, proxy, outbound); yv_push(out, proxy);
	}
}
void mh_trojan(struct MhConversion *c, const Json *outbound, const char *preferred, struct YVec *out)
{
	Json *settings = settings_of(c, outbound), *stream = xj_obj(outbound, "streamSettings");
	struct JVec servers;
	size_t i;
	if (!settings) return;
	servers = xj_servers(settings, "address", NULL);
	if (!servers.n) { mh_fail(c, "the trojan outbound has no server"); return; }
	for (i = 0; i < servers.n; i++) {
		Json *server = servers.v[i];
		char *address = xj_str(server, "address"), *password;
		int port = xj_int(server, "port");
		char *name = mh_name(c, preferred, xj_str(outbound, "tag"), "trojan", address, port);
		struct YVal *proxy = mh_base(c, name, "trojan", address, port);
		if (!proxy) break;
		password = xj_str_raw(server, "password");
		if (!*password) { mh_fail(c, xj_missing_credential("trojan", "password")); break; }
		ym_set(proxy, "password", y_str(password));
		if (*xs_normalize_flow(xj_str(server, "flow"))) mh_warnf(c, "trojan flow \"%s\" has no mihomo equivalent and was dropped", xj_str(server, "flow"));
		mh_udp(proxy); mh_apply_mux(c, proxy, outbound, "trojan");
		mh_apply_tls(c, proxy, stream, &MH_TLS_TROJAN); if (c->refusal) break;
		mh_apply_transport(c, proxy, stream, "trojan"); if (c->refusal) break;
		mh_apply_dialer(c, proxy, outbound); yv_push(out, proxy);
	}
}

static void set_plugin(struct MhConversion *c, struct YVal *proxy, struct ServerPlugin *plugin)
{
	struct YVal *options = y_map();
	if (!strcmp(plugin->name, "obfs-local")) {
		ym_set(proxy, "plugin", y_str("obfs"));
		ym_set(options, "mode", y_str(sip_get(&plugin->options, "obfs") ? sip_get(&plugin->options, "obfs") : "http"));
		ym_set_string(options, "host", sip_get(&plugin->options, "obfs-host"));
	} else {
		const char *mode = sip_get(&plugin->options, "mode");
		if (mode && strcmp(mode, "websocket")) {
			mh_fail(c, "the server's v2ray-plugin runs over quic, and mihomo runs it over websocket alone"); return;
		}
		ym_set(proxy, "plugin", y_str("v2ray-plugin")); ym_set(options, "mode", y_str("websocket"));
		ym_set_string(options, "host", sip_get(&plugin->options, "host"));
		ym_set(options, "path", y_str(sip_get(&plugin->options, "path") ? sip_get(&plugin->options, "path") : "/"));
		if (sip_has(&plugin->options, "tls")) ym_set(options, "tls", y_bool(1));
		ym_set(options, "mux", y_bool(xs_plugin_mux_on(plugin)));
		if (sip_has(&plugin->options, "certRaw")) mh_warn(c, "the server's plugin certRaw has no place in mihomo's v2ray-plugin, so it was dropped");
	}
	ym_set(proxy, "plugin-opts", options);
}
void mh_shadowsocks(struct MhConversion *c, const Json *outbound, const char *preferred, struct YVec *out)
{
	Json *stream = xj_obj(outbound, "streamSettings");
	struct JVec servers = xj_ss_servers(outbound);
	size_t i;
	if (!servers.n) { mh_fail(c, xj_unusable_server("shadowsocks", "", 0)); return; }
	for (i = 0; i < servers.n; i++) {
		Json *server = servers.v[i];
		char *address = xj_str_of(server, "address", "server", NULL), *method, *password, *cipher;
		int port = xj_int(server, "port") > 0 ? xj_int(server, "port") : xj_int(server, "server_port");
		char *name = mh_name(c, preferred, xj_str(outbound, "tag"), "ss", address, port);
		struct YVal *proxy = mh_base(c, name, "ss", address, port);
		struct ServerPlugin own;
		struct TransportForm form;
		if (!proxy) break;
		method = xj_str(server, "method");
		if (!*method) { mh_fail(c, XJ_MISSING_SS_METHOD_REFUSAL); break; }
		{ char *refusal = xs_unknown_ss_method_refusal(xs_canonical_ss_method(method)); if (refusal) { mh_fail(c, refusal); break; } }
		password = xj_str_raw(server, "password");
		if (!*password) { mh_fail(c, xj_missing_credential("shadowsocks", "password")); break; }
		{ char *refusal = xc_ss2022_key_refusal(method, password); if (refusal) { mh_fail(c, refusal); break; } }
		cipher = xdup(xs_ss_cipher(method));
		if (!*cipher) { mh_failf(c, "unsupported shadowsocks method \"%s\"", method); break; }
		ym_set(proxy, "cipher", y_str(cipher)); ym_set(proxy, "password", y_str(password)); mh_udp(proxy);
		own = xs_server_plugin_of(server);
		if (own.refusal) { mh_fail(c, own.refusal); break; }
		if (own.present) {
			size_t k;
			xs_plugin_own_defaults(&own); set_plugin(c, proxy, &own); if (c->refusal) break;
			for (k = 0; k < own.notes.n; k++) mh_warn(c, own.notes.v[k]);
		}
		form = xs_transport_form_of("shadowsocks", stream);
		if (form.refusal) { mh_fail(c, form.refusal); break; }
		if (own.present && form.has_plugin) mh_warn(c, xs_displaced_transport_note(&own, form.plugin.insecure));
		if (form.has_plugin && !ym_has(proxy, "plugin")) {
			struct YVal *options = y_map();
			xs_plugin_fill_host(&form.plugin, address);
			ym_set(proxy, "plugin", y_str(form.plugin.name)); ym_set(options, "mode", y_str("websocket"));
			ym_set_string(options, "host", sip_get(&form.plugin.options, "host"));
			ym_set_string(options, "path", sip_get(&form.plugin.options, "path"));
			if (sip_has(&form.plugin.options, "tls")) {
				ym_set(options, "tls", y_bool(1)); if (form.plugin.insecure) ym_set(options, "skip-cert-verify", y_bool(1));
			}
			ym_set(proxy, "plugin-opts", options);
		}
		mh_apply_dialer(c, proxy, outbound); yv_push(out, proxy);
	}
}

struct ProxyEndpoint { char *address, *user, *pass; int port; struct XHeaders headers; };
static struct ProxyEndpoint *proxy_endpoints(const Json *settings, size_t *count)
{
	struct ProxyEndpoint *out = NULL;
	struct JVec servers = xj_obj_list(settings, "servers");
	size_t n = 0, cap = 0, i;
	for (i = 0; i < servers.n; i++) {
		Json *server = servers.v[i];
		struct JVec users = xj_obj_list(server, "users");
		if (n == cap) { cap = cap ? cap * 2 : 4; out = xrealloc(out, cap * sizeof *out); }
		out[n].address = xj_str(server, "address"); out[n].port = xj_int(server, "port");
		out[n].user = users.n ? xj_str_of(users.v[0], "user", "username", NULL) : xdup("");
		out[n].pass = users.n ? xj_str_raw_of(users.v[0], "pass", "password", NULL) : xdup("");
		out[n].headers = xj_headers(settings, "headers"); n++;
	}
	if (!n && *xj_str(settings, "address")) {
		out = xmalloc(sizeof *out); n = 1;
		out[0].address = xj_str(settings, "address"); out[0].port = xj_int(settings, "port");
		out[0].user = xj_str(settings, "user");
		out[0].pass = *out[0].user ? xj_str_raw(settings, "pass") : xdup("");
		out[0].headers = xj_headers(settings, "headers");
	}
	*count = n; return out;
}
void mh_socks(struct MhConversion *c, const Json *outbound, const char *preferred, struct YVec *out)
{
	Json *settings = settings_of(c, outbound), *stream = xj_obj(outbound, "streamSettings");
	struct ProxyEndpoint *endpoints;
	struct TransportForm form;
	size_t n, i;
	if (!settings) return;
	endpoints = proxy_endpoints(settings, &n);
	if (!n) { mh_fail(c, "the socks outbound has no server"); return; }
	form = xs_transport_form_of("socks", stream); if (form.refusal) { mh_fail(c, form.refusal); return; }
	for (i = 0; i < n; i++) {
		struct ProxyEndpoint *endpoint = &endpoints[i];
		char *name = mh_name(c, preferred, xj_str(outbound, "tag"), "socks5", endpoint->address, endpoint->port);
		struct YVal *proxy = mh_base(c, name, "socks5", endpoint->address, endpoint->port);
		if (!proxy) break;
		ym_set_string(proxy, "username", endpoint->user); ym_set_string(proxy, "password", endpoint->pass); mh_udp(proxy);
		if (stream && !strcmp(xs_security(stream), "tls")) {
			Json *tls = xs_tls(stream);
			char *server_name = xj_str(tls, "serverName");
			size_t said_from = c->diagnostics.n;
			if (*server_name && strcasecmp(server_name, endpoint->address)) {
				mh_failf(c, "tlsSettings.serverName \"%s\" is not the address this node dials, and mihomo's socks5 takes no server name for TLS, so the node would not connect", server_name); break;
			}
			ym_set(proxy, "tls", y_bool(1));
			if (tls && xj_bool(tls, "allowInsecure")) ym_set(proxy, "skip-cert-verify", y_bool(1));
			if (tls) mh_apply_proxy_tls(c, proxy, tls, stream, "socks5", said_from);
			if (c->refusal) break;
		}
		mh_apply_mux(c, proxy, outbound, "socks"); mh_apply_dialer(c, proxy, outbound); yv_push(out, proxy);
	}
}
void mh_http(struct MhConversion *c, const Json *outbound, const char *preferred, struct YVec *out)
{
	Json *settings = settings_of(c, outbound), *stream = xj_obj(outbound, "streamSettings");
	struct ProxyEndpoint *endpoints;
	struct TransportForm form;
	size_t n, i;
	if (!settings) return;
	endpoints = proxy_endpoints(settings, &n);
	if (!n) { mh_fail(c, "the http outbound has no server"); return; }
	form = xs_transport_form_of("http", stream); if (form.refusal) { mh_fail(c, form.refusal); return; }
	for (i = 0; i < n; i++) {
		struct ProxyEndpoint *endpoint = &endpoints[i];
		char *name = mh_name(c, preferred, xj_str(outbound, "tag"), "http", endpoint->address, endpoint->port);
		struct YVal *proxy = mh_base(c, name, "http", endpoint->address, endpoint->port);
		if (!proxy) break;
		ym_set_string(proxy, "username", endpoint->user); ym_set_string(proxy, "password", endpoint->pass);
		if (stream && !strcmp(xs_security(stream), "tls")) {
			Json *tls = xs_tls(stream);
			size_t said_from = c->diagnostics.n;
			ym_set(proxy, "tls", y_bool(1));
			if (tls) {
				ym_set_string(proxy, "sni", xj_str(tls, "serverName"));
				if (xj_bool(tls, "allowInsecure")) ym_set(proxy, "skip-cert-verify", y_bool(1));
				mh_apply_proxy_tls(c, proxy, tls, stream, "HTTP", said_from);
				if (c->refusal) break;
			}
		}
		if (endpoint->headers.n) {
			struct YVal *headers = y_map();
			size_t k, *order = mh_name_order(endpoint->headers.n, endpoint->headers.name);
			for (k = 0; k < endpoint->headers.n; k++) {
				size_t at = order[k]; ym_set_string(headers, endpoint->headers.name[at], endpoint->headers.value[at]);
			}
			ym_set(proxy, "headers", headers);
		}
		mh_apply_mux(c, proxy, outbound, "http"); mh_apply_dialer(c, proxy, outbound); yv_push(out, proxy);
	}
}

static int split_endpoint(const char *raw, char **host, int *port)
{
	struct CvHostPort split;
	if (!*mh_trim(raw)) return 0;
	split = cv_split_host_port(raw);
	if (!split.has_port || split.port < 1 || split.port > 65535) return 0;
	*host = split.host; *port = split.port; return 1;
}
void mh_wireguard(struct MhConversion *c, const Json *outbound, const char *preferred, struct YVec *out)
{
	Json *settings = settings_of(c, outbound);
	struct JVec peers;
	struct StrList dropped, addresses, allowed;
	Json *primary;
	char *secret, *host, *name;
	int port;
	struct YVal *proxy;
	size_t i;
	if (!settings) return;
	{ char *refusal = xc_wg_refusal(settings); if (refusal) { mh_fail(c, refusal); return; } }
	peers = xc_wg_usable_peers(settings); dropped = xc_wg_dropped_peer_notes(settings);
	for (i = 0; i < dropped.n; i++) mh_warn(c, dropped.v[i]);
	primary = peers.v[0]; secret = xj_str(settings, "secretKey");
	if (!split_endpoint(xj_str(primary, "endpoint"), &host, &port)) {
		mh_failf(c, "peer endpoint \"%s\" is not host:port", xj_str(primary, "endpoint")); return;
	}
	name = mh_name(c, preferred, xj_str(outbound, "tag"), "wireguard", host, port);
	proxy = mh_base(c, name, "wireguard", host, port); if (!proxy) return;
	ym_set(proxy, "private-key", y_str(xc_canonical_wireguard_key(secret)));
	ym_set_string(proxy, "public-key", xc_canonical_wireguard_key(xj_str(primary, "publicKey")));
	ym_set_string(proxy, "pre-shared-key", xc_canonical_wireguard_key(xj_str(primary, "preSharedKey")));
	addresses = xj_str_list(settings, "address");
	{
		struct StrList kept = {0};
		for (i = 0; i < addresses.n; i++) {
			char *raw = mh_trim(addresses.v[i]);
			char *prefix;
			if (!*raw) continue;
			prefix = xc_wg_interface_prefix(j_str(raw));
			if (prefix) sl_add(&kept, prefix); else mh_warn(c, xc_wg_address_dropped_note(j_str(raw)));
		}
		if (!kept.n) {
			mh_warnf(c, "the wireguard outbound names no address; %s was assumed - check it against what the server assigned", XJ_WIREGUARD_ASSUMED_ADDRESS);
			sl_add(&kept, XJ_WIREGUARD_ASSUMED_ADDRESS);
		}
		for (i = 0; i < kept.n; i++) {
			char *address = xdup(kept.v[i]), *slash = strchr(address, '/');
			if (slash) *slash = 0;
			if (strchr(address, ':')) { if (!ym_has(proxy, "ipv6")) ym_set(proxy, "ipv6", y_str(address)); }
			else if (!ym_has(proxy, "ip")) ym_set(proxy, "ip", y_str(address));
		}
	}
	allowed = xj_str_list(primary, "allowedIPs"); if (allowed.n) ym_set(proxy, "allowed-ips", mh_flow(&allowed));
	ym_set_int(proxy, "mtu", xj_int(settings, "mtu")); ym_set_int(proxy, "persistent-keepalive", xj_int(primary, "keepAlive"));
	{
		struct XNotes notes = {0};
		size_t n = 0;
		unsigned char *reserved = xj_parse_reserved(xj_opt(settings, "reserved"), &n, &notes);
		for (i = 0; i < notes.n; i++) mh_warn(c, notes.v[i]);
		if (reserved && n) {
			if (n == WG_RESERVED_BYTES) {
				struct YVal *seq = y_seq(1);
				for (i = 0; i < n; i++) ys_push(seq, y_int(reserved[i]));
				ym_set(proxy, "reserved", seq);
			} else mh_warnf(c, "wireguard reserved is %zu bytes and mihomo wants %d, so it was dropped", n, WG_RESERVED_BYTES);
		}
	}
	mh_udp(proxy);
	if (peers.n > 1) {
		struct YVal *list = y_seq(0);
		for (i = 0; i < peers.n; i++) {
			Json *peer = peers.v[i];
			struct YVal *map;
			struct StrList peer_allowed;
			if (!split_endpoint(xj_str(peer, "endpoint"), &host, &port)) {
				mh_warnf(c, "wireguard peer with endpoint \"%s\" was dropped: not host:port", xj_str(peer, "endpoint")); continue;
			}
			map = y_map(); ym_set(map, "server", y_str(host)); ym_set(map, "port", y_int(port));
			ym_set_string(map, "public-key", xc_canonical_wireguard_key(xj_str(peer, "publicKey")));
			ym_set_string(map, "pre-shared-key", xc_canonical_wireguard_key(xj_str(peer, "preSharedKey")));
			peer_allowed = xj_str_list(peer, "allowedIPs");
			if (!peer_allowed.n) { sl_add(&peer_allowed, "0.0.0.0/0"); sl_add(&peer_allowed, "::/0"); }
			ym_set(map, "allowed-ips", mh_flow(&peer_allowed)); ys_push(list, map);
		}
		if (list->seq->n > 1) ym_set(proxy, "peers", list);
	}
	mh_apply_dialer(c, proxy, outbound); yv_push(out, proxy);
}

#endif
