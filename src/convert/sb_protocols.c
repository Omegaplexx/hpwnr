#include "singbox.h"
#ifndef HPWNR_NO_SINGBOX
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

static const char *const vmess_auto_note =
	"vmess security auto is zero under TLS in sing-box, which an Xray server refuses from 26.7.11, so aes-128-gcm - Xray's auto on a device with AES hardware - was written";

int sb_usable_host(const char *address)
{
	char *host = sb_trimmed(address);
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
		if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || strchr("-._", c))) return 0;
	}
	return 1;
}

static Json *first_user(const Json *outbound)
{
	struct XEndpoints endpoints = xj_endpoints(xj_obj(outbound, "settings"));
	return endpoints.n ? endpoints.v[0].user : NULL;
}

static Json *trojan_server(const Json *outbound)
{
	struct JVec servers = xj_servers(xj_obj(outbound, "settings"), "address", NULL);
	return servers.n ? servers.v[0] : NULL;
}

static Json *ss_server(const Json *outbound)
{
	struct JVec servers = xj_ss_servers(outbound);
	return servers.n ? servers.v[0] : NULL;
}

static struct XEndpoint proxy_endpoint(const char *proto, const Json *outbound)
{
	struct XEndpoints endpoints = xj_endpoints(xj_obj(outbound, "settings"));
	struct XEndpoint out = {xdup(""), 0, NULL};
	if (endpoints.n) return endpoints.v[0];
	if (!strcmp(proto, "vmess") && *xj_str(outbound, "server")) {
		out.address = xj_str(outbound, "server");
		out.port = xj_int(outbound, "server_port");
		out.user = j_clone(outbound);
		j_set(out.user, "id", j_str(xj_str(outbound, "uuid")));
	}
	return out;
}

static char *server_refusal(const char *proto, const Json *outbound)
{
	Json *settings = xj_obj(outbound, "settings"), *trojan = trojan_server(outbound), *ss = ss_server(outbound);
	struct CredentialedServer cred = {0};
	struct XEndpoint endpoint = {0};
	const char *address = "";
	int port = 0;
	int has_cred = xj_credentialed_server(settings, &cred);
	if (!strcmp(proto, "vless") || !strcmp(proto, "vmess")) {
		endpoint = proxy_endpoint(proto, outbound); address = endpoint.address; port = endpoint.port;
	} else if (!strcmp(proto, "trojan")) {
		address = xj_str(trojan, "address"); port = xj_int(trojan, "port");
	} else if (!strcmp(proto, "shadowsocks")) {
		address = xj_str_of(ss, "address", "server", NULL);
		port = xj_int(ss, "port") > 0 ? xj_int(ss, "port") : xj_int(ss, "server_port");
	} else if (!strcmp(proto, "socks") || !strcmp(proto, "http")) {
		address = has_cred ? cred.address : ""; port = has_cred ? cred.port : 0;
	} else return NULL;
	if (!sb_usable_host(address) || port < 1 || port > 65535) return xj_unusable_server(proto, address, port);
	if (!strcmp(proto, "vless") || !strcmp(proto, "vmess")) {
		if (!*xj_str(endpoint.user, "id")) return xj_missing_credential(proto, "uuid");
	} else if (!strcmp(proto, "trojan")) {
		if (!*xj_str_raw(trojan, "password")) return xj_missing_credential(proto, "password");
	} else if (!strcmp(proto, "shadowsocks")) {
		char *method = xs_canonical_ss_method(xj_str(ss, "method")), *password;
		if (!*method) return xdup(XJ_MISSING_SS_METHOD_REFUSAL);
		{ char *unknown = xs_unknown_ss_method_refusal(method); if (unknown) return unknown; }
		password = xj_str_raw(ss, "password");
		if (!*password) return xj_missing_credential(proto, "password");
		{ char *bad = xc_ss2022_key_refusal(method, password); if (bad) return bad; }
	}
	return NULL;
}

char *sb_unsupported_reason(const Json *outbound)
{
	const char *proto = xj_protocol(outbound);
	Json *stream = xj_obj(outbound, "streamSettings");
	const char *network, *security;
	char *reason;
	if (!in_list(proto, XS_PROTOCOLS_PROXY) && !in_list(proto, XS_PROTOCOLS_AUX)) {
		if (!*proto) return xdup("no protocol specified");
		if (!strcmp(proto, "masque")) return xdup(XS_MASQUE_OUTBOUND_REFUSAL);
		return fmt("unknown or unimplemented protocol \"%s\"", proto);
	}
	if (in_list(proto, XS_PROTOCOLS_AUX)) return NULL;
	if (!stream) stream = j_obj();
	reason = xj_core_block_of(outbound); if (reason) return reason;
	reason = xs_security_refusal(stream); if (reason) return reason;
	reason = xs_finalmask_refusal(outbound); if (reason) return reason;
	reason = server_refusal(proto, outbound); if (reason) return reason;
	if (!strcmp(proto, "vless")) {
		Json *user = first_user(outbound);
		char *encryption = xj_str(user, "encryption");
		reason = xs_encryption_refusal(encryption); if (reason) return reason;
		reason = xs_flow_refusal(xj_str(user, "flow"), encryption, stream); if (reason) return reason;
	}
	if (!strcmp(proto, "wireguard")) return xc_wg_refusal(xj_obj(outbound, "settings"));
	if (in_list(proto, "hysteria2|hysteria|tuic")) return NULL;
	reason = xs_transport_refusal(outbound); if (reason) return reason;
	{ const char *own = xs_own_transport_of(outbound); if (own) return xs_own_transport_refusal(own); }
	network = xs_stream_method(stream); if (!*network) network = "tcp";
	if (!in_list(network, "tcp|raw||ws|grpc|http|h2|httpupgrade|quic"))
		return fmt("transport \"%s\" has no sing-box equivalent", network);
	if (!strcmp(network, "tcp") || !strcmp(network, "raw")) {
		Json *tcp = xj_obj(stream, "tcpSettings");
		char *header;
		if (!tcp) tcp = xj_obj(stream, "rawSettings");
		header = xj_str(xj_obj(tcp, "header"), "type");
		if (strcmp(*header ? header : "none", "none") && strcmp(header, "http"))
			return fmt("tcp header type \"%s\" is not supported (only the http masquerade is)", header);
	}
	if (!strcmp(network, "quic")) {
		Json *quic = xj_obj(stream, "quicSettings");
		char *qsec = sb_lower(xj_str(quic, "security")), *qheader = sb_lower(xj_str(xj_obj(quic, "header"), "type"));
		if (*qsec && strcmp(qsec, "none")) return fmt("quic transport security \"%s\" is not supported", qsec);
		if (*qheader && strcmp(qheader, "none")) return fmt("quic transport header \"%s\" is not supported", qheader);
	}
	security = xs_security(stream);
	if (!strcmp(proto, "vless")) {
		char *encryption = xj_str(first_user(outbound), "encryption");
		if (*encryption && strcmp(encryption, "none"))
			return fmt("vless encryption \"%s\" is not supported (only \"none\" is)", encryption);
	}
	if (in_list(proto, "shadowsocks|socks|http")) {
		struct TransportForm form = xs_transport_form_of(proto, stream);
		if (form.refusal) return form.refusal;
		if (!strcmp(proto, "socks") && !strcmp(security, "tls"))
			return xdup("sing-box's socks outbound has no TLS, and a node written without it connects to nothing");
	}
	if (!strcmp(proto, "shadowsocks")) {
		Json *server = ss_server(outbound);
		char *raw = xj_str(server, "method"), *method = xs_canonical_ss_method(raw);
		if (!in_list(method, XS_SS_METHODS_OK)) return fmt("shadowsocks method \"%s\" has no sing-box equivalent", raw);
		{ struct ServerPlugin plugin = xs_server_plugin_of(server); if (plugin.refusal) return plugin.refusal; }
	}
	if (!strcmp(network, "grpc")) return sb_grpc_path_refusal(stream);
	return NULL;
}

static void apply_proxy(Json *outbound, const Json *xray)
{
	char *chain = xj_chain_tag(xray);
	if (*chain) j_set(outbound, "detour", j_str(chain));
}

static const struct { const char *key, *why; } sockopt_drops[] = {
	{"tproxy", "is an inbound-side option and was dropped"},
	{"tcpNoDelay", "has no sing-box equivalent and was dropped"},
	{"tcpUserTimeout", "has no sing-box equivalent and was dropped"},
	{"tcpWindowClamp", "has no sing-box equivalent and was dropped"},
	{"tcpcongestion", "has no sing-box equivalent and was dropped"},
	{"V6Only", "has no sing-box equivalent and was dropped"},
	{"tcpMaxSeg", "has no sing-box equivalent and was dropped"},
	{"penetrate", "has no sing-box equivalent and was dropped"},
	{"addressPortStrategy", "has no sing-box equivalent and was dropped"},
	{"happyEyeballs", "tunes Happy Eyeballs per outbound, which sing-box sets for the whole dialer, so it was dropped"},
	{"customSockopt", "sets raw socket options, which sing-box cannot express"},
	{"domainStrategy", "is set for the whole route rather than per outbound, so the route's resolver strategy decides instead"}
};

static void apply_sockopt(Json *outbound, const Json *stream, const char *resolver_tag, struct XNotes *notes)
{
	Json *sock = xj_obj(stream, "sockopt");
	size_t i;
	char *name;
	const char *strategy;
	if (!sock) return;
	name = xj_domain_strategy_name(j_opt_str(sock, "domainStrategy", ""));
	strategy = xj_domain_strategy(name);
	if (strategy && *strategy && !j_has(outbound, "domain_resolver") && resolver_tag) {
		Json *resolver = j_obj();
		j_set(resolver, "server", j_str(resolver_tag)); j_set(resolver, "strategy", j_str(strategy));
		j_set(outbound, "domain_resolver", resolver);
	}
	if (xj_opt(sock, "tcpFastOpen") && xj_opt(sock, "tcpFastOpen")->t == J_BOOL)
		j_set(outbound, "tcp_fast_open", j_bool(xj_opt(sock, "tcpFastOpen")->b));
	if (xj_asks_keepalive(sock))
		xn_add(notes, "sockopt.tcpKeepAliveIdle / tcpKeepAliveInterval were dropped: sing-box has these fields only since 1.13, and writing them would stop a 1.12 core loading the configuration");
	if (xj_opt(sock, "mark") && xj_opt(sock, "mark")->t == J_NUM) {
		int64_t mark = f2i(xj_opt(sock, "mark")->n);
		if (mark > 0 && (uint64_t)mark <= 0xffffffffULL) j_set(outbound, "routing_mark", j_int(mark));
	}
	if (*sb_trimmed(j_opt_str(sock, "interface", ""))) j_set(outbound, "bind_interface", j_str(sb_trimmed(j_opt_str(sock, "interface", ""))));
	if (xj_opt(sock, "tcpMptcp") && xj_opt(sock, "tcpMptcp")->t == J_BOOL && xj_opt(sock, "tcpMptcp")->b)
		j_set(outbound, "tcp_multi_path", j_bool(1));
	for (i = 0; i < sizeof sockopt_drops / sizeof sockopt_drops[0]; i++)
		if (xj_truthy(xj_opt(sock, sockopt_drops[i].key))) xn_addf(notes, "sockopt.%s %s", sockopt_drops[i].key, sockopt_drops[i].why);
}

static void report_extras(const Json *xray, const Json *stream, struct XNotes *notes, int tls_fragment)
{
	struct StrList features = xs_finalmask_features(xray, tls_fragment);
	struct StrList older;
	size_t i;
	char *chain;
	for (i = 0; i < features.n; i++) xn_addf(notes, "%s is Xray's own and has no sing-box equivalent, so it was dropped", features.v[i]);
	if (*xj_str(xray, "targetStrategy"))
		xn_add(notes, "targetStrategy picks the address family this outbound dials with, which sing-box decides for the whole route, so it was dropped");
	if (xj_has(stream, "downloadSettings")) xn_add(notes, XS_MISPLACED_DOWNLOAD_SETTINGS);
	if (xj_has(stream, "dialerProxy")) xn_add(notes, XS_MISPLACED_DIALER_PROXY);
	older = xs_older_config_leniencies(xray);
	for (i = 0; i < older.n; i++) xn_add(notes, older.v[i]);
	chain = xj_chain_conflict_note(xray); if (chain) xn_add(notes, chain);
}

static void report_mux(const Json *xray, struct XNotes *notes)
{
	Json *mux = xj_obj(xray, "mux");
	if (mux && xj_truthy(xj_opt(mux, "enabled")))
		xn_add(notes, "mux is Xray's own multiplexer (mux.cool) and sing-box implements a different one, so it was dropped; the node connects without multiplexing");
}

static void apply_send_through(Json *outbound, const Json *xray, struct XNotes *notes)
{
	char *address;
	if (!xj_binds_local_address(xray)) return;
	address = xj_str(xray, "sendThrough");
	if (cv_parse_inet4(address)) j_set(outbound, "inet4_bind_address", j_str(address));
	else if (cv_parse_inet6(address)) j_set(outbound, "inet6_bind_address", j_str(address));
	else xn_addf(notes, "sendThrough \"%s\" is not an IP address, and sing-box binds to an address rather than a name, so it was dropped", address);
}

static struct SbOutbound finish_proxy(Json *outbound, const Json *xray, const Json *stream,
	const char *resolver_tag, struct XNotes notes)
{
	struct SbOutbound result = {NULL, NULL, notes};
	char *server = xj_str(outbound, "server"), *type = xj_str(outbound, "type");
	int port = xj_int(outbound, "server_port"), fragment = 0, applied;
	const char *credential = NULL;
	if (!sb_usable_host(server) || port < 1 || port > 65535) {
		xn_add(&result.notes, xj_unusable_server(type, server, port)); return result;
	}
	if (!strcmp(type, "vless") || !strcmp(type, "vmess")) credential = "uuid";
	else if (!strcmp(type, "trojan") || !strcmp(type, "shadowsocks")) credential = "password";
	if (credential && !*xj_str(outbound, credential)) {
		xn_add(&result.notes, xj_missing_credential(type, credential)); return result;
	}
	apply_proxy(outbound, xray);
	apply_sockopt(outbound, stream, resolver_tag, &result.notes);
	report_mux(xray, &result.notes);
	apply_send_through(outbound, xray, &result.notes);
	sb_apply_tls_fragment(outbound, xj_obj(xs_tcp_mask(stream, "fragment"), "settings"), &applied);
	fragment = applied;
	if (applied) xn_addf(&result.notes, "finalmask.tcp mask \"fragment\": %s", sb_tls_fragment_note());
	report_extras(xray, stream, &result.notes, fragment);
	result.outbound = outbound; result.kind = "proxy";
	return result;
}

static void tls_and_transport(Json *outbound, const Json *stream, struct XNotes *notes)
{
	const char *address = j_opt_str(outbound, "server", "");
	Json *tls = sb_build_tls(stream, address, notes), *transport;
	if (tls) j_set(outbound, "tls", tls);
	transport = sb_build_transport(stream, notes);
	if (transport) { sb_keep_xray_host(stream, tls, transport, address); j_set(outbound, "transport", transport); }
}

static const char *packet_encoding(const Json *outbound, const char *proto)
{
	Json *settings = xj_obj(outbound, "settings"), *raw = xj_opt(settings, "packetEncoding");
	char *text;
	if (!raw) {
		Json *vnext = xj_arr(settings, "vnext"), *user = xj_arr(vnext && vnext->len ? j_arr_obj(vnext, 0) : NULL, "users");
		raw = xj_opt(user && user->len ? j_arr_obj(user, 0) : NULL, "packetEncoding");
	}
	if (!raw) return NULL;
	text = sb_lower(sb_value_text(raw));
	if (!strcmp(text, "xudp")) return strcmp(proto, "vless") ? "xudp" : NULL;
	if (!strcmp(text, "none") || !*text) return !strcmp(proto, "vless") ? "" : NULL;
	return NULL;
}

static struct SbOutbound build_vless_vmess(const Json *xray, const char *proto, const char *tag,
	const char *resolver_tag, struct XNotes notes)
{
	Json *settings = xj_obj(xray, "settings"), *stream = xj_obj(xray, "streamSettings");
	struct XEndpoint endpoint = proxy_endpoint(proto, xray);
	Json *user = endpoint.user ? endpoint.user : j_obj(), *outbound = j_obj();
	const char *encoding;
	if (!stream) stream = j_obj();
	if (!strcmp(proto, "vless") && *xj_str(settings, "seed")) xn_add(&notes, XJ_UNUSED_VLESS_SEED);
	j_set(outbound, "type", j_str(proto)); j_set(outbound, "tag", j_str(tag));
	j_set(outbound, "server", j_str(endpoint.address)); j_set(outbound, "server_port", j_int(endpoint.port));
	j_set(outbound, "uuid", j_str(xj_str(user, "id")));
	if (!strcmp(proto, "vless")) {
		char *flow = xs_normalize_flow(xj_str(user, "flow")); if (*flow) j_set(outbound, "flow", j_str(flow));
	} else {
		Json *padding;
		char *experiments;
		char *note;
		j_set(outbound, "security", j_str(xj_vmess_security(user)));
		note = xj_vmess_security_note(user); if (note) xn_add(&notes, note);
		j_set(outbound, "alter_id", j_int(0));
		note = xj_vmess_alterid_note(user); if (note) xn_add(&notes, note);
		padding = xj_opt(user, "global_padding"); if (!padding) padding = xj_opt(user, "globalPadding");
		if (!padding) j_set(outbound, "global_padding", j_bool(1));
		else if (padding->t == J_BOOL) j_set(outbound, "global_padding", j_bool(padding->b));
		else j_set(outbound, "global_padding", j_bool(!strcasecmp(sb_value_text(padding), "true")));
		experiments = xj_str(user, "experiments");
		if (strstr(experiments, "AuthenticatedLength")) j_set(outbound, "authenticated_length", j_bool(1));
		if (strstr(experiments, "NoTerminationSignal"))
			xn_add(&notes, "the vmess NoTerminationSignal experiment has no sing-box equivalent and was dropped");
	}
	encoding = packet_encoding(xray, proto); if (encoding) j_set(outbound, "packet_encoding", j_str(encoding));
	tls_and_transport(outbound, stream, &notes);
	if (!strcmp(proto, "vmess") && !strcmp(j_opt_str(outbound, "security", ""), "auto") && j_has(outbound, "tls")) {
		j_set(outbound, "security", j_str("aes-128-gcm")); xn_add(&notes, vmess_auto_note);
	}
	return finish_proxy(outbound, xray, stream, resolver_tag, notes);
}

static struct SbOutbound build_trojan(const Json *xray, const char *tag, const char *resolver_tag, struct XNotes notes)
{
	Json *server = trojan_server(xray), *outbound = j_obj(), *stream = xj_obj(xray, "streamSettings");
	if (!stream) stream = j_obj();
	j_set(outbound, "type", j_str("trojan")); j_set(outbound, "tag", j_str(tag));
	j_set(outbound, "server", j_str(xj_str(server, "address"))); j_set(outbound, "server_port", j_int(xj_int(server, "port")));
	j_set(outbound, "password", j_str(xj_str_raw(server, "password")));
	tls_and_transport(outbound, stream, &notes);
	return finish_proxy(outbound, xray, stream, resolver_tag, notes);
}

static void put_plugin(Json *outbound, struct ServerPlugin *plugin)
{
	char *rendered, *options;
	xs_plugin_own_defaults(plugin);
	rendered = sip_render(plugin->name, &plugin->options);
	options = strchr(rendered, ';');
	j_set(outbound, "plugin", j_str(plugin->name));
	if (options && options[1]) j_set(outbound, "plugin_opts", j_str(options + 1));
}

static struct SbOutbound build_shadowsocks(const Json *xray, const char *tag, const char *resolver_tag, struct XNotes notes)
{
	Json *server = ss_server(xray), *outbound = j_obj(), *stream = xj_obj(xray, "streamSettings");
	char *raw = xj_str(server, "method"), *address = xj_str_of(server, "address", "server", NULL);
	struct ServerPlugin own = xs_server_plugin_of(server), transport;
	struct TransportForm form;
	if (!stream) stream = j_obj();
	form = xs_transport_form_of("shadowsocks", stream);
	transport = form.plugin;
	j_set(outbound, "type", j_str("shadowsocks")); j_set(outbound, "tag", j_str(tag));
	j_set(outbound, "server", j_str(address));
	j_set(outbound, "server_port", j_int(xj_int(server, "port") > 0 ? xj_int(server, "port") : xj_int(server, "server_port")));
	j_set(outbound, "method", j_str(xs_canonical_ss_method(raw))); j_set(outbound, "password", j_str(xj_str_raw(server, "password")));
	if (own.present) {
		size_t i;
		put_plugin(outbound, &own);
		for (i = 0; i < own.notes.n; i++) xn_add(&notes, own.notes.v[i]);
		if (form.has_plugin) xn_add(&notes, xs_displaced_transport_note(&own, transport.insecure));
	} else if (form.has_plugin) {
		xs_plugin_fill_host(&transport, address);
		put_plugin(outbound, &transport);
		{ char *lost = xs_plugin_insecure_lost(&transport); if (lost) xn_add(&notes, lost); }
	}
	return finish_proxy(outbound, xray, stream, resolver_tag, notes);
}

static Json *credentialed(const char *type, const char *tag, const Json *settings)
{
	struct CredentialedServer server = {0};
	Json *outbound = j_obj();
	xj_credentialed_server(settings, &server);
	j_set(outbound, "type", j_str(type)); j_set(outbound, "tag", j_str(tag));
	j_set(outbound, "server", j_str(server.address)); j_set(outbound, "server_port", j_int(server.port));
	if (server.has_user) { j_set(outbound, "username", j_str(server.username)); j_set(outbound, "password", j_str(server.password)); }
	return outbound;
}

static struct SbOutbound build_socks(const Json *xray, const char *tag, const char *resolver_tag, struct XNotes notes)
{
	Json *settings = xj_obj(xray, "settings"), *stream = xj_obj(xray, "streamSettings"), *servers = xj_arr(settings, "servers");
	Json *server = servers && servers->len ? j_arr_obj(servers, 0) : NULL, *version;
	Json *outbound = credentialed("socks", tag, settings);
	if (!stream) stream = j_obj();
	version = xj_opt(server, "version"); if (!version) version = xj_opt(settings, "version");
	if (version) {
		char *text = sb_value_text(version), *v = text;
		while (!strncmp(v, "socks", 5)) v += 5;
		if (in_list(v, "4|4a|5")) j_set(outbound, "version", j_str(v));
	}
	return finish_proxy(outbound, xray, stream, resolver_tag, notes);
}

static struct SbOutbound build_http(const Json *xray, const char *tag, const char *resolver_tag, struct XNotes notes)
{
	Json *settings = xj_obj(xray, "settings"), *stream = xj_obj(xray, "streamSettings"), *outbound = credentialed("http", tag, settings);
	struct XHeaders headers = xj_headers(settings, "headers");
	Json *tls;
	size_t i;
	if (!stream) stream = j_obj();
	if (headers.n) {
		Json *map = j_obj();
		for (i = 0; i < headers.n; i++) j_set(map, headers.name[i], j_str(headers.value[i]));
		j_set(outbound, "headers", map);
	}
	tls = sb_build_tls(stream, j_opt_str(outbound, "server", ""), &notes); if (tls) j_set(outbound, "tls", tls);
	return finish_proxy(outbound, xray, stream, resolver_tag, notes);
}

static struct SbOutbound build_freedom(const Json *xray, const char *tag, const char *resolver_tag, struct XNotes notes)
{
	Json *settings = xj_obj(xray, "settings"), *outbound = j_obj();
	char *name = xj_domain_strategy_name(j_opt_str(settings, "domainStrategy", ""));
	const char *strategy = xj_domain_strategy(name);
	j_set(outbound, "type", j_str("direct")); j_set(outbound, "tag", j_str(tag));
	if (strategy && *strategy && resolver_tag) {
		Json *resolver = j_obj(); j_set(resolver, "server", j_str(resolver_tag)); j_set(resolver, "strategy", j_str(strategy));
		j_set(outbound, "domain_resolver", resolver);
	}
	if (xj_has(settings, "fragment"))
		xn_add(&notes, "freedom.fragment splits packets on the way out and sing-box has no such option on a direct outbound, so it was dropped");
	if (*j_opt_str(settings, "redirect", ""))
		xn_add(&notes, "freedom.redirect rewrites the destination and sing-box removed that option, so it was dropped");
	if (xj_has(settings, "noises")) xn_add(&notes, "freedom.noises has no sing-box equivalent and was dropped");
	apply_proxy(outbound, xray);
	return (struct SbOutbound){outbound, "aux", notes};
}

static Json *reserved_bytes(const Json *raw, struct XNotes *notes)
{
	unsigned char *bytes;
	size_t n, i;
	Json *out;
	if (!xj_truthy(raw)) return NULL;
	bytes = xj_parse_reserved(raw, &n, notes);
	if (!bytes) return NULL;
	if (n != WG_RESERVED_BYTES) {
		xn_addf(notes, "wireguard reserved is %zu bytes where sing-box wants three, so it was dropped", n); return NULL;
	}
	out = j_arr(); for (i = 0; i < n; i++) j_push(out, j_int(bytes[i])); return out;
}

static char *prefix_key(const char *prefix)
{
	const char *slash = strchr(prefix, '/');
	char *ip = cv_canonical_ip(slash ? xdupn(prefix, (size_t)(slash - prefix)) : prefix);
	return ip ? fmt("%s/%s", ip, slash ? slash + 1 : "") : NULL;
}

static Json *build_wireguard(const Json *xray, const Json *settings, const char *tag,
	const char *resolver_tag, struct XNotes *notes)
{
	Json *raw = xj_opt(settings, "address"), *addresses = j_arr(), *endpoint = j_obj(), *peers = j_arr();
	struct StrList seen = {0, 0, 0};
	struct JVec list = sb_list(raw), usable;
	struct StrList dropped;
	size_t i;
	for (i = 0; i < list.n; i++) {
		char *prefix, *key;
		if (!list.v[i] || list.v[i]->t == J_NULL || (list.v[i]->t == J_STR && !list.v[i]->sl)) continue;
		prefix = xc_wg_interface_prefix(list.v[i]);
		if (!prefix) { xn_add(notes, xc_wg_address_dropped_note(list.v[i])); continue; }
		key = prefix_key(prefix);
		if (key && sb_has(&seen, key)) continue;
		if (key) sb_add(&seen, key);
		j_push(addresses, j_str(prefix));
		if (raw->t != J_ARR) break;
	}
	j_set(endpoint, "type", j_str("wireguard")); j_set(endpoint, "tag", j_str(tag));
	if (addresses->len) j_set(endpoint, "address", addresses);
	else {
		j_push(addresses, j_str(XJ_WIREGUARD_ASSUMED_ADDRESS)); j_set(endpoint, "address", addresses);
		xn_addf(notes, "the wireguard outbound names no address; %s was assumed - check it against what the server assigned", XJ_WIREGUARD_ASSUMED_ADDRESS);
	}
	j_set(endpoint, "private_key", j_str(xc_canonical_wireguard_key(j_opt_str(settings, "secretKey", ""))));
	if (xj_truthy(xj_opt(settings, "mtu"))) j_set(endpoint, "mtu", j_int(xj_int(settings, "mtu")));
	if (xj_truthy(xj_opt(settings, "workers"))) j_set(endpoint, "workers", j_int(xj_int(settings, "workers")));
	{
		Json *shared = reserved_bytes(xj_opt(settings, "reserved"), notes);
		usable = xc_wg_usable_peers(settings);
		for (i = 0; i < usable.n; i++) {
			Json *entry = usable.v[i], *peer = j_obj(), *allowed, *own;
			struct CvHostPort hp = cv_split_host_port(xj_str_raw(entry, "endpoint"));
			j_set(peer, "address", j_str(hp.host)); j_set(peer, "port", j_int(hp.has_port ? hp.port : 0));
			j_set(peer, "public_key", j_str(xc_canonical_wireguard_key(j_opt_str(entry, "publicKey", ""))));
			allowed = xj_arr(entry, "allowedIPs");
			if (allowed && allowed->len) j_set(peer, "allowed_ips", j_clone(allowed));
			else {
				Json *def = j_arr(); j_push(def, j_str("0.0.0.0/0")); j_push(def, j_str("::/0")); j_set(peer, "allowed_ips", def);
			}
			if (*j_opt_str(entry, "preSharedKey", ""))
				j_set(peer, "pre_shared_key", j_str(xc_canonical_wireguard_key(j_opt_str(entry, "preSharedKey", ""))));
			if (xj_truthy(xj_opt(entry, "keepAlive"))) j_set(peer, "persistent_keepalive_interval", j_int(xj_int(entry, "keepAlive")));
			own = reserved_bytes(xj_opt(entry, "reserved"), notes); if (!own) own = shared ? j_clone(shared) : NULL;
			if (own) j_set(peer, "reserved", own);
			j_push(peers, peer);
		}
	}
	dropped = xc_wg_dropped_peer_notes(settings);
	for (i = 0; i < dropped.n; i++) xn_add(notes, dropped.v[i]);
	if (peers->len) j_set(endpoint, "peers", peers);
	apply_proxy(endpoint, xray);
	apply_sockopt(endpoint, xj_obj(xray, "streamSettings"), resolver_tag, notes);
	apply_send_through(endpoint, xray, notes);
	report_extras(xray, xj_obj(xray, "streamSettings"), notes, 0);
	return endpoint;
}

char *sb_blackhole_note(const Json *outbound, size_t index)
{
	Json *response = xj_obj(xj_obj(outbound, "settings"), "response");
	if (strcmp(j_opt_str(response, "type", ""), "http")) return NULL;
	return fmt("outbounds[%zu] (blackhole): the canned HTTP response has no sing-box equivalent; the connection is closed instead", index);
}

struct SbOutbound sb_build_outbound(const Json *xray, const char *resolver_tag)
{
	const char *proto = xj_protocol(xray), *tag = *xj_str(xray, "tag") ? xj_str(xray, "tag") : proto;
	struct XNotes notes = {0};
	Json *settings = xj_obj(xray, "settings"), *stream = xj_obj(xray, "streamSettings"), *outbound;
	if (!strcmp(proto, "freedom")) return build_freedom(xray, tag, resolver_tag, notes);
	if (!settings) settings = j_obj();
	if (!stream) stream = j_obj();
	if (!strcmp(proto, "wireguard")) {
		outbound = build_wireguard(xray, settings, tag, resolver_tag, &notes);
		return (struct SbOutbound){outbound, "wireguard", notes};
	}
	if (in_list(proto, "hysteria2|hysteria|tuic")) {
		if (!strcmp(proto, "hysteria2")) outbound = sb_hysteria2(xray, &notes);
		else if (!strcmp(proto, "hysteria")) outbound = xh_is_hysteria2(settings, stream) ? sb_hysteria2(xray, &notes) : sb_hysteria1(xray, &notes);
		else outbound = sb_tuic(xray, &notes);
		if (outbound) {
			j_set(outbound, "tag", j_str(tag));
			apply_sockopt(outbound, stream, resolver_tag, &notes);
			apply_send_through(outbound, xray, &notes);
			report_extras(xray, stream, &notes, 0);
		}
		return (struct SbOutbound){outbound, proto, notes};
	}
	if (!strcmp(proto, "vless") || !strcmp(proto, "vmess")) return build_vless_vmess(xray, proto, tag, resolver_tag, notes);
	if (!strcmp(proto, "trojan")) return build_trojan(xray, tag, resolver_tag, notes);
	if (!strcmp(proto, "shadowsocks")) return build_shadowsocks(xray, tag, resolver_tag, notes);
	if (!strcmp(proto, "socks")) return build_socks(xray, tag, resolver_tag, notes);
	if (!strcmp(proto, "http")) return build_http(xray, tag, resolver_tag, notes);
	return (struct SbOutbound){NULL, NULL, notes};
}

#endif
