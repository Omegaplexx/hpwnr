#include "mihomo.h"
#ifndef HPWNR_NO_MIHOMO
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

static int hop_seconds(const char *text, int *seconds)
{
	int64_t value;
	if (!parse_i64(text, &value) || value < -2147483647LL - 1 || value > 2147483647LL) return 0;
	*seconds = (int)value;
	return 1;
}
static void hysteria_tls_extras(struct MhConversion *c, struct YVal *proxy, const Json *settings,
	const Json *stream)
{
	size_t said_from = c->diagnostics.n;
	Json *own = xj_obj(settings, "tls"), *tls;
	if (own) {
		mh_apply_cert_pin_value(c, proxy, xj_str(own, "pinSHA256"), "hysteria settings tls.pinSHA256");
		mh_apply_ech_value(c, proxy, xj_str(own, "ech"), "hysteria settings tls.ech");
	}
	tls = xs_tls(stream);
	if (!tls) return;
	mh_apply_proxy_tls(c, proxy, tls, stream, "QUIC", said_from);
	if (!c->refusal) mh_apply_ech(c, proxy, tls);
}
static void hopping(struct MhConversion *c, struct YVal *proxy, const char *ports, char **joined)
{
	struct HopPorts parsed = xh_hop_ports(ports);
	struct StrList notes = xh_hop_ports_notes(&parsed);
	size_t i;
	for (i = 0; i < notes.n; i++) mh_warn(c, notes.v[i]);
	*joined = xh_hop_ports_joined(&parsed);
	ym_set_string(proxy, "ports", *joined);
}
void mh_hysteria2(struct MhConversion *c, const Json *outbound, const char *preferred, struct YVec *out)
{
	Json *settings = xj_obj(outbound, "settings"), *stream = xj_obj(outbound, "streamSettings");
	struct HysteriaEndpoints endpoints;
	struct HysteriaTls tls;
	char *mode = NULL, *obfs_password = NULL;
	size_t i;
	if (!settings) settings = j_obj();
	xh_parsed_obfs_anywhere(settings, &mode, &obfs_password);
	tls = xh_tls(settings, stream);
	endpoints = xh_endpoints(settings, stream);
	for (i = 0; i < endpoints.n && !c->refusal; i++) {
		struct HysteriaEndpoint *endpoint = &endpoints.v[i];
		struct HysteriaParams params;
		struct YVal *proxy;
		struct StrList notes;
		struct XNotes stream_notes = {0};
		char *name, *ports, *password, *joined, *hop_note = NULL;
		struct HopInterval hop;
		size_t k;
		int port;
		memset(&params, 0, sizeof params);
		params.hop_interval = *endpoint->hop_interval ? endpoint->hop_interval : xh_hop_interval_of(settings);
		if (!*params.hop_interval) params.hop_interval = xh_hop_interval_of(outbound);
		params.obfs = mode; params.obfs_password = obfs_password;
		xh_params_from_stream(&params, &stream_notes, stream);
		for (k = 0; k < stream_notes.n; k++) mh_warn(c, stream_notes.v[k]);
		port = endpoint->port;
		ports = cv_firstn(3, endpoint->ports, params.ports, NULL);
		if (!port && *ports) { int first = xh_first_port_of_range(ports); if (first > 0) port = first; }
		name = mh_name(c, preferred, xj_str(outbound, "tag"), "hysteria2", endpoint->address, port);
		proxy = mh_base(c, name, "hysteria2", endpoint->address, port); if (!proxy) break;
		hopping(c, proxy, ports, &joined);
		password = cv_firstn(3, endpoint->password, params.password, NULL);
		if (!*password) { mh_fail(c, XJ_MISSING_HYSTERIA2_PASSWORD_REFUSAL); break; }
		notes = xh_brutal_rate_notes(stream);
		for (k = 0; k < notes.n; k++) mh_warn(c, notes.v[k]);
		ym_set(proxy, "password", y_str(password));
		if (*params.obfs) {
			char *type = mh_lower(params.obfs), *refusal = xh_obfs_refusal(type, params.obfs_password);
			if (refusal) { mh_fail(c, refusal); break; }
			if (strcmp(type, "salamander") && strcmp(type, "gecko")) {
				mh_failf(c, "hysteria2 obfuscation \"%s\" has no mihomo equivalent", params.obfs); break;
			}
			ym_set(proxy, "obfs", y_str(type)); ym_set(proxy, "obfs-password", y_str(params.obfs_password));
			if (!strcmp(type, "gecko")) {
				ym_set_int(proxy, "obfs-min-packet-size", params.obfs_min_size);
				ym_set_int(proxy, "obfs-max-packet-size", params.obfs_max_size);
			}
		} else if (*params.obfs_password) {
			ym_set(proxy, "obfs", y_str("salamander")); ym_set(proxy, "obfs-password", y_str(params.obfs_password));
		}
		for (k = 0; k < 2; k++) {
			const char *key = k ? "down" : "up";
			char *raw = cv_firstn(3, k ? endpoint->down : endpoint->up, k ? params.down : params.up, NULL);
			char *rate = xh_core_rate_string(raw, 2);
			if (!rate) mh_warnf(c, "the %s rate \"%s\" is not one Hysteria reads, so it was dropped and the core will pace itself", key, raw);
			else ym_set_string(proxy, key, rate);
		}
		hop = xh_dialable_hop_interval(params.hop_interval, &hop_note);
		if (*joined && hop_note) mh_warn(c, hop_note);
		if (hop.high && *hop.high) ym_set(proxy, "hop-interval", y_str(fmt("%s-%s", hop.low, hop.high)));
		else {
			int seconds;
			if (hop_seconds(hop.low, &seconds)) ym_set(proxy, "hop-interval", y_int(seconds));
		}
		ym_set_string(proxy, "sni", tls.sni);
		if (tls.alpn.n) ym_set(proxy, "alpn", mh_flow(&tls.alpn));
		if (tls.insecure) ym_set(proxy, "skip-cert-verify", y_bool(1));
		hysteria_tls_extras(c, proxy, settings, stream);
		if (c->refusal) break;
		{ char *note = xs_quic_protocol_fingerprint_note(xs_tls(stream)); if (note) mh_warn(c, note); }
		ym_set_string(proxy, "bbr-profile", params.bbr_profile);
		ym_set_int(proxy, "cwnd", xj_int(settings, "cwnd"));
		ym_set_int(proxy, "udp-mtu", xj_int(settings, "udpMTU"));
		if (params.init_stream_window > 0) ym_set(proxy, "initial-stream-receive-window", y_int(params.init_stream_window));
		if (params.max_stream_window > 0) ym_set(proxy, "max-stream-receive-window", y_int(params.max_stream_window));
		if (params.init_connection_window > 0) ym_set(proxy, "initial-connection-receive-window", y_int(params.init_connection_window));
		if (params.max_connection_window > 0) ym_set(proxy, "max-connection-receive-window", y_int(params.max_connection_window));
		mh_udp(proxy); mh_apply_dialer(c, proxy, outbound); yv_push(out, proxy);
	}
}
void mh_hysteria(struct MhConversion *c, const Json *outbound, const char *preferred, struct YVec *out)
{
	Json *settings = xj_obj(outbound, "settings"), *stream = xj_obj(outbound, "streamSettings");
	struct HysteriaEndpoints endpoints;
	struct HysteriaTls tls;
	char *mode = NULL, *obfs_password = NULL;
	size_t i;
	if (!settings) settings = j_obj();
	if (xh_is_hysteria2(settings, stream)) { mh_hysteria2(c, outbound, preferred, out); return; }
	xh_parsed_obfs_anywhere(settings, &mode, &obfs_password);
	tls = xh_tls(settings, stream);
	endpoints = xh_endpoints(settings, stream);
	for (i = 0; i < endpoints.n && !c->refusal; i++) {
		struct HysteriaEndpoint *endpoint = &endpoints.v[i];
		struct YVal *proxy;
		char *name = mh_name(c, preferred, xj_str(outbound, "tag"), "hysteria", endpoint->address, endpoint->port);
		char *up, *down, *joined;
		proxy = mh_base(c, name, "hysteria", endpoint->address, endpoint->port); if (!proxy) break;
		ym_set_string(proxy, "auth-str", endpoint->password);
		up = xh_core_rate_string(endpoint->up, 1); down = xh_core_rate_string(endpoint->down, 1);
		if (!up || !down) {
			const char *bad = !up ? endpoint->up : endpoint->down;
			mh_failf(c, "hysteria v1 needs both up and down rates, and \"%s\" is not a rate Hysteria reads", bad); break;
		}
		if (!*up || !*down) { mh_fail(c, "hysteria v1 needs both up and down rates"); break; }
		ym_set(proxy, "up", y_str(up)); ym_set(proxy, "down", y_str(down));
		if (*obfs_password) ym_set(proxy, "obfs", y_str(obfs_password));
		else if (*mode) ym_set(proxy, "obfs", y_str(mode));
		ym_set_string(proxy, "sni", tls.sni);
		if (tls.alpn.n) ym_set(proxy, "alpn", mh_flow(&tls.alpn));
		if (tls.insecure) ym_set(proxy, "skip-cert-verify", y_bool(1));
		hysteria_tls_extras(c, proxy, settings, stream);
		if (c->refusal) break;
		{ char *note = xs_quic_protocol_fingerprint_note(xs_tls(stream)); if (note) mh_warn(c, note); }
		hopping(c, proxy, endpoint->ports, &joined);
		mh_udp(proxy); mh_apply_dialer(c, proxy, outbound); yv_push(out, proxy);
	}
}

struct TuicEndpoint { char *address, *uuid, *password, *token; int port; Json *server; };
void mh_tuic(struct MhConversion *c, const Json *outbound, const char *preferred, struct YVec *out)
{
	Json *settings = xj_obj(outbound, "settings"), *stream = xj_obj(outbound, "streamSettings");
	struct JVec servers;
	struct TuicEndpoint *endpoints = NULL;
	size_t n = 0, cap = 0, i;
	if (!settings) settings = (Json *)outbound;
	servers = xj_obj_list(settings, "servers");
	for (i = 0; i < servers.n; i++) {
		Json *server = servers.v[i];
		struct TuicEndpoint e;
		if (n == cap) { cap = cap ? cap * 2 : 4; endpoints = xrealloc(endpoints, cap * sizeof *endpoints); }
		e.address = cv_firstn(3, xj_str(server, "address"), xj_str(server, "server"), NULL);
		e.port = xj_int(server, "port"); e.uuid = xj_str(server, "uuid");
		e.password = xj_str_raw(server, "password"); e.token = xj_str(server, "token"); e.server = server;
		endpoints[n++] = e;
	}
	if (!n) {
		endpoints = xmalloc(sizeof *endpoints); n = 1;
		endpoints[0].address = cv_firstn(3, xj_str(settings, "address"), xj_str(settings, "server"), NULL);
		endpoints[0].port = xj_int(settings, "port") > 0 ? xj_int(settings, "port") : xj_int(settings, "server_port");
		endpoints[0].uuid = xj_str(settings, "uuid"); endpoints[0].password = xj_str_raw(settings, "password");
		endpoints[0].token = xj_str(settings, "token"); endpoints[0].server = NULL;
	}
	for (i = 0; i < n && !c->refusal; i++) {
		struct TuicEndpoint *endpoint = &endpoints[i];
		char *name = mh_name(c, preferred, xj_str(outbound, "tag"), "tuic", endpoint->address, endpoint->port);
		struct YVal *proxy = mh_base(c, name, "tuic", endpoint->address, endpoint->port);
		struct HysteriaTls tls;
		size_t said_from = c->diagnostics.n;
		char *note;
		if (!proxy) break;
		note = xs_quic_protocol_fingerprint_note(xs_tls(stream)); if (note) mh_warn(c, note);
		if (*endpoint->uuid) {
			char *refusal = xh_tuic_uuid_refusal(endpoint->uuid);
			if (refusal) { mh_fail(c, refusal); break; }
			ym_set(proxy, "uuid", y_str(endpoint->uuid)); ym_set_string(proxy, "password", endpoint->password);
		} else if (*endpoint->token) ym_set(proxy, "token", y_str(endpoint->token));
		else { mh_fail(c, "the tuic outbound has neither a uuid nor a token"); break; }
		tls = xh_tuic_tls(outbound, stream);
		ym_set_string(proxy, "sni", tls.sni);
		if (tls.alpn.n) ym_set(proxy, "alpn", mh_flow(&tls.alpn));
		if (tls.insecure) ym_set(proxy, "skip-cert-verify", y_bool(1));
		if (xs_tls(stream)) mh_apply_proxy_tls(c, proxy, xs_tls(stream), stream, "QUIC", said_from);
		if (c->refusal) break;
		ym_set_string(proxy, "congestion-controller", xh_tuic_setting(endpoint->server, settings,
			"congestion_control", "congestionController", "congestionControl", NULL));
		ym_set_string(proxy, "udp-relay-mode", xh_tuic_setting(endpoint->server, settings, "udp_relay_mode", "udpRelayMode", NULL));
		if (xh_tuic_flag(endpoint->server, settings, XH_TUIC_ZERO_RTT_NAMES)) ym_set(proxy, "reduce-rtt", y_bool(1));
		ym_set_int(proxy, "heartbeat-interval", xh_tuic_heartbeat_ms(endpoint->server, settings));
		if (xh_tuic_flag(endpoint->server, settings, XH_TUIC_DISABLE_SNI_NAMES)) ym_set(proxy, "disable-sni", y_bool(1));
		mh_udp(proxy); mh_apply_dialer(c, proxy, outbound); yv_push(out, proxy);
	}
}

#endif
