#include "singbox.h"
#ifndef HPWNR_NO_SINGBOX
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

static void port_hopping(Json *outbound, const char *ports, const char *interval_text, struct XNotes *notes)
{
	struct HopPorts parsed = xh_hop_ports(ports);
	struct StrList lost = xh_hop_ports_notes(&parsed);
	struct HopInterval hop;
	char *note = NULL, *low;
	size_t i;
	Json *ranges;
	for (i = 0; i < lost.n; i++) xn_add(notes, lost.v[i]);
	if (!parsed.ranges.n) return;
	ranges = j_arr();
	for (i = 0; i < parsed.ranges.n; i++)
		j_push(ranges, j_str(fmt("%d:%d", parsed.ranges.lo[i], parsed.ranges.hi[i])));
	j_set(outbound, "server_ports", ranges);
	hop = xh_dialable_hop_interval(interval_text, &note);
	if (note) xn_add(notes, note);
	low = sb_duration(j_str(hop.low));
	if (!low) return;
	j_set(outbound, "hop_interval", j_str(low));
	if (hop.high && *hop.high)
		xn_addf(notes, "the hop interval range \"%s\" needs sing-box 1.14, which the 1.12 and 1.13 cores refuse the document over; it hops every %s instead", interval_text, low);
}

static Json *quic_tls(struct HysteriaTls details, const Json *stream, const char *address, struct XNotes *notes)
{
	Json *tls = j_obj(), *settings = xs_tls(stream);
	j_set(tls, "enabled", j_bool(1));
	if (*details.sni) j_set(tls, "server_name", j_str(details.sni));
	if (details.insecure) j_set(tls, "insecure", j_bool(1));
	if (details.alpn.n) j_set(tls, "alpn", sb_str_array(&details.alpn));
	if (settings) sb_apply_certificates(settings, tls, notes);
	sb_apply_verify_name(settings, tls, details.sni, address, details.insecure, notes);
	if (*details.pin) xn_add(notes, sb_tls_unpinned_note());
	{ char *note = xs_quic_protocol_fingerprint_note(settings); if (note) xn_add(notes, note); }
	return tls;
}

Json *sb_hysteria2(const Json *xray, struct XNotes *notes)
{
	Json *settings = xj_obj(xray, "settings"), *stream = xj_obj(xray, "streamSettings");
	struct HysteriaEndpoints endpoints;
	struct HysteriaEndpoint *endpoint;
	struct HysteriaParams params;
	char *mode = NULL, *password = NULL, *ports, *raw;
	struct StrList brutal;
	Json *outbound;
	int port, i;
	if (!settings) settings = j_obj();
	endpoints = xh_endpoints(settings, stream);
	if (!endpoints.n) return NULL;
	endpoint = &endpoints.v[0];
	memset(&params, 0, sizeof params);
	xh_parsed_obfs_anywhere(settings, &mode, &password);
	params.obfs = mode; params.obfs_password = password;
	params.hop_interval = *endpoint->hop_interval ? endpoint->hop_interval : xh_hop_interval_of(settings);
	if (!*params.hop_interval) params.hop_interval = xh_hop_interval_of(xray);
	xh_params_from_stream(&params, notes, stream);
	{ char *note = xh_windows_dropped_note(&params, "sing-box"); if (note) xn_add(notes, note); }
	port = endpoint->port;
	ports = cv_firstn(3, endpoint->ports, params.ports, NULL);
	if (!port && *ports) { int first = xh_first_port_of_range(ports); if (first > 0) port = first; }
	if (!sb_usable_host(endpoint->address) || port < 1 || port > 65535) {
		xn_add(notes, xj_unusable_server("hysteria2", endpoint->address, port)); return NULL;
	}
	password = cv_firstn(3, endpoint->password, params.password, NULL);
	if (!*password) { xn_add(notes, XJ_MISSING_HYSTERIA2_PASSWORD_REFUSAL); return NULL; }
	brutal = xh_brutal_rate_notes(stream);
	for (i = 0; i < (int)brutal.n; i++) xn_add(notes, brutal.v[i]);
	outbound = j_obj();
	j_set(outbound, "type", j_str("hysteria2")); j_set(outbound, "server", j_str(endpoint->address));
	j_set(outbound, "server_port", j_int(port));
	port_hopping(outbound, ports, params.hop_interval, notes);
	j_set(outbound, "password", j_str(password));
	for (i = 0; i < 2; i++) {
		const char *key = i ? "down_mbps" : "up_mbps", *direction = i ? "down" : "up";
		int64_t bits;
		int mbps;
		raw = cv_firstn(3, i ? endpoint->down : endpoint->up, i ? params.down : params.up, NULL);
		if (!*sb_trimmed(raw)) continue;
		bits = xh_bits_per_second(raw, 2);
		if (bits < 0) {
			xn_addf(notes, "the %s rate \"%s\" is not one Hysteria reads, so it was dropped and the core will pace itself", direction, raw);
			continue;
		}
		if (bits <= 0) continue;
		mbps = xh_mbps_number(raw, 2);
		if (mbps < 0) {
			xn_addf(notes, "the %s rate \"%s\" is under half a Mbps, and hysteria2 takes whole Mbps here, so it was dropped and the core will pace itself", direction, raw);
			continue;
		}
		j_set(outbound, key, j_int(mbps));
		if (bits % 1000000)
			xn_addf(notes, "the %s rate \"%s\" is %lld bits a second, and hysteria2 takes whole Mbps here, so %d stands in", direction, raw, (long long)bits, mbps);
	}
	mode = sb_lower(params.obfs ? params.obfs : "");
	if (*mode) {
		char *refusal = xh_obfs_refusal(mode, params.obfs_password);
		if (refusal) { xn_add(notes, refusal); return NULL; }
		if (!strcmp(mode, "gecko")) {
			xn_add(notes, "hysteria2 obfuscation \"gecko\" needs sing-box 1.14, and the 1.12 and 1.13 cores refuse the whole document over it"); return NULL;
		}
		if (strcmp(mode, "salamander")) {
			xn_addf(notes, "hysteria2 obfuscation \"%s\" has no sing-box equivalent", params.obfs); return NULL;
		}
		{
			Json *obfs = j_obj(); j_set(obfs, "type", j_str(mode)); j_set(obfs, "password", j_str(params.obfs_password));
			j_set(outbound, "obfs", obfs);
		}
	}
	j_set(outbound, "tls", quic_tls(xh_tls(settings, stream), stream, endpoint->address, notes));
	return outbound;
}

static int put_rate(Json *outbound, const char *string_key, const char *number_key, const char *raw)
{
	int mbps;
	char *rate;
	if (!*sb_trimmed(raw)) return 0;
	mbps = xh_mbps_number(raw, 1);
	if (mbps >= 0) { j_set(outbound, number_key, j_int(mbps)); return 1; }
	rate = xh_core_rate_string(raw, 1);
	if (!rate || (strlen(rate) >= 4 && !strcmp(rate + strlen(rate) - 4, " bps"))) return 0;
	j_set(outbound, string_key, j_str(rate));
	return 1;
}

Json *sb_hysteria1(const Json *xray, struct XNotes *notes)
{
	Json *settings = xj_obj(xray, "settings"), *stream = xj_obj(xray, "streamSettings"), *outbound;
	struct HysteriaEndpoints endpoints;
	struct HysteriaEndpoint *endpoint;
	char *mode = NULL, *password = NULL, *obfs;
	int up, down;
	if (!settings) settings = j_obj();
	endpoints = xh_endpoints(settings, stream);
	if (!endpoints.n) return NULL;
	endpoint = &endpoints.v[0];
	if (!sb_usable_host(endpoint->address) || endpoint->port < 1 || endpoint->port > 65535) {
		xn_add(notes, xj_unusable_server("hysteria", endpoint->address, endpoint->port)); return NULL;
	}
	outbound = j_obj();
	j_set(outbound, "type", j_str("hysteria")); j_set(outbound, "server", j_str(endpoint->address));
	j_set(outbound, "server_port", j_int(endpoint->port));
	if (*endpoint->password) j_set(outbound, "auth_str", j_str(endpoint->password));
	up = put_rate(outbound, "up", "up_mbps", endpoint->up);
	down = put_rate(outbound, "down", "down_mbps", endpoint->down);
	if (!up || !down) {
		const char *bad = NULL;
		if (*sb_trimmed(endpoint->up) && (!xh_core_rate_string(endpoint->up, 1) ||
			(strlen(xh_core_rate_string(endpoint->up, 1)) >= 4 && !strcmp(xh_core_rate_string(endpoint->up, 1) + strlen(xh_core_rate_string(endpoint->up, 1)) - 4, " bps")))) bad = endpoint->up;
		else if (*sb_trimmed(endpoint->down) && (!xh_core_rate_string(endpoint->down, 1) ||
			(strlen(xh_core_rate_string(endpoint->down, 1)) >= 4 && !strcmp(xh_core_rate_string(endpoint->down, 1) + strlen(xh_core_rate_string(endpoint->down, 1)) - 4, " bps")))) bad = endpoint->down;
		if (bad) xn_addf(notes, "hysteria v1 needs both up and down rates, and \"%s\" is not one sing-box reads", bad);
		else xn_add(notes, "hysteria v1 needs both up and down rates");
		return NULL;
	}
	port_hopping(outbound, endpoint->ports, *endpoint->hop_interval ? endpoint->hop_interval : xh_hop_interval_of(settings), notes);
	xh_parsed_obfs_anywhere(settings, &mode, &password);
	obfs = cv_firstn(3, password, mode, NULL); if (*obfs) j_set(outbound, "obfs", j_str(obfs));
	j_set(outbound, "tls", quic_tls(xh_tls(settings, stream), stream, endpoint->address, notes));
	return outbound;
}

Json *sb_tuic(const Json *xray, struct XNotes *notes)
{
	Json *settings = xj_obj(xray, "settings"), *stream = xj_obj(xray, "streamSettings"), *servers, *src, *outbound, *tls;
	char *address, *uuid, *password, *congestion, *relay, *refusal;
	int listed, port, heartbeat;
	if (!settings) settings = (Json *)xray;
	servers = xj_arr(settings, "servers");
	listed = servers && servers->len;
	src = listed && servers->v[0]->t == J_OBJ ? servers->v[0] : settings;
	if (servers && servers->len > 1)
		xn_addf(notes, "the outbound lists %zu servers and a sing-box outbound holds one, so the first was used", servers->len);
	address = cv_firstn(3, xj_str(src, "address"), xj_str(src, "server"), NULL);
	port = listed || xj_int(src, "port") > 0 ? xj_int(src, "port") : xj_int(src, "server_port");
	if (!sb_usable_host(address) || port < 1 || port > 65535) {
		xn_add(notes, xj_unusable_server("tuic", address, port)); return NULL;
	}
	uuid = cv_firstn(3, xj_str(src, "uuid"), xj_str(settings, "uuid"), NULL);
	refusal = xh_tuic_uuid_refusal(uuid); if (refusal) { xn_add(notes, refusal); return NULL; }
	if (!*uuid) { xn_add(notes, "sing-box implements TUIC v5, which needs a uuid; this outbound has none"); return NULL; }
	outbound = j_obj();
	j_set(outbound, "type", j_str("tuic")); j_set(outbound, "server", j_str(address)); j_set(outbound, "server_port", j_int(port));
	j_set(outbound, "uuid", j_str(uuid));
	password = cv_firstn(3, xj_str_raw(src, "password"), xj_str_raw(settings, "password"), NULL);
	if (*password) j_set(outbound, "password", j_str(password));
	congestion = xh_tuic_setting(src, settings, "congestion_control", "congestionController", "congestionControl", NULL);
	if (*congestion) {
		if (in_list(congestion, "cubic|new_reno|bbr")) j_set(outbound, "congestion_control", j_str(congestion));
		else xn_addf(notes, "congestion control \"%s\" is not one sing-box implements and was dropped", congestion);
	}
	relay = xh_tuic_setting(src, settings, "udp_relay_mode", "udpRelayMode", NULL);
	if (*relay) {
		if (in_list(relay, "native|quic")) j_set(outbound, "udp_relay_mode", j_str(relay));
		else xn_addf(notes, "udp relay mode \"%s\" is not one sing-box implements and was dropped", relay);
	}
	if (xh_tuic_flag(src, settings, XH_TUIC_ZERO_RTT_NAMES)) j_set(outbound, "zero_rtt_handshake", j_bool(1));
	heartbeat = xh_tuic_heartbeat_ms(src, settings); if (heartbeat > 0) j_set(outbound, "heartbeat", j_str(fmt("%dms", heartbeat)));
	tls = quic_tls(xh_tuic_tls(xray, stream), stream, address, notes);
	if (xh_tuic_flag(src, settings, XH_TUIC_DISABLE_SNI_NAMES)) j_set(tls, "disable_sni", j_bool(1));
	j_set(outbound, "tls", tls);
	return outbound;
}

#endif
