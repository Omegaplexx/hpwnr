#include "singbox.h"
#ifndef HPWNR_NO_SINGBOX
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

static const char *const tls_versions = "1.0|1.1|1.2|1.3";
static const char *const cipher_suites =
	"TLS_AES_128_GCM_SHA256|TLS_AES_256_GCM_SHA384|TLS_CHACHA20_POLY1305_SHA256|"
	"TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA|TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA|"
	"TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA|TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA|"
	"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256|TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384|"
	"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256|TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384|"
	"TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256|TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256";
static const char *const unpinned_note =
	"tlsSettings.pinnedPeerCertSha256 pins the certificate by its hash, which a sing-box outbound has no field for, so it was dropped";
static const char *const fragment_note =
	"sing-box's own TLS fragmenting does it - on the Client Hello alone, split at its server name rather than by Xray's lengths and delays";

static char *fingerprint(const Json *raw, int reality, struct XNotes *notes)
{
	char *name = raw && raw->t == J_STR ? sb_trimmed(raw->s) : xdup("");
	char *known = sb_lower(name), *bare = !strncmp(known, "hello", 5) ? known + 5 : known;
	const char *profile = NULL;
	if (in_list(known, "chrome|firefox|edge|safari|360|qq|ios|android|random|randomized")) profile = known;
	else if (in_list(bare, "chrome|firefox|edge|safari|360|qq|ios|android|random|randomized")) profile = bare;
	else if (!strncmp(bare, "randomized", 10)) profile = "randomized";
	else profile = xs_utls_family(known);
	if (profile && !(reality && in_list(profile, XS_REALITY_KEYLESS_FINGERPRINTS))) {
		if (strcmp(profile, known))
			xn_addf(notes, "uTLS fingerprint \"%s\" is not one sing-box has; \"%s\" was used", name, profile);
		return xdup(profile);
	}
	if (!reality) {
		if (in_list(known, XS_GO_TLS_FINGERPRINTS))
			xn_addf(notes, "uTLS fingerprint \"%s\" is Go's own TLS with no fingerprint; no uTLS was set", name);
		else if (*name)
			xn_addf(notes, "uTLS fingerprint \"%s\" is not one sing-box has, so no uTLS was set", name);
		return NULL;
	}
	xn_add(notes, xs_reality_chrome_note(name, "sing-box", profile));
	return xdup("chrome");
}

static Json *normalize_headers(const Json *headers, int single)
{
	Json *out = j_obj();
	size_t i;
	if (!headers || headers->t != J_OBJ) return out;
	for (i = 0; i < headers->len; i++) {
		Json *v = headers->v[i];
		const char *key = headers->k[i];
		if (v->t == J_NULL) continue;
		if (single) {
			Json *one = v->t == J_ARR && v->len ? v->v[0] : v->t == J_ARR ? NULL : v;
			j_set(out, key, j_str(one ? sb_value_text(one) : ""));
		} else if (v->t == J_ARR) {
			j_set(out, key, j_clone(v));
		} else {
			Json *a = j_arr(); j_push(a, j_str(sb_value_text(v))); j_set(out, key, a);
		}
	}
	return out;
}

static Json *tcp_request(const Json *stream)
{
	Json *settings = xj_obj(stream, "tcpSettings");
	Json *header;
	char *type;
	if (!settings) settings = xj_obj(stream, "rawSettings");
	header = xj_obj(settings, "header");
	type = xj_str(header, "type");
	if (strcmp(*type ? type : "none", "http")) return NULL;
	return xj_obj(header, "request") ? xj_obj(header, "request") : j_obj();
}

void sb_apply_verify_name(const Json *settings, Json *tls, const char *sent,
	const char *address, int insecure, struct XNotes *notes)
{
	const char *dialed = sent && *sent ? sent : address;
	struct StrList names = xs_verify_peer_cert_names(settings);
	char *verified = insecure ? NULL : xs_name_to_verify(settings, dialed);
	size_t i;
	int dropped = 0;
	if (verified) {
		j_set(tls, "server_name", j_str(verified));
		xn_add(notes, xs_verify_name_sent_note(verified, sent, "sing-box checks it against the name it sends"));
		return;
	}
	for (i = 0; i < names.n; i++) if (insecure || !xs_same_host(names.v[i], dialed)) dropped = 1;
	if (dropped) xn_add(notes, xs_verify_names_dropped_note("sing-box"));
}

static void tls_fields(const Json *settings, Json *tls, const char *address, struct XNotes *notes)
{
	char *server_name = xj_str(settings, "serverName");
	Json *alpn = xj_opt(settings, "alpn");
	char *suites, *part, *save = NULL;
	struct StrList known = {0, 0, 0}, unknown = {0, 0, 0};
	size_t i;
	if (*server_name) j_set(tls, "server_name", j_str(server_name));
	if (xj_bool(settings, "allowInsecure")) j_set(tls, "insecure", j_bool(1));
	if (alpn) {
		if (alpn->t == J_ARR) { if (alpn->len) j_set(tls, "alpn", j_clone(alpn)); }
		else { Json *a = j_arr(); j_push(a, j_str(sb_value_text(alpn))); j_set(tls, "alpn", a); }
	}
	suites = xj_str(settings, "cipherSuites");
	for (part = strtok_r(suites, ":", &save); part; part = strtok_r(NULL, ":", &save)) {
		char *one = sb_trimmed(part);
		if (*one) sl_add(in_list(one, cipher_suites) ? &known : &unknown, one);
	}
	if (known.n) j_set(tls, "cipher_suites", sb_str_array(&known));
	if (unknown.n) {
		char *joined = sl_join(&unknown, ", ");
		xn_addf(notes, "tlsSettings.cipherSuites %s is not a suite sing-box takes and was dropped", joined);
	}
	if (xj_str_list(settings, "curvePreferences").n)
		xn_add(notes, "tlsSettings.curvePreferences was dropped: sing-box has curve_preferences only since 1.13, and writing it would stop a 1.12 core loading the configuration");
	sb_apply_verify_name(settings, tls, server_name, address, j_opt_bool(tls, "insecure", 0), notes);
	if (*xj_str(settings, "pinnedPeerCertSha256")) xn_add(notes, unpinned_note);
	if (xj_bool(settings, "disableSystemRoot"))
		xn_add(notes, "tlsSettings.disableSystemRoot has no sing-box equivalent; the system trust store stays in use");
	if (*xj_str(settings, "masterKeyLog"))
		xn_add(notes, "tlsSettings.masterKeyLog has no sing-box equivalent and was dropped");
	if (xj_has(settings, "enableSessionResumption"))
		xn_add(notes, "tlsSettings.enableSessionResumption has no sing-box equivalent and was dropped");
	for (i = 0; i < 2; i++) {
		const char *from = i ? "maxVersion" : "minVersion", *to = i ? "max_version" : "min_version";
		char *version;
		if (!xj_has(settings, from)) continue;
		version = sb_trimmed(xj_str(settings, from));
		if (!*version) continue;
		if (in_list(version, tls_versions)) j_set(tls, to, j_str(version));
		else xn_addf(notes, "tlsSettings.%s \"%s\" is not a TLS version sing-box knows and was dropped", from, version);
	}
}

static void apply_utls(const Json *settings, Json *tls, struct XNotes *notes)
{
	char *fp = fingerprint(xj_opt(settings, "fingerprint"), 0, notes);
	Json *utls;
	if (!fp) return;
	utls = j_obj();
	j_set(utls, "enabled", j_bool(1));
	j_set(utls, "fingerprint", j_str(fp));
	j_set(tls, "utls", utls);
}

static void client_certificate(const Json *cert, size_t index, Json *tls, struct XNotes *notes)
{
	char *pem = xc_pem_text(xj_opt(cert, "certificate"));
	char *key = xc_pem_text(xj_opt(cert, "key"));
	char *file = xj_str(cert, "certificateFile");
	if (!*file) file = xj_str(cert, "keyFile");
	if (!pem) pem = xdup("");
	if (!key) key = xdup("");
	if (*pem && *key && xc_client_key_pair(pem, key)) {
		j_set(tls, "client_certificate", j_str(pem));
		j_set(tls, "client_key", j_str(key));
	} else if (*pem && *key) {
		xn_addf(notes, "tlsSettings.certificates[%zu] holds a client certificate and key that make no pair, which no core can present, so it was dropped", index);
	} else if (*file) {
		xn_addf(notes, "tlsSettings.certificates[%zu] references the file \"%s\"; copy it and its key next to the sing-box config and set \"client_certificate_path\" and \"client_key_path\" by hand", index, file);
	} else if (*pem || *key) {
		xn_addf(notes, "tlsSettings.certificates[%zu] names a client certificate without its key, or the key without the certificate; sing-box needs both, so it was dropped", index);
	}
}

void sb_apply_certificates(const Json *settings, Json *tls, struct XNotes *notes)
{
	Json *certs = xj_arr(settings, "certificates");
	struct StrList authorities = {0, 0, 0};
	size_t i;
	if (!certs) return;
	for (i = 0; i < certs->len; i++) {
		Json *cert = j_arr_obj(certs, i);
		char *usage, *file, *text;
		if (!cert) continue;
		usage = sb_lower(j_opt_str(cert, "usage", ""));
		if (!*usage) usage = xdup("encipherment");
		if (!strcmp(usage, "issue")) { xn_add(notes, XC_ISSUE_CERTIFICATE_NOTE); continue; }
		if (strcmp(usage, "verify")) { client_certificate(cert, i, tls, notes); continue; }
		file = xj_str(cert, "certificateFile");
		if (*file) {
			xn_addf(notes, "tlsSettings.certificates[%zu].certificateFile points at \"%s\" on the machine that wrote the configuration, so it was dropped; inline certificates are carried", i, file);
			continue;
		}
		text = xc_pem_text(xj_opt(cert, "certificate"));
		if (!text || !*sb_trimmed(text))
			xn_addf(notes, "tlsSettings.certificates[%zu].certificate holds no certificate, so this node verifies the server against the system store", i);
		else if (!xc_readable_certificate(j_str(text)))
			xn_addf(notes, "tlsSettings.certificates[%zu].certificate does not read as a certificate; Xray then verifies the server against the system store, and so does this node", i);
		else sl_add(&authorities, text);
	}
	if (authorities.n == 1) j_set(tls, "certificate", j_str(authorities.v[0]));
	else if (authorities.n > 1) j_set(tls, "certificate", sb_str_array(&authorities));
}

static Json *ech_pem(const char *body)
{
	size_t n, at = 2;
	unsigned char *bytes = cv_b64_decode_any(body, &n);
	Json *out;
	char *encoded;
	if (!bytes || n < 2 || (((size_t)bytes[0] << 8) | bytes[1]) != n - 2) return NULL;
	while (at < n) {
		size_t len;
		if (at + 4 > n) return NULL;
		len = ((size_t)bytes[at + 2] << 8) | bytes[at + 3];
		at += 4 + len;
	}
	if (at != n || n == 2) return NULL;
	encoded = cv_b64_encode_std(bytes, n);
	out = j_arr();
	j_push(out, j_str("-----BEGIN ECH CONFIGS-----"));
	j_push(out, j_str(encoded));
	j_push(out, j_str("-----END ECH CONFIGS-----"));
	return out;
}

static int empty_ech(const Json *v)
{
	return !v || v->t == J_NULL || (v->t == J_ARR && !v->len) || (v->t == J_STR && !v->sl);
}

static void apply_ech(const Json *settings, Json *tls, struct XNotes *notes)
{
	Json *raw = xj_opt(settings, "echConfigList");
	struct Buf body = {0, 0, 0};
	struct JVec lines = {0, 0, 0};
	Json *ech, *pem;
	size_t i;
	if (empty_ech(raw)) raw = xj_opt(settings, "ech");
	if (empty_ech(raw)) return;
	if (raw->t == J_ARR) lines = sb_list(raw);
	else {
		char *text = sb_trimmed(sb_value_text(raw)), *line, *save = NULL;
		for (line = strtok_r(text, "\n", &save); line; line = strtok_r(NULL, "\n", &save)) VPUSH(&lines, j_str(line));
	}
	for (i = 0; i < lines.n; i++) {
		char *line = sb_trimmed(sb_value_text(lines.v[i]));
		if (*line) bputs(&body, line);
	}
	ech = j_obj();
	j_set(ech, "enabled", j_bool(1));
	if (!strncmp(body.p ? body.p : "", "http://", 7) || !strncmp(body.p ? body.p : "", "https://", 8))
		xn_add(notes, "tlsSettings.echConfigList points at a resolver; sing-box looks the ECH config up in DNS instead");
	else {
		struct Buf encoded = {0, 0, 0};
		for (i = 0; i < lines.n; i++) {
			char *line = sb_trimmed(sb_value_text(lines.v[i]));
			if (*line && strncmp(line, "-----", 5)) bputs(&encoded, line);
		}
		pem = ech_pem(encoded.p ? encoded.p : "");
		if (pem) j_set(ech, "config", pem);
		else xn_add(notes, "could not read tlsSettings.echConfigList; only ECH itself was enabled");
	}
	j_set(tls, "ech", ech);
}

static void apply_reality(const Json *stream, Json *tls, struct XNotes *notes)
{
	Json *settings = xj_obj(stream, "realitySettings"), *utls = j_obj(), *reality = j_obj();
	char *name = xs_reality_sni(settings), *fp = fingerprint(xj_opt(settings, "fingerprint"), 1, notes);
	if (*name) j_set(tls, "server_name", j_str(name));
	j_set(utls, "enabled", j_bool(1)); j_set(utls, "fingerprint", j_str(fp)); j_set(tls, "utls", utls);
	j_set(reality, "enabled", j_bool(1));
	j_set(reality, "public_key", j_str(xs_reality_public_key(settings)));
	j_set(reality, "short_id", j_str(xs_reality_short_id(settings)));
	if (*xj_str(settings, "spiderX")) xn_add(notes, "realitySettings.spiderX has no sing-box equivalent and was dropped");
	j_set(tls, "reality", reality);
}

Json *sb_build_tls(const Json *stream, const char *address, struct XNotes *notes)
{
	const char *security = xs_security(stream);
	int quic = !strcmp(xs_network(stream), "quic");
	Json *tls, *settings;
	if (quic && strcmp(security, "tls")) {
		tls = j_obj();
		j_set(tls, "enabled", j_bool(1));
		j_set(tls, "server_name", j_str(XS_QUIC_OWN_SNI));
		j_set(tls, "insecure", j_bool(1));
		j_set(tls, "alpn", sb_str_array(&(struct StrList){(char *[]){"h2", "http/1.1"}, 2, 2}));
		return tls;
	}
	if (strcmp(security, "tls") && strcmp(security, "reality")) return NULL;
	tls = j_obj(); j_set(tls, "enabled", j_bool(1));
	if (!strcmp(security, "reality")) {
		apply_reality(stream, tls, notes);
		xn_add(notes, XS_REALITY_SING_BOX_NOTE);
		return tls;
	}
	settings = xs_tls(stream);
	tls_fields(settings, tls, address, notes);
	if (quic) {
		char *note = xs_quic_fingerprint_dropped(xj_str(settings, "fingerprint"));
		if (note) xn_add(notes, note);
		if (!j_has(tls, "alpn")) j_set(tls, "alpn", sb_str_array(&(struct StrList){(char *[]){"h2", "http/1.1"}, 2, 2}));
	} else apply_utls(settings, tls, notes);
	sb_apply_certificates(settings, tls, notes);
	apply_ech(settings, tls, notes);
	return tls;
}

void sb_keep_xray_host(const Json *stream, const Json *tls, Json *transport, const char *address)
{
	char *written, *address_host;
	const char *sent, *type;
	if (!tls || strcmp(xs_security(stream), "tls")) return;
	written = xj_str(xs_tls(stream), "serverName");
	address_host = xs_address_string(address);
	sent = *written ? written : address_host;
	type = j_opt_str(transport, "type", "");
	if (!strcmp(type, "ws")) {
		Json *headers = xj_obj(transport, "headers");
		size_t i;
		if (!headers) headers = j_obj();
		if (!strcmp(sent, address_host)) return;
		for (i = 0; headers && i < headers->len; i++) if (!strcasecmp(headers->k[i], "Host")) return;
		j_set(headers, "Host", j_str(sent)); j_set(transport, "headers", headers);
	} else if (!strcmp(type, "httpupgrade")) {
		if (j_has(transport, "host") || !strcmp(j_opt_str(tls, "server_name", ""), written)) return;
		j_set(transport, "host", j_str(sent));
	}
}

static Json *transport_tcp(const Json *stream)
{
	Json *request = tcp_request(stream), *transport, *headers, *host = NULL;
	size_t i;
	if (!request) return NULL;
	transport = j_obj(); j_set(transport, "type", j_str("http"));
	{
		Json *path = xj_opt(request, "path");
		if (path && path->t == J_ARR && path->len) j_set(transport, "path", j_clone(path->v[0]));
		else if (path && path->t == J_STR && path->sl) j_set(transport, "path", j_clone(path));
	}
	if (*xj_str(request, "method")) j_set(transport, "method", j_str(xj_str(request, "method")));
	headers = j_clone(xj_obj(request, "headers"));
	if (headers) for (i = 0; i < headers->len; i++) if (!strcmp(headers->k[i], "Host") || !strcmp(headers->k[i], "host")) {
		host = j_clone(headers->v[i]); j_remove(headers, headers->k[i]); break;
	}
	if (host && host->t != J_NULL) {
		if (host->t == J_ARR) j_set(transport, "host", host);
		else { Json *a = j_arr(); j_push(a, j_str(sb_value_text(host))); j_set(transport, "host", a); }
	}
	if (headers && headers->len) j_set(transport, "headers", normalize_headers(headers, 0));
	return transport;
}

static Json *transport_ws(const Json *stream, struct XNotes *notes)
{
	Json *settings = xj_obj(stream, "wsSettings"), *transport = j_obj(), *headers;
	struct XWsPath path;
	size_t i;
	int early, has_early;
	if (!settings) settings = j_obj();
	j_set(transport, "type", j_str("ws"));
	if (xj_int(settings, "heartbeatPeriod") > 0)
		xn_add(notes, "wsSettings.heartbeatPeriod has no sing-box equivalent and was dropped");
	path = xs_parse_ws_path(xj_opt(settings, "path"));
	if (*path.path) j_set(transport, "path", j_str(path.path));
	headers = normalize_headers(xj_obj(settings, "headers"), 1);
	if (*xj_str(settings, "host")) {
		for (i = 0; i < headers->len;) {
			if (!strcasecmp(headers->k[i], "Host")) j_remove(headers, headers->k[i]); else i++;
		}
		j_set(headers, "Host", j_str(sb_trimmed(xj_str(settings, "host"))));
	}
	if (headers->len) j_set(transport, "headers", headers);
	early = path.early_data; has_early = path.has_early_data;
	if (!has_early && xj_has(settings, "maxEarlyData")) {
		Json *v = xj_opt(settings, "maxEarlyData");
		if (v && v->t == J_NUM) { early = (int)v->n; has_early = 1; }
		else if (v && v->t == J_STR) { char *s = sb_trimmed(v->s); early = atoi(s); has_early = 1; }
	}
	if (has_early && early) {
		j_set(transport, "max_early_data", j_int(early));
		j_set(transport, "early_data_header_name", j_str(*xj_str(settings, "earlyDataHeaderName") ?
			xj_str(settings, "earlyDataHeaderName") : "Sec-WebSocket-Protocol"));
	} else if (*xj_str(settings, "earlyDataHeaderName"))
		j_set(transport, "early_data_header_name", j_str(xj_str(settings, "earlyDataHeaderName")));
	return transport;
}

static Json *transport_grpc(const Json *stream, struct XNotes *notes)
{
	Json *settings = xs_grpc(stream), *transport = j_obj();
	struct GrpcPath path;
	char *duration;
	if (!settings) settings = j_obj();
	path = xs_grpc_path(j_opt_str(settings, "serviceName", ""));
	j_set(transport, "type", j_str("grpc"));
	if (*xj_str(settings, "authority"))
		xn_add(notes, "the node still uses gRPC, but grpcSettings.authority has no sing-box equivalent and was dropped");
	if (xj_bool(settings, "multiMode"))
		xn_add(notes, "the node still uses gRPC, but grpcSettings.multiMode has no sing-box equivalent; the node will use single mode");
	j_set(transport, "service_name", j_str(path.service));
	if (xj_int(settings, "initial_windows_size") > 0)
		xn_add(notes, "the node still uses gRPC, but grpcSettings.initial_windows_size has no sing-box equivalent and was dropped");
	duration = sb_duration(xj_opt(settings, "idle_timeout"));
	if (duration) j_set(transport, "idle_timeout", j_str(duration));
	duration = sb_duration(xj_opt(settings, "health_check_timeout"));
	if (duration) j_set(transport, "ping_timeout", j_str(duration));
	if (xj_bool(settings, "permit_without_stream")) j_set(transport, "permit_without_stream", j_bool(1));
	return transport;
}

static Json *transport_http(const Json *stream)
{
	Json *settings = xj_obj(stream, "httpSettings"), *transport = j_obj(), *host;
	char *duration;
	if (!settings) settings = j_obj();
	j_set(transport, "type", j_str("http"));
	if (*xj_str(settings, "path")) j_set(transport, "path", j_str(xj_str(settings, "path")));
	host = xj_opt(settings, "host");
	if (host) {
		if (host->t == J_ARR) { if (host->len) j_set(transport, "host", j_clone(host)); }
		else if (*sb_value_text(host)) { Json *a = j_arr(); j_push(a, j_str(sb_value_text(host))); j_set(transport, "host", a); }
	}
	if (*xj_str(settings, "method")) j_set(transport, "method", j_str(xj_str(settings, "method")));
	if (xj_obj(settings, "headers") && xj_obj(settings, "headers")->len)
		j_set(transport, "headers", normalize_headers(xj_obj(settings, "headers"), 0));
	duration = sb_duration(xj_opt(settings, "read_idle_timeout"));
	if (duration) j_set(transport, "idle_timeout", j_str(duration));
	duration = sb_duration(xj_opt(settings, "health_check_timeout"));
	if (duration) j_set(transport, "ping_timeout", j_str(duration));
	return transport;
}

static Json *transport_httpupgrade(const Json *stream)
{
	Json *settings = xj_obj(stream, "httpupgradeSettings"), *transport = j_obj(), *headers;
	char *host, *from_headers = NULL;
	size_t i;
	if (!settings) settings = j_obj();
	j_set(transport, "type", j_str("httpupgrade"));
	if (*xj_str(settings, "path")) j_set(transport, "path", j_str(xj_str(settings, "path")));
	host = xj_str(settings, "host");
	headers = normalize_headers(xj_obj(settings, "headers"), 1);
	for (i = 0; i < headers->len;) {
		if (!strcasecmp(headers->k[i], "host")) {
			from_headers = sb_value_text(j_get(headers, headers->k[i])); j_remove(headers, headers->k[i]);
		} else i++;
	}
	if (!*host && from_headers && *from_headers) host = from_headers;
	if (*host) j_set(transport, "host", j_str(host));
	if (headers->len) j_set(transport, "headers", headers);
	return transport;
}

Json *sb_build_transport(const Json *stream, struct XNotes *notes)
{
	const char *network = xs_network(stream);
	if (!strcmp(network, "raw") || !strcmp(network, "tcp") || !*network) return transport_tcp(stream);
	if (!strcmp(network, "ws")) return transport_ws(stream, notes);
	if (!strcmp(network, "grpc")) return transport_grpc(stream, notes);
	if (!strcmp(network, "http") || !strcmp(network, "h2")) return transport_http(stream);
	if (!strcmp(network, "httpupgrade")) return transport_httpupgrade(stream);
	if (!strcmp(network, "quic")) { Json *t = j_obj(); j_set(t, "type", j_str("quic")); return t; }
	return NULL;
}

int sb_sends_over_udp(const Json *outbound)
{
	return in_list(j_opt_str(outbound, "type", ""), "hysteria|hysteria2|tuic|wireguard") ||
		!strcmp(j_opt_str(xj_obj(outbound, "transport"), "type", ""), "quic");
}

static int hello_delayed(const Json *fragment)
{
	Json *delays = xj_arr(fragment, "delays");
	if (!delays || !delays->len) return xj_range(fragment, "interval").to > 0 || xj_range(fragment, "delay").to > 0;
	if (delays->len > 1) return 1;
	{ struct XRange range = {0, 0, 0}; return xr_parse(sb_trimmed(xj_scalar(delays->v[0])), &range) && range.to > 0; }
}

void sb_apply_tls_fragment(Json *outbound, const Json *fragment, int *applied)
{
	Json *tls;
	char *packets;
	int records;
	*applied = 0;
	if (!fragment || sb_sends_over_udp(outbound)) return;
	tls = xj_obj(outbound, "tls");
	if (!tls || !j_opt_bool(tls, "enabled", 0) || j_opt_bool(xj_obj(tls, "reality"), "enabled", 0)) return;
	if (!*xj_str(tls, "server_name") && cv_is_ip_literal(j_opt_str(outbound, "server", ""))) return;
	packets = sb_lower(xj_str(fragment, "packets"));
	records = !strcmp(packets, "tlshello");
	if (!records && *packets && (strcmp(packets, "1") && strncmp(packets, "1-", 2))) return;
	if (!records && *packets && !strncmp(packets, "1-", 2)) {
		const char *end = packets + 2;
		if (!*end) return;
		while (*end) { if (*end < '0' || *end > '9') return; end++; }
	}
	if (!records || hello_delayed(fragment)) j_set(tls, "fragment", j_bool(1));
	if (records) j_set(tls, "record_fragment", j_bool(1));
	*applied = 1;
}

char *sb_grpc_path_refusal(const Json *stream)
{
	char *name = xj_str_raw(xs_grpc(stream), "serviceName");
	struct GrpcPath path = xs_grpc_path(name);
	if (!path.custom || (!strcmp(path.stream, "Tun") && !strchr(path.service, '/'))) return NULL;
	return fmt("grpcSettings.serviceName \"%s\" is a custom gRPC path, and sing-box asks for /<service>/Tun with no \"/\" inside the service, so the node would not connect", name);
}

const char *sb_tls_fragment_note(void) { return fragment_note; }
const char *sb_tls_unpinned_note(void) { return unpinned_note; }

#endif
