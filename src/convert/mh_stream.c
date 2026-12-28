#include "mihomo.h"
#ifndef HPWNR_NO_MIHOMO
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

const struct MhTlsTarget MH_TLS_V2RAY = {"servername", 1};
const struct MhTlsTarget MH_TLS_TROJAN = {"sni", 0};

static int y_true(const struct YVal *map, const char *key)
{
	struct YVal *v = ym_get(map, key);
	return v && v->t == Y_BOOL && v->i;
}
static const char *y_text(const struct YVal *map, const char *key)
{
	struct YVal *v = ym_get(map, key);
	return v && v->t == Y_STR ? v->s : "";
}
static void client_fingerprint(const char *raw, char **profile, char **note)
{
	char *name = mh_lower(mh_trim(raw)), *bare, *compact;
	struct Buf b = {0};
	const char *family;
	size_t i;
	*profile = NULL; *note = NULL;
	if (!*name) return;
	if (in_list(name, "chrome|firefox|safari|ios|android|edge|360|qq|random|randomized|chrome120|firefox120")) {
		*profile = xdup(name); return;
	}
	bare = !strncmp(name, "hello", 5) ? name + 5 : name;
	for (i = 0; bare[i]; i++) if (!strchr("_-. ", bare[i])) bputc(&b, bare[i]);
	compact = b.p ? b.p : xdup("");
	if (strcmp(compact, name) && in_list(compact, "chrome|firefox|safari|ios|android|edge|360|qq|random|randomized|chrome120|firefox120")) {
		*profile = xdup(compact);
		*note = fmt("uTLS fingerprint \"%s\" is spelled \"%s\" in mihomo; used that", name, compact);
		return;
	}
	if (!strcmp(bare, "randomizedalpn") || !strcmp(bare, "randomizednoalpn")) {
		*profile = xdup("randomized");
		*note = fmt("uTLS fingerprint \"%s\" is not one mihomo resolves; used \"randomized\"", name);
		return;
	}
	family = xs_utls_family(name);
	if (family) {
		*profile = xdup(family);
		*note = fmt("uTLS fingerprint \"%s\" is not one mihomo resolves; it would have silently disabled uTLS, so \"%s\" was used instead", name, family);
		return;
	}
	if (in_list(name, XS_GO_TLS_FINGERPRINTS))
		*note = fmt("uTLS fingerprint \"%s\" is Go's own TLS with no fingerprint; no uTLS was set", name);
	else *note = fmt("unknown uTLS fingerprint \"%s\" was dropped; mihomo will use a plain Go TLS handshake", name);
}
void mh_apply_client_fingerprint(struct MhConversion *c, struct YVal *proxy, const char *raw)
{
	char *profile, *note;
	client_fingerprint(raw, &profile, &note);
	if (profile) ym_set(proxy, "client-fingerprint", y_str(profile));
	if (note) mh_warn(c, note);
}
static void reality_fingerprint(struct MhConversion *c, struct YVal *proxy, const char *raw)
{
	char *name = mh_trim(raw), *profile, *note;
	client_fingerprint(name, &profile, &note);
	ym_set(proxy, "client-fingerprint", y_str("chrome"));
	if (!profile || strcmp(profile, "chrome")) mh_warn(c, xs_reality_chrome_note(name, "mihomo", profile));
}
static struct YVal *reality_options(const Json *settings)
{
	struct YVal *out = y_map();
	ym_set_string(out, "public-key", xs_reality_public_key(settings));
	ym_set_string(out, "short-id", xs_reality_short_id(settings));
	ym_set(out, "support-x25519mlkem768", y_bool(1));
	return out;
}
static void apply_reality(struct MhConversion *c, struct YVal *proxy, const Json *stream,
	const struct MhTlsTarget *target)
{
	Json *settings = xj_obj(stream, "realitySettings");
	char *sni;
	struct StrList alpn;
	if (!settings) return;
	sni = xs_reality_sni(settings);
	if (*sni) ym_set(proxy, target->sni_key, y_str(sni));
	reality_fingerprint(c, proxy, xj_str(settings, "fingerprint"));
	ym_set(proxy, "reality-opts", reality_options(settings));
	mh_warn(c, XS_REALITY_MIHOMO_NOTE);
	if (*xj_str(settings, "spiderX")) mh_warn(c, "realitySettings.spiderX has no mihomo equivalent and was dropped");
	if (*xj_str(settings, "mldsa65Verify"))
		mh_warn(c, "realitySettings.mldsa65Verify (post-quantum certificate verification) is not supported by mihomo and was dropped");
	alpn = xj_str_list(xs_tls(stream), "alpn");
	if (alpn.n) ym_set(proxy, "alpn", mh_flow(&alpn));
}

char *mh_pin(const char *raw)
{
	char *pin = mh_trim(raw), *clean;
	unsigned char *decoded;
	size_t n, i, j;
	decoded = cv_b64_decode_any(pin, &n);
	if (decoded && n == 32) return cv_to_hex(decoded, n);
	clean = xmalloc(strlen(pin) + 1);
	for (i = j = 0; pin[i]; i++) if (pin[i] != ':') clean[j++] = pin[i];
	clean[j] = 0;
	decoded = cv_from_hex(clean, &n);
	if (!decoded || n != 32) return NULL;
	return mh_lower(clean);
}
void mh_apply_cert_pin_value(struct MhConversion *c, struct YVal *proxy, const char *raw, const char *field)
{
	char *pin;
	if (!*mh_trim(raw)) return;
	pin = mh_pin(raw);
	if (pin) ym_set(proxy, "fingerprint", y_str(pin));
	else mh_warnf(c, "could not decode %s as a SHA-256 value; it was dropped", field);
}
static void apply_cert_pin(struct MhConversion *c, struct YVal *proxy, const Json *tls)
{
	struct StrList pins;
	if (xj_str_list(tls, "pinnedPeerCertificatePublicKeySha256").n)
		mh_warn(c, "tlsSettings.pinnedPeerCertificatePublicKeySha256 pins the public key, which mihomo cannot express - its \"fingerprint\" pins the certificate - so it was dropped");
	if (xj_str_list(tls, "pinnedPeerCertificateChainSha256").n)
		mh_warn(c, "tlsSettings.pinnedPeerCertificateChainSha256 hashes the whole certificate chain, which is not the value mihomo's \"fingerprint\" compares against, so it was dropped");
	pins = xj_str_list(tls, "pinnedPeerCertSha256");
	if (!pins.n) return;
	if (pins.n > 1) mh_warnf(c, "tlsSettings.pinnedPeerCertSha256 lists %zu pins; mihomo takes one, so the first was used", pins.n);
	mh_apply_cert_pin_value(c, proxy, pins.v[0], "tlsSettings.pinnedPeerCertSha256");
}
void mh_apply_name_cert_verify(struct MhConversion *c, struct YVal *proxy, const Json *tls)
{
	struct StrList names = xs_verify_peer_cert_names(tls);
	if (!names.n) return;
	ym_set_string(proxy, "name-cert-verify", names.v[0]);
	if (names.n > 1)
		mh_warnf(c, "tlsSettings.verifyPeerCertByName / verifyPeerCertInNames name %zu certificates to verify against; mihomo verifies against one, so the first was used", names.n);
}
static void trust_authority(struct MhConversion *c, const char *pem, const char *file, int document_list)
{
	if (*file) mh_warnf(c, "tlsSettings.certificates certificateFile points at \"%s\" on the machine that wrote the configuration, so it was dropped; inline certificates are carried", file);
	else if (!*mh_trim(pem)) mh_warn(c, "tlsSettings.certificates certificate holds no certificate, so this node verifies the server against the system store");
	else if (!xc_readable_certificate(j_str(pem)))
		mh_warn(c, "tlsSettings.certificates certificate does not read as a certificate; Xray then verifies the server against the system store, and so does this node");
	else if (document_list) mh_add_unique(&c->trusted_certificates, pem);
}
static void apply_certificates(struct MhConversion *c, struct YVal *proxy, const Json *tls, int document_list)
{
	struct JVec certs = xj_obj_list(tls, "certificates");
	size_t i;
	for (i = 0; i < certs.n; i++) {
		Json *cert = certs.v[i];
		char *usage = mh_lower(xj_str(cert, "usage"));
		char *file = xj_str(cert, "certificateFile");
		if (!*usage) usage = xdup("encipherment");
		if (!strcmp(usage, "verify")) {
			struct StrList lines = xj_str_list(cert, "certificate");
			trust_authority(c, sl_join(&lines, "\n"), file, document_list);
		} else if (!strcmp(usage, "encipherment")) {
			struct StrList cert_lines = xj_str_list(cert, "certificate"), key_lines = xj_str_list(cert, "key");
			char *pem = sl_join(&cert_lines, "\n"), *key = sl_join(&key_lines, "\n");
			if (*pem && *key && !xc_readable_certificate(j_str(pem)))
				mh_warn(c, "tlsSettings.certificates holds a client certificate that does not read as one, which no core can present, so it was dropped");
			else if (*pem && *key && !xc_client_key_pair(pem, key))
				mh_warn(c, "tlsSettings.certificates holds a client certificate and key that make no pair, which no core can present, so it was dropped");
			else if (*pem && *key) {
				ym_set(proxy, "certificate", y_str(pem)); ym_set(proxy, "private-key", y_str(key));
			} else if (*file) mh_warnf(c, "tlsSettings.certificates references the file \"%s\"; copy it and its key next to the mihomo config and set \"certificate\" and \"private-key\" by hand", file);
			else if (*pem || *key)
				mh_warn(c, "tlsSettings.certificates names a client certificate without its key, or the key without the certificate; mihomo needs both, so it was dropped");
		} else if (!strcmp(usage, "issue")) mh_warn(c, XC_ISSUE_CERTIFICATE_NOTE);
	}
}
static void apply_server_authority(struct MhConversion *c, struct YVal *proxy, const Json *stream,
	const char *kind, size_t said_from)
{
	int index = xs_custom_authority_index(stream);
	const char *host;
	char *pin;
	if (index < 0 || ym_has(proxy, "fingerprint") || y_true(proxy, "skip-cert-verify")) return;
	host = *y_text(proxy, "sni") ? y_text(proxy, "sni") : y_text(proxy, "server");
	pin = xs_own_authority_pin(xs_tls(stream), host);
	if (!pin) {
		mh_diag_truncate(c, said_from);
		mh_failf(c, "tlsSettings.certificates[%d] is a CA the server is verified against, which a mihomo %s proxy cannot be given, so the node would not connect", index, kind);
		return;
	}
	ym_set(proxy, "fingerprint", y_str(pin));
	mh_warnf(c, "tlsSettings.certificates[%d] is the CA the server is verified against and the server's own certificate; a mihomo %s proxy cannot be given a CA, so the node pins that certificate", index, kind);
}
void mh_apply_proxy_tls(struct MhConversion *c, struct YVal *proxy, const Json *tls,
	const Json *stream, const char *kind, size_t said_from)
{
	mh_apply_name_cert_verify(c, proxy, tls);
	apply_cert_pin(c, proxy, tls);
	apply_server_authority(c, proxy, stream, kind, said_from);
	if (!c->refusal) apply_certificates(c, proxy, tls, 0);
}
void mh_apply_ech_value(struct MhConversion *c, struct YVal *proxy, const char *raw, const char *field)
{
	char *list = mh_trim(raw);
	struct YVal *options;
	unsigned char *std, *any = NULL;
	size_t n;
	if (!*list) return;
	options = y_map(); ym_set(options, "enable", y_bool(1));
	std = cv_b64_decode(list, 0, 1, &n);
	if (!std) any = cv_b64_decode_any(list, &n);
	if (!strncmp(list, "http://", 7) || !strncmp(list, "https://", 8))
		mh_warnf(c, "%s points at a URL; mihomo will look the ECH config up in DNS instead", field);
	else if (std) ym_set(options, "config", y_str(list));
	else if (any) ym_set(options, "config", y_str(cv_b64_encode_std(any, n)));
	else mh_warnf(c, "could not decode %s; only ECH itself was enabled", field);
	ym_set(proxy, "ech-opts", options);
}
void mh_apply_ech(struct MhConversion *c, struct YVal *proxy, const Json *tls)
{
	mh_apply_ech_value(c, proxy, xj_str(tls, "echConfigList"), "tlsSettings.echConfigList");
}
void mh_apply_tls(struct MhConversion *c, struct YVal *proxy, const Json *stream,
	const struct MhTlsTarget *target)
{
	const char *security;
	Json *tls;
	struct StrList alpn;
	char *refusal = xs_security_refusal(stream);
	if (refusal) { mh_fail(c, refusal); return; }
	security = xs_security(stream); tls = xs_tls(stream);
	if (!strcmp(security, "none")) {
		if (target->explicit_tls || !strcmp(xs_network(stream), "quic")) return;
		mh_fail(c, MIHOMO_PLAINTEXT_REFUSAL); return;
	}
	if (target->explicit_tls) ym_set(proxy, "tls", y_bool(1));
	if (!strcmp(security, "reality")) { apply_reality(c, proxy, stream, target); return; }
	if (!tls) return;
	ym_set_string(proxy, target->sni_key, xj_str(tls, "serverName"));
	alpn = xj_str_list(tls, "alpn"); if (alpn.n) ym_set(proxy, "alpn", mh_flow(&alpn));
	if (xj_bool(tls, "allowInsecure")) ym_set(proxy, "skip-cert-verify", y_bool(1));
	mh_apply_name_cert_verify(c, proxy, tls);
	mh_apply_client_fingerprint(c, proxy, xj_str(tls, "fingerprint"));
	apply_cert_pin(c, proxy, tls);
	apply_certificates(c, proxy, tls, 1);
	mh_apply_ech(c, proxy, tls);
	if (*xj_str(tls, "minVersion")) mh_warn(c, "tlsSettings.minVersion is not configurable per proxy in mihomo and was dropped");
	if (xj_str_list(tls, "curvePreferences").n) mh_warn(c, "tlsSettings.curvePreferences has no mihomo equivalent and was dropped");
	if (*xj_str(tls, "cipherSuites")) mh_warn(c, "tlsSettings.cipherSuites has no mihomo equivalent and was dropped");
	if (xj_bool(tls, "disableSystemRoot")) mh_warn(c, "tlsSettings.disableSystemRoot has no mihomo equivalent; the system roots stay in use");
	if (*xj_str(tls, "masterKeyLog")) mh_warn(c, "tlsSettings.masterKeyLog has no mihomo equivalent and was dropped");
	if (*xj_str(tls, "maxVersion")) mh_warn(c, "tlsSettings.maxVersion is not configurable per proxy in mihomo and was dropped");
	if (xj_has(tls, "enableSessionResumption")) mh_warn(c, "tlsSettings.enableSessionResumption has no mihomo equivalent and was dropped");
}

static void apply_tcp(struct MhConversion *c, struct YVal *proxy, const Json *stream, const char *proto)
{
	Json *header = xj_obj(xs_tcp(stream), "header"), *request;
	char *type;
	struct YVal *options;
	if (!header) return;
	type = mh_lower(xj_str(header, "type"));
	if (!*type || !strcmp(type, "none")) return;
	if (strcmp(type, "http")) { mh_failf(c, "unsupported raw header type \"%s\"", type); return; }
	if (!strcmp(proto, "trojan")) { mh_fail(c, "mihomo does not support the HTTP masquerade over raw TCP for trojan"); return; }
	ym_set(proxy, "network", y_str("http")); options = y_map(); request = xj_obj(header, "request");
	if (request) {
		struct StrList path = xj_str_list(request, "path");
		struct XHeaderLists headers = xj_header_lists(request, "headers");
		size_t i, *order;
		ym_set_string(options, "method", xj_str(request, "method"));
		if (path.n) ym_set(options, "path", mh_flow(&path));
		if (headers.n) {
			struct YVal *map = y_map(); order = mh_name_order(headers.n, headers.name);
			for (i = 0; i < headers.n; i++) {
				size_t at = order[i]; ym_set(map, headers.name[at], mh_flow(&headers.value[at]));
			}
			ym_set(options, "headers", map);
		}
	}
	ym_set(proxy, "http-opts", options);
}
void mh_split_early_data(const char *path, char **bare, int *early)
{
	const char *question, *p, *end;
	struct Buf kept = {0};
	char *query, *part, *save = NULL;
	*bare = xdup(path); *early = 0;
	if (!*path || !strstr(path, "ed=")) return;
	question = strchr(path, '?'); if (!question) return;
	query = xdup(question + 1);
	for (part = strtok_r(query, "&", &save); part; part = strtok_r(NULL, "&", &save)) {
		if (!*part) continue;
		if (!strncmp(part, "ed=", 3) && !*early && atoi(part + 3) > 0) {
			char *tail;
			long value = strtol(part + 3, &tail, 10);
			if (!*tail && value > 0 && value <= 2147483647L) { *early = (int)value; continue; }
		}
		if (kept.n) bputc(&kept, '&'); bputs(&kept, part);
	}
	if (!*early) return;
	end = question; p = path;
	{
		struct Buf out = {0};
		bput(&out, p, (size_t)(end - p));
		if (kept.n) { bputc(&out, '?'); bput(&out, kept.p, kept.n); }
		*bare = out.p ? out.p : xdup("");
	}
}
static void apply_websocket(struct MhConversion *c, struct YVal *proxy, const Json *stream, int upgrade)
{
	Json *settings = upgrade ? xj_obj(stream, "httpupgradeSettings") : xs_ws(stream);
	struct XHeaders headers = xj_headers(settings, "headers");
	struct XWsPath split;
	struct YVal *options = y_map(), *map = y_map();
	char *path = xj_str(settings, "path"), *host, *ed_name = xj_str(settings, "earlyDataHeaderName");
	int max_ed = upgrade ? 0 : xj_int(settings, "maxEarlyData"), early;
	size_t i, *order;
	const char *security = xs_security(stream), *server;
	ym_set(proxy, "network", y_str("ws"));
	if (!upgrade && xj_int(settings, "heartbeatPeriod") > 0) mh_warn(c, "wsSettings.heartbeatPeriod has no mihomo equivalent and was dropped");
	if (!upgrade && xj_bool(settings, "useBrowserForwarding")) mh_warn(c, "wsSettings.useBrowserForwarding has no mihomo equivalent and was dropped");
	host = xj_str(settings, "host");
	if (upgrade && !*host) { char *from = xs_header_host(settings); if (from) host = from; }
	mh_split_early_data(path, &split.path, &early);
	if (early > 0) { max_ed = early; if (!*ed_name) ed_name = xdup("Sec-WebSocket-Protocol"); }
	ym_set_string(options, "path", split.path);
	order = mh_name_order(headers.n, headers.name);
	for (i = 0; i < headers.n; i++) {
		size_t at = order[i];
		char *value = mh_trim(headers.value[at]);
		if (!strcasecmp(headers.name[at], "host")) { if (!*host) host = value; continue; }
		ym_set_string(map, headers.name[at], value);
	}
	host = mh_trim(host);
	if (!*host && !strcmp(security, "tls")) {
		char *sni = xj_str(xs_tls(stream), "serverName");
		if (strcmp(sni, y_text(proxy, "server"))) host = sni;
	} else if (!*host && !strcmp(security, "none") && !strcmp(y_text(proxy, "type"), "vless")) host = xs_address_string(y_text(proxy, "server"));
	if (*host) ym_set(map, "Host", y_str(host));
	ym_set(options, "headers", map);
	server = y_text(proxy, "server");
	if (!strcmp(security, "tls") && in_list(y_text(proxy, "type"), "vless|vmess") &&
		!*xj_str(xs_tls(stream), "serverName") && *host && !xs_same_name_sent(host, server)) ym_set_string(proxy, "servername", server);
	if (max_ed > 0) {
		ym_set(options, "max-early-data", y_int(max_ed));
		ym_set(options, "early-data-header-name", y_str(*ed_name ? ed_name : "Sec-WebSocket-Protocol"));
	}
	if (upgrade) ym_set(options, "v2ray-http-upgrade", y_bool(1));
	ym_set(proxy, "ws-opts", options);
}
static void apply_h2(struct MhConversion *c, struct YVal *proxy, const Json *stream)
{
	Json *http = xj_obj(stream, "httpSettings");
	struct YVal *options = y_map();
	ym_set(proxy, "network", y_str("h2"));
	if (http) {
		struct StrList host = xj_str_list(http, "host");
		char *method = xj_str(http, "method");
		if (host.n) ym_set(options, "host", mh_flow(&host));
		ym_set_string(options, "path", xj_str(http, "path"));
		if (*method && strcasecmp(method, "PUT")) mh_warnf(c, "httpSettings.method \"%s\" is not configurable in mihomo's h2-opts and was dropped", method);
		if (xj_headers(http, "headers").n) mh_warn(c, "httpSettings.headers has no mihomo equivalent for the h2 transport and was dropped");
	}
	ym_set(proxy, "h2-opts", options);
	if (!strcmp(xs_security(stream), "none")) mh_warn(c, "the h2 transport without TLS is unusual; mihomo requires TLS for h2");
}
static void apply_grpc(struct MhConversion *c, struct YVal *proxy, const Json *stream)
{
	Json *grpc = xs_grpc(stream);
	struct YVal *options = y_map();
	ym_set(proxy, "network", y_str("grpc"));
	if (grpc) {
		char *name = xj_str_raw(grpc, "serviceName");
		struct GrpcPath path = xs_grpc_path(name);
		char *wire = xs_grpc_wire_path(&path), *standard = fmt("/%s/Tun", name);
		ym_set_string(options, "grpc-service-name", !path.custom && !strcmp(wire, standard) ? name : wire);
		ym_set_string(options, "grpc-user-agent", xj_str(grpc, "user_agent"));
		if (xj_bool(grpc, "multiMode")) mh_warn(c, "the node still uses gRPC, but grpcSettings.multiMode has no mihomo equivalent; the node will use single mode");
		if (*xj_str(grpc, "authority")) mh_warn(c, "the node still uses gRPC, but grpcSettings.authority has no mihomo equivalent and was dropped");
		if (xj_int(grpc, "initial_windows_size") > 0) mh_warn(c, "the node still uses gRPC, but grpcSettings.initial_windows_size has no mihomo equivalent and was dropped");
	}
	ym_set(proxy, "grpc-opts", options);
}
char *mh_kcp_refusal(const struct KcpMask *mask)
{
	char *header = mh_lower(mask->header_type);
	if (mask->unlike) return fmt("%s, where mihomo sends a header outside a seed or original mask", mask->unlike);
	if (mask->blank_seed) return xdup("the mKCP mask is keyed by an empty seed, which mihomo takes for none");
	if (*header && strcmp(header, "none") && !in_list(header, "srtp|utp|wechat-video|dtls|wireguard"))
		return fmt("the mKCP header \"%s\" is not one mihomo masks with (srtp/utp/wechat-video/dtls/wireguard)", header);
	return NULL;
}
static void apply_kcp(struct MhConversion *c, struct YVal *proxy, const Json *stream)
{
	struct KcpMask mask = xs_kcp_mask(stream);
	Json *kcp = xj_obj(stream, "kcpSettings");
	struct YVal *options;
	char *refusal = mh_kcp_refusal(&mask), *header;
	if (refusal) { mh_fail(c, refusal); return; }
	if (!mask.stated) mh_warn(c, MIHOMO_KCP_UNSTATED_NOTE);
	if (mask.several_legacy) mh_warn(c, MIHOMO_KCP_LEGACY_ORDER_NOTE);
	ym_set(proxy, "network", y_str("mkcp")); options = y_map();
	if (kcp) {
		static const char *const keys[] = {"mtu", "tti", "uplinkCapacity", "downlinkCapacity"};
		static const char *const out[] = {"mtu", "tti", "uplink-capacity", "downlink-capacity"};
		size_t i;
		for (i = 0; i < 4; i++) ym_set_int(options, out[i], xj_int(kcp, keys[i]));
		ym_set_bool_true(options, "congestion", xj_bool(kcp, "congestion"));
		for (i = 0; i < 2; i++) {
			const char *key = i ? "writeBufferSize" : "readBufferSize";
			int64_t mb = xj_long(kcp, key);
			if (mb > 0 && mb <= 64 * 1024) ym_set(options, i ? "write-buffer" : "read-buffer", y_int(mb * 1024 * 1024));
		}
	}
	ym_set_string(options, "seed", mask.seed);
	header = mh_lower(mask.header_type);
	if (*header && strcmp(header, "none")) ym_set(options, "header", y_str(header));
	ym_set(proxy, "mkcp-opts", options);
}
static int xmux_zero(const Json *xmux)
{
	return !xj_range(xmux, "maxConcurrency").set && !xj_range(xmux, "maxConnections").set &&
		!xj_range(xmux, "cMaxReuseTimes").set && !xj_range(xmux, "cMaxLifetimeMs").set &&
		!xj_range(xmux, "hMaxRequestTimes").set && !xj_range(xmux, "hMaxReusableSecs").set &&
		!xj_int(xmux, "hKeepAlivePeriod");
}
static struct YVal *xhttp_download(struct MhConversion *c, const Json *download);
struct YVal *mh_xhttp_options(struct MhConversion *c, const Json *cfg)
{
	struct YVal *options = y_map();
	struct XHeaders headers;
	char *mode, *value, *upper;
	size_t i, *order;
	ym_set_string(options, "path", xj_str(cfg, "path"));
	ym_set_string(options, "host", xj_str(cfg, "host"));
	mode = mh_lower(xj_str(cfg, "mode")); if (!*mode) mode = xdup("auto");
	if (!in_list(mode, "auto|packet-up|stream-up|stream-one")) { mh_failf(c, "unsupported xhttp mode \"%s\"", mode); return options; }
	ym_set(options, "mode", y_str(mode));
	headers = xj_headers(cfg, "headers");
	if (headers.n) {
		struct YVal *map = y_map(); order = mh_name_order(headers.n, headers.name);
		for (i = 0; i < headers.n; i++) {
			size_t at = order[i];
			if (!strcasecmp(headers.name[at], "host")) {
				if (!ym_has(options, "host")) ym_set_string(options, "host", mh_trim(headers.value[at]));
			} else ym_set_string(map, headers.name[at], mh_trim(headers.value[at]));
		}
		ym_set(options, "headers", map);
	}
	ym_set_bool_true(options, "no-grpc-header", xj_bool(cfg, "noGRPCHeader"));
	{
		struct XRange range = xj_range(cfg, "xPaddingBytes"); ym_set_range(options, "x-padding-bytes", xr_render(&range));
	}
	ym_set_bool_true(options, "x-padding-obfs-mode", xj_bool(cfg, "xPaddingObfsMode"));
	ym_set_string(options, "x-padding-key", xj_str(cfg, "xPaddingKey"));
	ym_set_string(options, "x-padding-header", xj_str(cfg, "xPaddingHeader"));
	value = xj_str(cfg, "xPaddingPlacement");
	if (*value) {
		if (!in_list(value, "cookie|header|query|queryInHeader")) { mh_failf(c, "unsupported xPaddingPlacement \"%s\"", value); return options; }
		ym_set(options, "x-padding-placement", y_str(value));
	}
	value = xj_str(cfg, "xPaddingMethod");
	if (*value) {
		if (!in_list(value, "repeat-x|tokenish")) { mh_failf(c, "unsupported xPaddingMethod \"%s\"", value); return options; }
		ym_set(options, "x-padding-method", y_str(value));
	}
	value = xj_str(cfg, "uplinkHTTPMethod");
	if (*value) {
		upper = mh_upper(value);
		if (!strcmp(upper, "GET") && strcmp(mode, "packet-up")) { mh_fail(c, "uplinkHTTPMethod GET is only valid in packet-up mode"); return options; }
		ym_set(options, "uplink-http-method", y_str(upper));
	}
	value = xj_str_of(cfg, "sessionIDPlacement", "sessionPlacement", NULL);
	if (*value) {
		if (!in_list(value, "path|cookie|header|query")) { mh_failf(c, "unsupported session placement \"%s\"", value); return options; }
		ym_set(options, "session-placement", y_str(value));
	}
	ym_set_string(options, "session-key", xj_str_of(cfg, "sessionIDKey", "sessionKey", NULL));
	ym_set_string(options, "session-table", xj_str(cfg, "sessionIDTable"));
	{ struct XRange r = xj_range(cfg, "sessionIDLength"); ym_set_string(options, "session-length", xr_render(&r)); }
	value = xj_str(cfg, "seqPlacement");
	if (*value) {
		if (!in_list(value, "path|cookie|header|query")) { mh_failf(c, "unsupported seqPlacement \"%s\"", value); return options; }
		ym_set(options, "seq-placement", y_str(value));
	}
	ym_set_string(options, "seq-key", xj_str(cfg, "seqKey"));
	value = xj_str(cfg, "uplinkDataPlacement");
	if (*value) {
		if (!in_list(value, "auto|body|cookie|header")) { mh_failf(c, "unsupported uplinkDataPlacement \"%s\"", value); return options; }
		if (in_list(value, "cookie|header") && strcmp(mode, "packet-up")) {
			mh_failf(c, "uplinkDataPlacement \"%s\" is only valid in packet-up mode", value); return options;
		}
		ym_set(options, "uplink-data-placement", y_str(value));
	}
	ym_set_string(options, "uplink-data-key", xj_str(cfg, "uplinkDataKey"));
	{ struct XRange r = xj_range(cfg, "uplinkChunkSize"); ym_set_string(options, "uplink-chunk-size", xr_render(&r)); }
	{ struct XRange r = xj_range(cfg, "scMaxEachPostBytes"); ym_set_range(options, "sc-max-each-post-bytes", xr_render(&r)); }
	{ struct XRange r = xj_range(cfg, "scMinPostsIntervalMs"); ym_set_range(options, "sc-min-posts-interval-ms", xr_render(&r)); }
	if (xj_bool(cfg, "noSSEHeader")) mh_warn(c, "xhttp noSSEHeader has no mihomo equivalent and was dropped");
	if (xj_int(cfg, "scMaxBufferedPosts") != 0) mh_warn(c, "xhttp scMaxBufferedPosts is a server-side option and was dropped");
	if (xj_range(cfg, "scStreamUpServerSecs").set) mh_warn(c, "xhttp scStreamUpServerSecs is a server-side option and was dropped");
	{
		Json *xmux = xj_obj(cfg, "xmux");
		if (xmux && !xmux_zero(xmux)) {
			struct YVal *reuse = y_map();
			static const char *const in[] = {"maxConcurrency", "maxConnections", "cMaxReuseTimes", "hMaxRequestTimes", "hMaxReusableSecs"};
			static const char *const out[] = {"max-concurrency", "max-connections", "c-max-reuse-times", "h-max-request-times", "h-max-reusable-secs"};
			for (i = 0; i < 5; i++) { struct XRange r = xj_range(xmux, in[i]); ym_set_range(reuse, out[i], xr_render_nonzero(&r)); }
			ym_set_int(reuse, "h-keep-alive-period", xj_int(xmux, "hKeepAlivePeriod"));
			if (xj_range(xmux, "cMaxLifetimeMs").set) mh_warn(c, "xmux cMaxLifetimeMs has no mihomo equivalent and was dropped");
			if (reuse->map->n) ym_set(options, "reuse-settings", reuse);
		}
	}
	{
		Json *download = xj_obj(cfg, "downloadSettings");
		if (download) {
			struct YVal *map = xhttp_download(c, download);
			if (map->map->n) ym_set(options, "download-settings", map);
		}
	}
	return options;
}
static struct YVal *xhttp_download(struct MhConversion *c, const Json *download)
{
	struct YVal *out = y_map();
	char *address = xj_str(download, "address"), *network;
	int port = xj_int(download, "port");
	if (*address) ym_set(out, "server", y_str(cv_strip_brackets(address)));
	if (port > 0) ym_set(out, "port", y_int(port));
	network = xdup(xs_network(download));
	if (strcmp(network, "xhttp") && strcmp(network, "tcp")) mh_warnf(c, "downloadSettings uses the %s transport, which mihomo only supports as xhttp here", network);
	{
		Json *cfg = xs_xhttp(download);
		if (cfg) {
			struct YVal *options = mh_xhttp_options(c, cfg);
			static const char *const keys[] = {"path", "host", "headers", "reuse-settings", NULL};
			size_t i;
			for (i = 0; keys[i]; i++) { struct YVal *v = ym_get(options, keys[i]); if (v) ym_set(out, keys[i], v); }
		}
	}
	if (!strcmp(xs_security(download), "tls")) {
		Json *tls = xs_tls(download);
		ym_set(out, "tls", y_bool(1));
		if (tls) {
			struct StrList alpn = xj_str_list(tls, "alpn");
			ym_set_string(out, "servername", xj_str(tls, "serverName"));
			if (alpn.n) ym_set(out, "alpn", mh_flow(&alpn));
			if (xj_bool(tls, "allowInsecure")) ym_set(out, "skip-cert-verify", y_bool(1));
			mh_apply_name_cert_verify(c, out, tls);
			mh_apply_client_fingerprint(c, out, xj_str(tls, "fingerprint"));
		}
	} else if (!strcmp(xs_security(download), "reality")) {
		Json *settings = xj_obj(download, "realitySettings");
		ym_set(out, "tls", y_bool(1));
		if (settings) {
			ym_set_string(out, "servername", xs_reality_sni(settings));
			if (!*xs_reality_public_key(settings)) { mh_fail(c, "downloadSettings has REALITY with no publicKey, which mihomo refuses"); return out; }
			ym_set(out, "reality-opts", reality_options(settings));
			mh_warn(c, XS_REALITY_MIHOMO_NOTE);
			reality_fingerprint(c, out, xj_str(settings, "fingerprint"));
		}
	}
	return out;
}
static void apply_xhttp(struct MhConversion *c, struct YVal *proxy, const Json *stream)
{
	Json *cfg = xs_xhttp(stream);
	ym_set(proxy, "network", y_str("xhttp"));
	if (!cfg) { struct YVal *options = y_map(); ym_set(options, "mode", y_str("auto")); ym_set(proxy, "xhttp-opts", options); }
	else ym_set(proxy, "xhttp-opts", mh_xhttp_options(c, cfg));
}
void mh_apply_transport(struct MhConversion *c, struct YVal *proxy, const Json *stream, const char *proto)
{
	const char *network = xs_network(stream);
	const char *support = !strcmp(proto, "vless") ? "tcp|ws|h2|grpc|xhttp|httpupgrade" :
		!strcmp(proto, "vmess") ? "tcp|ws|h2|grpc|kcp|httpupgrade" :
		!strcmp(proto, "trojan") ? "tcp|ws|grpc|httpupgrade" : NULL;
	if (!strcmp(network, "quic")) { mh_fail(c, "mihomo has no QUIC transport for the V2Ray-family protocols"); return; }
	if (!strcmp(network, "hysteria")) {
		mh_failf(c, "the Xray Hysteria transport carries %s inside a Hysteria tunnel, which mihomo cannot express; use a standalone hysteria2 outbound instead", proto); return;
	}
	if (support && !in_list(network, support)) { mh_failf(c, "mihomo does not support the %s transport for %s", network, proto); return; }
	if (!strcmp(network, "tcp") || !strcmp(network, "raw")) apply_tcp(c, proxy, stream, proto);
	else if (!strcmp(network, "ws")) apply_websocket(c, proxy, stream, 0);
	else if (!strcmp(network, "httpupgrade")) apply_websocket(c, proxy, stream, 1);
	else if (!strcmp(network, "h2") || !strcmp(network, "http")) apply_h2(c, proxy, stream);
	else if (!strcmp(network, "grpc")) apply_grpc(c, proxy, stream);
	else if (!strcmp(network, "xhttp")) apply_xhttp(c, proxy, stream);
	else if (!strcmp(network, "kcp")) apply_kcp(c, proxy, stream);
	else mh_failf(c, "unsupported transport \"%s\"", network);
}

#endif
