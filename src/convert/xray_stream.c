#include "hpwnr.h"
#ifndef HPWNR_CFG_NO_CONVERT
#include <string.h>
#include <stdlib.h>
#include <strings.h>
#include "xray.h"

/* XrayStream.kt: ranges, protocol names, security and transport readers. */

char *xr_render(const struct XRange *r)
{
	if (!r->set) return xdup("");
	return r->from == r->to ? fmt("%d", r->from) : fmt("%d-%d", r->from, r->to);
}
char *xr_render_nonzero(const struct XRange *r) { return !r->set || (!r->from && !r->to) ? xdup("") : xr_render(r); }
int xr_parse(const char *text, struct XRange *out)
{
	int64_t one, from, to;
	const char *dash, *second;
	char *a, *b;
	memset(out, 0, sizeof *out);
	if (parse_i64(text, &one) && one >= -2147483648LL && one <= 2147483647LL) {
		out->from = out->to = (int)one; out->set = 1; return 1;
	}
	dash = strchr(text, '-');
	if (!dash) return 0;
	second = strchr(dash + 1, '-');
	if (second && strchr(second + 1, '-')) return 0;
	if (!second) { a = xdupn(text, (size_t)(dash - text)); b = xdup(dash + 1); }
	else if (dash == text) { a = xdupn(text, (size_t)(second - text)); b = xdup(second + 1); }
	else { a = xdupn(text, (size_t)(dash - text)); b = fmt("-%s", second + 1); /* overwritten below for 1--2 */ 
		if (dash[1]) { /* The right side is parts[1] + "-" + parts[2]. */
			b = xdupn(dash + 1, strlen(dash + 1));
		}
	}
	a = trim(a); b = trim(b);
	if (!parse_i64(a, &from) || !parse_i64(b, &to) || from < -2147483648LL || from > 2147483647LL ||
		to < -2147483648LL || to > 2147483647LL) return 0;
	out->from = from > to ? (int)to : (int)from;
	out->to = from > to ? (int)from : (int)to;
	out->set = 1;
	return 1;
}
struct XRange xj_range(const Json *o, const char *key)
{
	struct XRange r = {0, 0, 0};
	Json *raw = xj_opt(o, key);
	char *text;
	if (!raw) return r;
	if (raw->t == J_NUM) { r.from = r.to = (int)f2i(raw->n); r.set = 1; return r; }
	text = trim(xj_scalar(raw));
	{
		size_t n = strlen(text);
		while (n && text[n - 1] == '"') text[--n] = 0;
		while (*text == '"') text++;
	}
	if (*text) xr_parse(text, &r);
	return r;
}
char *xj_port_list(const Json *o, const char *key)
{
	Json *raw = xj_opt(o, key);
	struct StrList parts = {0, 0, 0};
	size_t i;
	if (!raw) return xdup("");
	if (raw->t != J_ARR) return trim(xj_scalar(raw));
	for (i = 0; i < raw->len; i++) {
		char *s = trim(xj_scalar(raw->v[i]));
		if (*s) sl_add(&parts, s);
	}
	return sl_join(&parts, ",");
}
struct XHeaders xj_headers(const Json *o, const char *key)
{
	struct XHeaders out = {0};
	Json *h = xj_obj(o, key);
	size_t i;
	if (h) for (i = 0; i < h->len; i++) {
		size_t nc = out.cap, vc = out.cap;
		out.name = vec_room(out.name, out.n, &nc, sizeof *out.name);
		out.value = vec_room(out.value, out.n, &vc, sizeof *out.value);
		out.cap = nc; out.name[out.n] = xdup(h->k[i]); out.value[out.n] = trim(xj_scalar(h->v[i])); out.n++;
	}
	return out;
}
struct XHeaderLists xj_header_lists(const Json *o, const char *key)
{
	struct XHeaderLists out = {0};
	Json *h = xj_obj(o, key);
	size_t i;
	if (h) for (i = 0; i < h->len; i++) {
		size_t nc = out.cap, vc = out.cap;
		out.name = vec_room(out.name, out.n, &nc, sizeof *out.name);
		out.value = vec_room(out.value, out.n, &vc, sizeof *out.value);
		out.cap = nc; out.name[out.n] = xdup(h->k[i]); out.value[out.n] = xj_str_list(h, h->k[i]); out.n++;
	}
	return out;
}
char *xs_normalize_flow(const char *raw)
{
	char *flow = trim(raw ? raw : "");
	size_t n = strlen(flow);
	if (!*flow || !strcmp(flow, "none")) return xdup("");
	if (n >= 7 && !strcmp(flow + n - 7, "-udp443")) flow[n - 7] = 0;
	return flow;
}
char *xs_flow_refusal(const char *flow, const char *encryption, const Json *stream)
{
	char *normalized = xs_normalize_flow(flow), *net, *header;
	if (!*normalized) return NULL;
	if (strcmp(normalized, "xtls-rprx-vision"))
		return fmt("vless flow \"%s\" is gone from Xray, which takes only xtls-rprx-vision since 1.8, so the node never worked", flow);
	if (*encryption && strcmp(encryption, "none")) return NULL;
	if (strcmp(xs_security(stream), "tls") && strcmp(xs_security(stream), "reality"))
		return xdup("a VLESS flow needs TLS or REALITY under it; Xray refuses this configuration, so the node never worked");
	net = xdup(xs_network(stream));
	header = lower(xj_str(xj_obj(xs_tcp(stream), "header"), "type"));
	if (!strcmp(net, "kcp") || (!strcmp(net, "tcp") && (!*header || !strcmp(header, "none")))) return NULL;
	return fmt("a VLESS flow runs only over a bare TLS or REALITY connection (raw or mKCP), and Xray refuses it under %s, so the node never worked",
		!strcmp(net, "tcp") ? "raw with an HTTP masquerade" : net);
}

static char *short_token(const char *s, int keep) { return strlen(s) <= (size_t)keep ? xdup(s) : fmt("%.*s...", keep, s); }
static int go_number(const char *s, int64_t *out) { return parse_i64(s, out); }
static char *padding_fault(const char *padding)
{
	int64_t total = 0;
	const char *p = padding;
	int index = 0;
	if (!*padding) return NULL;
	for (;;) {
		const char *end = strchr(p, '.'), *dash;
		char *raw = end ? xdupn(p, (size_t)(end - p)) : xdup(p);
		char *token = xdup(raw);
		int64_t values[3];
		int count = 0, i;
		(void)dash;
		/* Signs are not separators for Go's Atoi only after the token has been split on every dash;
			the Kotlin reader takes the first three fields, so negative padding fields do not read. */
		{
			char *cur = token;
			for (i = 0; i < 3; i++) {
				char *next = strchr(cur, '-');
				if (next) *next = 0;
				if (go_number(cur, &values[count])) count++;
				if (!next) break;
				cur = next + 1;
			}
		}
		if (count < 3) return fmt("has a padding \"%s\" that is not three numbers a-b-c", raw);
		if (index == 0 && (values[0] < 100 || values[1] < 35 || values[2] < 35))
			return fmt("has a first padding \"%s\" below the 100-35-35 it must reach", raw);
		if (index % 2 == 0) total = (int64_t)((uint64_t)total +
			(uint64_t)(values[1] > values[2] ? values[1] : values[2]));
		index++;
		if (!end) break;
		p = end + 1;
	}
	return total > 18 + 65535 ? xdup("has paddings longer than the 65553 bytes allowed together") : NULL;
}
static int mlkem_key(const unsigned char *key)
{
	int off;
	for (off = 0; off < 1152; off += 3) {
		unsigned word = key[off] | ((unsigned)key[off + 1] << 8) | ((unsigned)key[off + 2] << 16);
		if ((word & 0xfff) >= 3329 || (word >> 12) >= 3329) return 0;
	}
	return 1;
}
static char *encryption_fault(const char *enc)
{
	struct StrList parts = {0, 0, 0};
	const char *p = enc, *e;
	int keys = 0;
	int64_t padding_length = 0;
	size_t i;
	do { e = strchr(p, '.'); sl_add(&parts, e ? xdupn(p, (size_t)(e - p)) : p); p = e ? e + 1 : NULL; } while (p);
	if (parts.n < 4 || strcmp(parts.v[0], "mlkem768x25519plus")) return xdup("names no algorithm Xray has (it takes mlkem768x25519plus)");
	if (strcmp(parts.v[1], "native") && strcmp(parts.v[1], "xorpub") && strcmp(parts.v[1], "random"))
		return fmt("has the mode \"%s\" where Xray takes native, xorpub or random", parts.v[1]);
	if (strcmp(parts.v[2], "1rtt") && strcmp(parts.v[2], "0rtt"))
		return fmt("has \"%s\" where a client takes 1rtt or 0rtt (\"600s\" belongs to the server)", parts.v[2]);
	for (i = 3; i < parts.n; i++) {
		const char *token = parts.v[i];
		unsigned char *decoded;
		size_t n;
		if (strlen(token) < 20) { padding_length += (int64_t)strlen(token) + 1; continue; }
		decoded = cv_b64_decode_raw_url(token, &n);
		if (!decoded) return fmt("has a key \"%s\" that is not raw URL-safe base64", short_token(token, 16));
		if (n != 32 && n != 1184) return fmt("has a key \"%s\" of %llu bytes where Xray takes 32 or 1184", short_token(token, 16), (unsigned long long)n);
		if (n == 1184 && !mlkem_key(decoded)) return fmt("has a key \"%s\" that is no ML-KEM-768 key: a coefficient reaches 3329", short_token(token, 16));
		keys++;
	}
	if (!keys) return xdup("carries no server key");
	if (!padding_length) return NULL;
	{
		struct Buf rest = {0, 0, 0};
		char *joined, *cut;
		for (i = 3; i < parts.n; i++) { if (i > 3) bputc(&rest, '.'); bputs(&rest, parts.v[i]); }
		joined = rest.p;
		cut = xdupn(joined, (size_t)(padding_length - 1));
		return padding_fault(cut);
	}
}
char *xs_encryption_refusal(const char *raw)
{
	char *enc = trim(raw), *fault;
	if (!*enc || !strcmp(enc, "none")) return NULL;
	fault = encryption_fault(enc);
	return fault ? fmt("vless encryption \"%s\" %s; Xray refuses it, so the node never worked", short_token(enc, 48), fault) : NULL;
}

const char *const XS_SS_METHODS_OK = "none|aes-128-gcm|aes-192-gcm|aes-256-gcm|chacha20-ietf-poly1305|xchacha20-ietf-poly1305|2022-blake3-aes-128-gcm|2022-blake3-aes-256-gcm|2022-blake3-chacha20-poly1305|aes-128-ctr|aes-192-ctr|aes-256-ctr|aes-128-cfb|aes-192-cfb|aes-256-cfb|rc4-md5|chacha20|chacha20-ietf";
static const char *const MIHOMO_SS_METHODS = "none|aes-128-gcm|aes-192-gcm|aes-256-gcm|chacha20-ietf-poly1305|xchacha20-ietf-poly1305|2022-blake3-aes-128-gcm|2022-blake3-aes-256-gcm|2022-blake3-chacha20-poly1305|aes-128-ctr|aes-192-ctr|aes-256-ctr|aes-128-cfb|aes-192-cfb|aes-256-cfb|aes-128-ccm|aes-192-ccm|aes-256-ccm|lea-128-gcm|lea-192-gcm|lea-256-gcm|rc4-md5|chacha20|chacha20-ietf";
const char *const XS_PROTOCOLS_PROXY = "vless|vmess|trojan|shadowsocks|socks|http|wireguard|hysteria2|hysteria|tuic";
const char *const XS_PROTOCOLS_AUX = "freedom|blackhole|dns|loopback";
char *xs_canonical_ss_method(const char *method)
{
	char *name = lower(trim(method));
	if (!strcmp(name, "chacha20-poly1305")) return xdup("chacha20-ietf-poly1305");
	if (!strcmp(name, "xchacha20-poly1305")) return xdup("xchacha20-ietf-poly1305");
	if (!strcmp(name, "plain")) return xdup("none");
	return name;
}
const char *xs_ss_cipher(const char *method)
{
	char *name = xs_canonical_ss_method(trim(method));
	if (!*name || !strcmp(name, "none") || !strcmp(name, "chacha20-ietf-poly1305") || !strcmp(name, "xchacha20-ietf-poly1305")) return name;
	return in_list(name, MIHOMO_SS_METHODS) ? name : "";
}
char *xs_unknown_ss_method_refusal(const char *method)
{
	return !*method || in_list(method, XS_SS_METHODS_OK) || *xs_ss_cipher(method) ? NULL :
		fmt("shadowsocks method \"%s\" is not one any core implements, so the node never worked", method);
}
char *xs_stream_method(const Json *stream)
{
	char *raw = lower(cv_firstn(3, xj_str(stream,"method"), xj_str(stream,"network"), xj_str(stream,"type")));
	if (!strcmp(raw, "websocket")) return xdup("ws");
	if (!strcmp(raw, "mkcp")) return xdup("kcp");
	if (!strcmp(raw, "gun")) return xdup("grpc");
	return raw;
}
const char *const XS_OWN_TRANSPORTS = "xdrive";
static int stream_protocol(const char *p) { return in_list(p, "vless|vmess|trojan|shadowsocks|socks|http"); }
const char *xs_network(const Json *stream)
{
	char *n;
	if (!stream) return "tcp";
	n = xs_stream_method(stream);
	if (!*n || !strcmp(n,"tcp") || !strcmp(n,"raw")) return "tcp";
	if (!strcmp(n,"splithttp")) return "xhttp";
	if (!strcmp(n,"http") || !strcmp(n,"h2") || !strcmp(n,"h3")) return "h2";
	return n;
}
const char *xs_security(const Json *stream)
{
	char *sec;
	if (!stream) return "none";
	sec = lower(xj_str(stream, "security"));
	if (!*sec || !strcmp(sec,"none") || !strcmp(sec,"auto")) {
		if (!*sec && xj_obj(stream, "realitySettings")) return "reality";
		return "none";
	}
	if (!strcmp(sec,"xtls")) return "tls";
	return sec;
}
char *xs_transport_refusal(const Json *outbound)
{
	const char *network;
	if (!stream_protocol(xj_protocol(outbound))) return NULL;
	network = xs_network(xj_obj(outbound, "streamSettings"));
	if (!strcmp(network,"masque")) return xdup("transport \"masque\" is Xray's own (26.9.30) and runs under its masque outbound alone, so Xray refuses this configuration and the node never worked");
	if (in_list(network, "tcp|ws|grpc|httpupgrade|xhttp|kcp|hysteria|h2|quic|xdrive")) return NULL;
	return fmt("transport \"%s\" is not one Xray or any core knows, so the node never worked", network);
}
const char *xs_own_transport_of(const Json *outbound)
{
	const char *network;
	if (!stream_protocol(xj_protocol(outbound))) return NULL;
	network = xs_network(xj_obj(outbound, "streamSettings"));
	return in_list(network, XS_OWN_TRANSPORTS) ? network : NULL;
}
char *xs_own_transport_refusal(const char *network) { return fmt("transport \"%s\" is Xray's own from 26.9.30, which no other core and no link form carries", network); }
const char XS_MASQUE_OUTBOUND_REFUSAL[] = "masque is an outbound of Xray's own from 26.9.30, which no other core runs";
const char XS_REALITY_SING_BOX_NOTE[] = "an Xray 26.7 REALITY server lets in only Xray clients from 26.3.27 unless its minClientVer allows others, and one from 26.9.8 only a Client Hello offering X25519MLKEM768, which sing-box leaves out of REALITY";
const char XS_REALITY_MIHOMO_NOTE[] = "an Xray 26.7 REALITY server lets in only Xray clients from 26.3.27 unless its minClientVer allows others, and one from 26.9.8 only a Client Hello offering X25519MLKEM768, which mihomo sends with chrome alone - the fingerprint this node runs";
const char *const XS_REALITY_KEYLESS_FINGERPRINTS = "android|360";
char *xs_reality_chrome_note(const char *name, const char *core, const char *profile)
{
	if (!*name) return xdup("REALITY needs a uTLS fingerprint and none was named; chrome was used");
	if (profile && in_list(profile, XS_REALITY_KEYLESS_FINGERPRINTS)) return fmt("uTLS fingerprint \"%s\" sends no X25519 key share, which REALITY needs - Xray cannot connect over it either - so chrome was used", name);
	if (profile && !strcmp(profile,"random")) return fmt("uTLS fingerprint \"%s\" picks a browser at random, and only chrome sends X25519MLKEM768 in %s's REALITY, which an Xray server from 26.9.8 asks for, so chrome was used", name, core);
	if (profile) return fmt("uTLS fingerprint \"%s\" sends no X25519MLKEM768 in %s's REALITY, and an Xray server from 26.9.8 turns a Client Hello without it away, so chrome was used", name, core);
	return fmt("uTLS fingerprint \"%s\" is not one %s has, and REALITY needs one; chrome was used", name, core);
}

int xs_custom_authority_index(const Json *stream)
{
	Json *certs = j_opt_arr(xs_tls(stream), "certificates");
	size_t i;
	if (!certs) return -1;
	for (i = 0; i < certs->len; i++) if (xs_is_inline_authority(j_arr_obj(certs, i))) return (int)i;
	return -1;
}
struct StrList xs_inline_authorities(const Json *stream)
{
	struct StrList out = {0, 0, 0};
	struct JVec certs = xj_obj_list(xs_tls(stream), "certificates");
	size_t i;
	for (i = 0; i < certs.n; i++) if (xs_is_inline_authority(certs.v[i])) {
		char *pem = xc_pem_text(j_get(certs.v[i], "certificate"));
		if (pem) sl_add(&out, pem);
	}
	return out;
}
int xs_is_inline_authority(const Json *cert)
{
	return cert && !strcasecmp(j_opt_str(cert,"usage",""), "verify") && !*j_opt_str(cert,"certificateFile","") && xc_readable_certificate(j_get(cert,"certificate"));
}
static char *sole_authority(const Json *tls)
{
	struct JVec certs = xj_obj_list(tls, "certificates"), found = {0,0,0};
	size_t i;
	for (i = 0; i < certs.n; i++) if (!strcasecmp(xj_str(certs.v[i],"usage"),"verify")) VPUSH(&found,certs.v[i]);
	return found.n == 1 ? xc_pem_text(j_get(found.v[0],"certificate")) : NULL;
}
char *xs_own_authority_pin(const Json *tls, const char *sent)
{
	struct StrList names = xs_verify_peer_cert_names(tls);
	char *pem = sole_authority(tls);
	if (!names.n) sl_add(&names, sent);
	return pem ? xc_own_certificate_pin(pem, &names) : NULL;
}
int xs_authority_passes(const Json *tls, const char *sent, const char *name)
{
	struct StrList one = {0,0,0};
	char *pem = sole_authority(tls);
	if (!pem || !xs_own_authority_pin(tls, sent)) return 1;
	sl_add(&one,name);
	return xc_own_certificate_pin(pem,&one) != NULL;
}
int xs_same_host(const char *name, const char *other)
{
	size_t a = strlen(name), b = strlen(other);
	if (a && name[a-1]=='.') a--;
	if (b && other[b-1]=='.') b--;
	return a == b && !strncasecmp(name,other,a);
}
char *xs_name_to_verify(const Json *tls, const char *sent)
{
	struct StrList names = xs_verify_peer_cert_names(tls), covered = {0,0,0};
	char *pem = sole_authority(tls);
	size_t i;
	for (i = 0; i < names.n; i++) {
		struct StrList one = {0,0,0};
		sl_add(&one,names.v[i]);
		if (pem && xc_own_certificate_pin(pem,&one)) sl_add(&covered,names.v[i]);
	}
	if (!covered.n) covered = names;
	for (i = 0; i < covered.n; i++) if (xs_same_host(covered.v[i],sent)) return NULL;
	return covered.n ? covered.v[0] : NULL;
}
char *xs_uri_host(const char *host)
{
	char *text = trim(host); size_t i, colons = 0;
	if (*text == '[') return text;
	for (i = 0; text[i]; i++) if (text[i] == ':') colons++;
	if (colons >= 2) return fmt("[%s]", text);
	for (i = 0; text[i]; i++) if ((unsigned char)text[i] >= 0x80) {
		char *ascii = idna_to_ascii(text);
		return ascii ? ascii : text;
	}
	return text;
}
int xs_same_name_sent(const char *name, const char *other)
{
	char *a = cv_strip_brackets(xs_address_string(xs_uri_host(name)));
	char *b = cv_strip_brackets(xs_address_string(xs_uri_host(other)));
	return xs_same_host(a,b);
}
char *xs_verify_name_sent_note(const char *name, const char *sent, const char *why)
{
	return fmt("tlsSettings.verifyPeerCertByName / verifyPeerCertInNames checks the certificate against \"%s\" rather than %s, the name sent, and %s, so \"%s\" was sent as the server name",
		name,*sent?fmt("\"%s\"",sent):"the address",why,name);
}
char *xs_verify_names_dropped_note(const char *where)
{
	return fmt("tlsSettings.verifyPeerCertByName / verifyPeerCertInNames checks the certificate against other names, which %s has no field for, so it was dropped",where);
}
char *xs_security_refusal(const Json *stream)
{
	const char *sec = xs_security(stream), *network;
	Json *reality;
	char *key, *sid;
	if (!strcmp(sec,"none") || !strcmp(sec,"tls")) return NULL;
	if (strcmp(sec,"reality")) return fmt("security \"%s\" is not one Xray accepts, so the node never worked",sec);
	network = xs_network(stream);
	if (!in_list(network,"tcp|xhttp|grpc|h2|domainsocket")) return fmt("REALITY runs only over raw, xhttp, grpc or h2, and Xray refuses it over \"%s\", so the node never worked",network);
	reality = j_opt_obj(stream,"realitySettings");
	key = xs_reality_public_key(reality);
	if (!*key) return xdup("realitySettings has no public key, which Xray refuses, so the node never worked");
	if (!xc_usable_reality_key(key)) return xdup("realitySettings.publicKey is not a REALITY key (raw URL-safe base64 of 32 bytes), which Xray refuses, so the node never worked");
	sid = xs_reality_short_id(reality);
	if (!xc_usable_short_id(sid)) return fmt("realitySettings.shortId \"%s\" is not hexadecimal of up to eight bytes, which Xray refuses, so the node never worked",sid);
	return NULL;
}
char *xs_normalize_query_strategy(const char *raw)
{
	char *text = lower(trim(raw)), *p, *w;
	for (p = w = text; *p; p++) if (*p != '_' && *p != '-') *w++ = *p;
	*w = 0;
	if (!*text) return xdup("");
	if (!strcmp(text,"useip4") || !strcmp(text,"useipv4")) return xdup("UseIPv4");
	if (!strcmp(text,"useip6") || !strcmp(text,"useipv6")) return xdup("UseIPv6");
	if (!strcmp(text,"usesys") || !strcmp(text,"usesystem")) return xdup("UseSystem");
	return xdup("UseIP");
}
const char XS_QUIC_OWN_SNI[] = "quic.internal.example.com";
const char *const XS_DEFAULT_ALPN = "h2|http/1.1";
const char XS_MISPLACED_DOWNLOAD_SETTINGS[] = "streamSettings.downloadSettings is not where Xray reads it - it belongs in xhttpSettings - so it does nothing, in Xray as here";
const char XS_MISPLACED_DIALER_PROXY[] = "streamSettings.dialerProxy is not where Xray reads it - it belongs in sockopt - so it does nothing, in Xray as here";

static int kcp_mask_type(const char *type)
{
	return !strcmp(type,"mkcp-aes128gcm") || !strcmp(type,"mkcp-original") || !strcmp(type,"mkcp-legacy") ||
		(!strncmp(type,"header-",7) && strcmp(type,"header-custom"));
}
static char *kcp_settings_note(const Json *stream)
{
	struct JVec masks = xj_obj_list(xj_obj(stream,"finalmask"),"udp");
	struct StrList types = {0,0,0};
	size_t i;
	int legacy = 0;
	const char *refused = "kcpSettings header and seed are what Xray from 26.1.31 to 26.9.8 refuses";
	for (i = 0; i < masks.n; i++) {
		char *t = lower(xj_str(masks.v[i],"type"));
		if (kcp_mask_type(t)) { sl_add(&types,t); if (!strcmp(t,"mkcp-legacy")) legacy = 1; }
	}
	if (!types.n) return fmt("%s and from 26.9.9 reads past (it masks mKCP from finalmask); they were kept as written",refused);
	if (legacy) return fmt("%s and from 26.9.9 reads past for the mkcp-legacy mask finalmask names, which was read instead",refused);
	return fmt("%s, and so does every Xray that knows the mKCP masks finalmask names; only one before 26.1.13 loads the node, reading kcpSettings alone, so they were kept as written",refused);
}
struct StrList xs_older_config_leniencies(const Json *outbound)
{
	struct StrList notes = {0,0,0};
	Json *stream = xj_obj(outbound,"streamSettings"), *reality = xj_obj(stream,"realitySettings"), *tls = xj_obj(stream,"tlsSettings");
	const char *refuses = "is no name Xray 26 takes, so it would refuse the configuration";
	char *security = lower(xj_str(stream,"security")), *proto = xdup(xj_protocol(outbound));
	size_t i;
	if (!strcmp(security,"auto")) sl_add(&notes,fmt("security \"auto\" %s; it was read as none",refuses));
	else if (!strcmp(security,"xtls")) sl_add(&notes,fmt("security \"xtls\" %s; it was read as tls",refuses));
	else if (!*security && reality) sl_add(&notes,"security is not set, so Xray 26 would dial without the realitySettings beside it; they were read as meant");
	if (reality && xj_str_list(reality,"shortIds").n) sl_add(&notes,fmt("realitySettings.shortIds is a server's list, which Xray 26 refuses on a client; %s",*xj_str(reality,"shortId")?"shortId was used":"its first was taken as shortId"));
	if (!strcmp(proto,"vless")) {
		struct XEndpoints e = xj_endpoints(xj_obj(outbound,"settings"));
		for (i = 0; i < e.n; i++) if (!*xj_str(e.v[i].user,"encryption")) { sl_add(&notes,"a vless user names no encryption, which Xray 26 refuses (it wants \"none\" written out); it was read as none"); break; }
	}
	if (!strcmp(proto,"vless") || !strcmp(proto,"trojan")) {
		Json *settings = xj_obj(outbound,"settings");
		char *address = xj_str(settings,"address"), *encryption = xj_str(settings,"encryption");
		int secured = in_list(security,"tls|xtls|reality") || (!*security && reality);
		int own = !strcmp(proto,"vless") && *encryption && strcmp(encryption,"none");
		if (*address && !secured && !own && !xs_private_address(address)) sl_add(&notes,fmt("%s with its server written in settings goes to a public address without TLS, which Xray 26 refuses outside a private network; it was kept as the cores run it",proto));
	}
	if (!strcmp(security,"tls") || !strcmp(security,"xtls")) {
		if (xj_bool(tls,"allowInsecure")) sl_add(&notes,"tlsSettings.allowInsecure is one Xray 26 refuses (it wants pinnedPeerCertSha256 or verifyPeerCertByName); it was kept as the cores run it");
		if (xj_str_list(tls,"verifyPeerCertInNames").n) sl_add(&notes,"tlsSettings.verifyPeerCertInNames is not read by Xray 26, which then verifies the server name; the names were kept as meant");
	}
	if (!strcmp(xs_network(stream),"kcp") && xj_obj(stream,"kcpSettings") && (j_has(xj_obj(stream,"kcpSettings"),"header") || xj_has(xj_obj(stream,"kcpSettings"),"seed"))) sl_add(&notes,kcp_settings_note(stream));
	if (!strcmp(proto,"shadowsocks")) {
		struct JVec servers = xj_ss_servers(outbound);
		int none = 0, uot = 0;
		for (i = 0; i < servers.n; i++) {
			char *method = xs_canonical_ss_method(xj_str(servers.v[i],"method"));
			if (!strcmp(method,"none")) none = 1;
			if (xj_bool(servers.v[i],"uot") && !strncmp(method,"2022-blake3-",12)) uot = 1;
		}
		if (none) sl_add(&notes,"shadowsocks method none is one Xray 26 refuses; it was kept as the cores run it");
		if (uot) sl_add(&notes,"shadowsocks uot is not a field Xray reads (26.6.22 dropped it), so it sends UDP as it is, and its servers take no UDP over TCP; it was dropped");
	}
	if (!strcmp(proto,"socks")) {
		struct JVec servers = xj_obj_list(xj_obj(outbound,"settings"),"servers");
		if (servers.n && xj_bool(servers.v[0],"uot")) sl_add(&notes,"socks uot is not a field Xray reads, so UDP goes as plain SOCKS, in Xray as here");
	}
	if (*xj_str(xj_obj(outbound,"proxySettings"),"tag")) sl_add(&notes,"outbound proxySettings is one Xray 26.9 refuses - sockopt.dialerProxy took its place - so its chain was followed as meant");
	{
		Json *hy = xj_obj(stream,"hysteriaSettings");
		static const char *const fields[] = {"up","down","upMbps","downMbps","up_mbps","down_mbps","congestion","udpHop",NULL};
		if (hy) for (i = 0; fields[i]; i++) if (xj_has(hy,fields[i])) { sl_add(&notes,"hysteriaSettings carries rates, congestion or port hopping that Xray 26 reads in finalmask alone; they were used only where finalmask gives none"); break; }
	}
	if (xj_obj(xs_quic_params(stream),"udpHop")) sl_add(&notes,"finalmask.quicParams.udpHop is read by Xray from 26.3.23 to 26.9.8, not from 26.9.9, which hops ports by the udphop mask alone; it was used only where that mask gives none");
	return notes;
}
const char *const XS_GO_TLS_FINGERPRINTS = "unsafe|golang|hellogolang";
const char *xs_utls_family(const char *fingerprint)
{
	static const char *const families[] = {"chrome","firefox","safari","ios","android","edge","360","qq",NULL};
	const char *bare = !strncmp(fingerprint,"hello",5) ? fingerprint + 5 : fingerprint;
	size_t i;
	for (i = 0; families[i]; i++) {
		size_t n = strlen(families[i]);
		if (strlen(bare) > n && !strncmp(bare,families[i],n) && !isalpha_((unsigned char)bare[n])) return families[i];
	}
	return NULL;
}
char *xs_quic_fingerprint_dropped(const char *fingerprint)
{
	return !*fingerprint || in_list(lower(fingerprint),XS_GO_TLS_FINGERPRINTS) ? NULL : fmt("the uTLS fingerprint \"%s\" does not apply to the QUIC transport and was dropped",fingerprint);
}
char *xs_quic_protocol_fingerprint_note(const Json *tls)
{
	char *f = xj_str(tls,"fingerprint");
	return *f ? fmt("the uTLS fingerprint \"%s\" does not apply to a QUIC protocol and was dropped",f) : NULL;
}
Json *xs_tls(const Json *s) { Json *v = xj_obj(s,"tlsSettings"); return v ? v : xj_obj(s,"xtlsSettings"); }
Json *xs_tcp(const Json *s) { Json *v = xj_obj(s,"rawSettings"); return v ? v : xj_obj(s,"tcpSettings"); }
Json *xs_ws(const Json *s) { Json *v = xj_obj(s,"wsSettings"); return v ? v : xj_obj(s,"websocketSettings"); }
Json *xs_grpc(const Json *s) { Json *v = xj_obj(s,"grpcSettings"); return v ? v : xj_obj(s,"gunSettings"); }
struct GrpcPath xs_grpc_path(const char *service_name)
{
	struct GrpcPath p;
	const char *last;
	if (service_name[0] != '/') { p.service = xdup(service_name); p.stream = xdup("Tun"); p.custom = 0; return p; }
	last = strrchr(service_name,'/');
	p.custom = 1;
	p.stream = xdup(last + 1);
	{ char *bar = strchr(p.stream,'|'); if (bar) *bar = 0; }
	p.service = last == service_name ? xdup("") : xdupn(service_name + 1,(size_t)(last-service_name-1));
	return p;
}
static char *path_escape(const char *text)
{
	static const char hex[] = "0123456789ABCDEF";
	struct Buf b = {0,0,0};
	const unsigned char *p = (const unsigned char *)text;
	for (; *p; p++) {
		unsigned char c = *p;
		if (isalnum_(c) || strchr("-._~$&+:=@",c)) bputc(&b,(char)c);
		else { bputc(&b,'%'); bputc(&b,hex[c>>4]); bputc(&b,hex[c&15]); }
	}
	return b.p ? b.p : xdup("");
}
char *xs_grpc_wire_path(const struct GrpcPath *path)
{
	struct Buf service = {0,0,0};
	if (path->custom) {
		const char *p = path->service, *e;
		do { e = strchr(p,'/'); bputs(&service,path_escape(e?xdupn(p,(size_t)(e-p)):p)); if(e)bputc(&service,'/'); p=e?e+1:NULL; } while(p);
	} else bputs(&service,path_escape(path->service));
	return fmt("/%s/%s",service.p?service.p:"",path_escape(path->stream));
}
Json *xs_resolve_xhttp_extra(const Json *cfg)
{
	Json *extra = xj_obj(cfg,"extra"), *out;
	static const char *const keys[] = {"host","path","mode"};
	size_t i;
	if (!extra) return (Json *)cfg;
	out = j_clone(extra);
	for (i = 0; i < 3; i++) {
		Json *outer = xj_opt(cfg,keys[i]);
		if (outer) j_set(out,keys[i],j_clone(outer)); else j_remove(out,keys[i]);
	}
	j_remove(out,"extra");
	return out;
}
Json *xs_xhttp(const Json *stream)
{
	Json *cfg = xj_obj(stream,"xhttpSettings");
	if (!cfg) cfg = xj_obj(stream,"splithttpSettings");
	return cfg ? xs_resolve_xhttp_extra(cfg) : NULL;
}
Json *xs_udp_mask(const Json *stream, const char *type) { Json *a = xj_arr(xj_obj(stream,"finalmask"),"udp"); size_t i; if(a)for(i=0;i<a->len;i++)if(a->v[i]->t==J_OBJ&&!strcasecmp(xj_str(a->v[i],"type"),type))return a->v[i]; return NULL; }
Json *xs_tcp_mask(const Json *stream, const char *type) { Json *a = xj_arr(xj_obj(stream,"finalmask"),"tcp"); size_t i; if(a)for(i=0;i<a->len;i++)if(a->v[i]->t==J_OBJ&&!strcasecmp(xj_str(a->v[i],"type"),type))return a->v[i]; return NULL; }
Json *xs_quic_params(const Json *stream) { return xj_obj(xj_obj(stream,"finalmask"),"quicParams"); }
char *xs_reality_sni(const Json *reality)
{
	char *s = xj_str(reality,"serverName");
	struct StrList names;
	if (*s) return s;
	names = xj_str_list(reality,"serverNames"); return names.n ? names.v[0] : xdup("");
}
char *xs_reality_short_id(const Json *reality)
{
	char *s = xj_str(reality,"shortId");
	struct StrList ids;
	if (*s) return s;
	ids = xj_str_list(reality,"shortIds"); return ids.n ? ids.v[0] : xdup("");
}
char *xs_reality_public_key(const Json *reality) { return xj_str_of(reality,"publicKey","password",NULL); }
struct StrList xs_verify_peer_cert_names(const Json *tls)
{
	struct StrList a = xj_str_list(tls,"verifyPeerCertByName"), b = xj_str_list(tls,"verifyPeerCertInNames"), out = {0,0,0};
	size_t i,j;
	for (i = 0; i < a.n + b.n; i++) {
		char *s = i<a.n?a.v[i]:b.v[i-a.n];
		for (j = 0; j < out.n; j++) if (!strcmp(out.v[j],s)) break;
		if (j==out.n) sl_add(&out,s);
	}
	return out;
}
struct XWsPath xs_parse_ws_path(const Json *path)
{
	struct XWsPath out = {xdup(""),0,0};
	const char *q;
	char *base, *query, *p;
	struct StrList kept = {0,0,0};
	if (!path || path->t != J_STR) return out;
	out.path = xdup(path->s);
	q = strchr(path->s,'?');
	if (!q || !strstr(path->s,"ed=")) return out;
	base = xdupn(path->s,(size_t)(q-path->s)); query = xdup(q+1); p = query;
	for (;;) {
		char *amp = strchr(p,'&'), *pair = amp?xdupn(p,(size_t)(amp-p)):xdup(p);
		if (*pair) {
			if (!strncmp(pair,"ed=",3)) {
				int64_t n;
				if (parse_i64(pair+3,&n) && n>=-2147483648LL && n<=2147483647LL) { out.early_data=(int)n;out.has_early_data=1; }
				else sl_add(&kept,pair);
			} else sl_add(&kept,pair);
		}
		if(!amp)break; p=amp+1;
	}
	out.path = kept.n ? fmt("%s?%s",base,sl_join(&kept,"&")) : base;
	return out;
}
char *xs_header_host(const Json *settings)
{
	Json *headers = j_opt_obj(settings,"headers");
	size_t i;
	if (!headers) return NULL;
	for (i = 0; i < headers->len; i++) if (!strcasecmp(headers->k[i],"Host")) {
		Json *v = headers->v[i];
		if (v->t == J_ARR) {
			size_t j;
			for (j = 0; j < v->len; j++) { char *s = trim(xj_scalar(v->v[j])); if(*s)return s; }
			return xdup("");
		}
		return trim(xj_scalar(v));
	}
	return NULL;
}
char *xs_address_string(const char *written)
{
	char *text = cv_strip_brackets(trim(written));
	char *canon, *zone;
	unsigned groups[8];
	int i, run_start = -1, run_length = 1;
	struct Buf b = {0,0,0};
	if (cv_parse_inet4(text) || strchr(text,'%') || !cv_parse_inet6(text)) return text;
	canon = cv_canonical_ip(text); if(!canon)return text;
	zone = strchr(canon,'%'); if(zone)*zone=0;
	{
		char *p = canon, *e;
		for(i=0;i<8;i++){e=strchr(p,':');if(e)*e=0;groups[i]=(unsigned)strtoul(p,NULL,10);p=e?e+1:p+strlen(p);}
	}
	for(i=0;i<5;i++)if(groups[i])goto not_mapped;
	if(groups[5]==0xffff)return fmt("%u.%u.%u.%u",groups[6]>>8,groups[6]&255,groups[7]>>8,groups[7]&255);
not_mapped:
	for(i=0;i<8;){int end=i;while(end<8&&!groups[end])end++;if(end-i>run_length){run_start=i;run_length=end-i;}i=end>i?end:i+1;}
	bputc(&b,'[');
	if(run_start<0){for(i=0;i<8;i++){if(i)bputc(&b,':');bputs(&b,fmt("%x",groups[i]));}}
	else {for(i=0;i<run_start;i++){if(i)bputc(&b,':');bputs(&b,fmt("%x",groups[i]));}bputs(&b,"::");for(i=run_start+run_length;i<8;i++){if(i>run_start+run_length)bputc(&b,':');bputs(&b,fmt("%x",groups[i]));}}
	bputc(&b,']'); return b.p;
}
static int private4(unsigned ip)
{
	static const struct {unsigned base;int bits;} ranges[] = {
		{0x00000000,8},{0x0a000000,8},{0x64400000,10},{0x7f000000,8},{0xa9fe0000,16},{0xac100000,12},
		{0xc0000000,24},{0xc0000200,24},{0xc0586300,24},{0xc0a80000,16},{0xc6120000,15},{0xc6336400,24},
		{0xcb007100,24},{0xe0000000,3}
	};
	size_t i;
	for(i=0;i<sizeof ranges/sizeof ranges[0];i++){unsigned mask=ranges[i].bits?0xffffffffu<<(32-ranges[i].bits):0;if((ip&mask)==(ranges[i].base&mask))return 1;}
	return 0;
}
int xs_private_address(const char *written)
{
	char *text = cv_strip_brackets(trim(written)), *name;
	static const char *const zones[] = {"lan","localdomain","example","invalid","localhost","test","local","home.arpa","internal",NULL};
	size_t i,n;
	if (cv_parse_inet4(text)) {unsigned a,b,c,d;sscanf(text,"%u.%u.%u.%u",&a,&b,&c,&d);return private4((a<<24)|(b<<16)|(c<<8)|d);}
	if (!strchr(text,'%') && cv_parse_inet6(text)) {
		char *canon=cv_canonical_ip(text),*p=canon,*e;unsigned g[8];
		for(i=0;i<8;i++){e=strchr(p,':');if(e)*e=0;g[i]=(unsigned)strtoul(p,NULL,10);p=e?e+1:p+strlen(p);}
		for(i=0;i<5;i++)if(g[i])goto v6;
		if(g[5]==0xffff)return private4((g[6]<<16)|g[7]);
v6:
		if((g[0]&0xfffe)==0xfc00 || (g[0]&0xffc0)==0xfe80 || (g[0]&0xff00)==0xff00)return 1;
		for(i=1;i<8;i++)if(g[i])return 0;
		return g[0]==0;
	}
	name=lower(text);n=strlen(name);if(n&&name[n-1]=='.')name[--n]=0;
	for(i=0;zones[i];i++){size_t z=strlen(zones[i]);if(!strcmp(name,zones[i])||(n>z&&name[n-z-1]=='.'&&!strcmp(name+n-z,zones[i])))return 1;}
	if(!n||n>63||!(*name>='a'&&*name<='z')||!((name[n-1]>='a'&&name[n-1]<='z')||isdig((unsigned char)name[n-1])))return 0;
	for(i=1;i+1<n;i++)if(!((name[i]>='a'&&name[i]<='z')||isdig((unsigned char)name[i])||name[i]=='-'))return 0;
	return 1;
}
#endif
