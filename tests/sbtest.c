#include "hpwnr.h"
#include "singbox.h"
#include "convert.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef main
#undef main
#endif

static int checks, failures;
static const char *group;

#define CHECK(c) do { checks++; if (!(c)) { failures++; \
	fprintf(stderr, "FAIL %s:%d [%s] %s\n", __FILE__, __LINE__, group, #c); } } while (0)
#define STREQ(e, a) do { const char *e_ = (e), *a_ = (a); checks++; \
	if (!a_ || strcmp(e_, a_)) { failures++; \
	fprintf(stderr, "FAIL %s:%d [%s]\n  expected: %s\n  actual:   %s\n", \
	__FILE__, __LINE__, group, e_ ? e_ : "(null)", a_ ? a_ : "(null)"); } } while (0)
#define CONTAINS(h, n) do { const char *h_ = (h), *n_ = (n); checks++; \
	if (!h_ || !strstr(h_, n_)) { failures++; \
	fprintf(stderr, "FAIL %s:%d [%s]\n  text:    %s\n  missing: %s\n", \
	__FILE__, __LINE__, group, h_ ? h_ : "(null)", n_); } } while (0)
#define NOT_CONTAINS(h, n) do { const char *h_ = (h), *n_ = (n); checks++; \
	if (h_ && strstr(h_, n_)) { failures++; \
	fprintf(stderr, "FAIL %s:%d [%s]\n  text:     %s\n  unwanted: %s\n", \
	__FILE__, __LINE__, group, h_, n_); } } while (0)
#define GROUP(name) do { group = (name); } while (0)

static int notes_have(const struct XNotes *notes, const char *needle)
{
	size_t i;
	for (i = 0; i < notes->n; i++) if (strstr(notes->v[i], needle)) return 1;
	return 0;
}

static struct SbResult convert(const char *text, const char *fallback)
{
	struct SbResult result;
	sb_convert_ex(text, strlen(text), fallback, &result);
	return result;
}

static Json *full(const char *text, const char *fallback)
{
	struct SbResult result = convert(text, fallback);
	if (result.status != SB_OK) {
		size_t i;
		fprintf(stderr, "conversion status %d in %s\n", result.status, group);
		for (i = 0; i < result.notes.n; i++) fprintf(stderr, "  %s\n", result.notes.v[i]);
	}
	CHECK(result.status == SB_OK && result.config != NULL);
	return result.config;
}

static struct SbOutbounds outbounds(const char *text, const char *fallback)
{
	struct SbOutbounds result;
	sb_convert_outbounds_ex(text, strlen(text), fallback, &result);
	return result;
}

static Json *single(const char *text, const char *fallback)
{
	struct SbOutbounds result = outbounds(text, fallback);
	size_t i;
	if (result.status != SB_OK || result.outbounds.n != 1) {
		fprintf(stderr, "outbounds status %d, count %zu in %s\n", result.status, result.outbounds.n, group);
		for (i = 0; i < result.notes.n; i++) fprintf(stderr, "  %s\n", result.notes.v[i]);
	}
	CHECK(result.status == SB_OK && result.outbounds.n == 1);
	return result.outbounds.n ? result.outbounds.v[0] : NULL;
}

static Json *by_tag(const Json *config, const char *tag)
{
	Json *array = xj_arr(config, "outbounds");
	size_t i;
	for (i = 0; array && i < array->len; i++) {
		Json *item = j_arr_obj(array, i);
		if (item && !strcmp(j_opt_str(item, "tag", ""), tag)) return item;
	}
	return NULL;
}

static int rule_action_exists(const Json *config, const char *action)
{
	Json *rules = xj_arr(xj_obj(config, "route"), "rules");
	size_t i;
	for (i = 0; rules && i < rules->len; i++)
		if (!strcmp(j_opt_str(rules->v[i], "action", ""), action)) return 1;
	return 0;
}

static const char *vless_reality =
	"{\"remarks\":\"My Server\",\"outbounds\":[{\"tag\":\"proxy\",\"protocol\":\"vless\","
	"\"settings\":{\"vnext\":[{\"address\":\"example.com\",\"port\":443,"
	"\"users\":[{\"id\":\"11111111-2222-3333-4444-555555555555\","
	"\"flow\":\"xtls-rprx-vision\",\"encryption\":\"none\"}]}]},"
	"\"streamSettings\":{\"network\":\"tcp\",\"security\":\"reality\","
	"\"realitySettings\":{\"serverName\":\"www.microsoft.com\","
	"\"publicKey\":\"HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw\","
	"\"shortId\":\"abcd\",\"fingerprint\":\"chrome\"}}}]}";

static const char *vless_ws =
	"{\"remarks\":\"WS Node\",\"outbounds\":[{\"tag\":\"p\",\"protocol\":\"vless\","
	"\"settings\":{\"vnext\":[{\"address\":\"1.2.3.4\",\"port\":8443,"
	"\"users\":[{\"id\":\"uuid-here\",\"encryption\":\"none\"}]}]},"
	"\"streamSettings\":{\"network\":\"ws\",\"security\":\"tls\","
	"\"wsSettings\":{\"path\":\"/path\",\"headers\":{\"Host\":\"cdn.example.com\"}},"
	"\"tlsSettings\":{\"serverName\":\"cdn.example.com\",\"alpn\":[\"h2\",\"http/1.1\"],"
	"\"fingerprint\":\"chrome\"}}}]}";

static const char *proxy =
	"{\"tag\":\"p\",\"protocol\":\"vless\",\"settings\":{\"vnext\":[{"
	"\"address\":\"a.com\",\"port\":443,\"users\":[{\"id\":\"u\",\"encryption\":\"none\"}]}]},"
	"\"streamSettings\":{\"network\":\"tcp\",\"security\":\"tls\"}}";

static void test_classification(void)
{
	struct SbResult r;
	struct SbOutbounds o;
	GROUP("classification");
	r = convert("", ""); CHECK(r.status == SB_NOT_XRAY);
	r = convert("   ", ""); CHECK(r.status == SB_NOT_XRAY);
	r = convert("not json at all", ""); CHECK(r.status == SB_NOT_XRAY);
	r = convert("[{}]", ""); CHECK(r.status == SB_NOT_XRAY);
	r = convert("{\"a\":1}", ""); CHECK(r.status == SB_NOT_XRAY);
	r = convert("{\"outbounds\":[]}", ""); CHECK(r.status == SB_NOT_XRAY);
	r = convert("{\"outbounds\":[{\"tag\":\"x\"}]}", ""); CHECK(r.status == SB_NOT_XRAY);
	r = convert("{\"route\":{},\"outbounds\":[{\"type\":\"vless\",\"tag\":\"t\"}]}", "");
	CHECK(r.status == SB_NOT_XRAY);
	sb_convert_outbounds_ex("{\"route\":{},\"outbounds\":[{\"type\":\"vless\",\"tag\":\"t\"}]}", 54, "", &o);
	CHECK(o.status == SB_NOT_XRAY);
}

static void test_unsupported(void)
{
	struct SbResult r;
	GROUP("unsupported");
	r = convert("{\"outbounds\":[{\"tag\":\"x\",\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"a.com\",\"port\":443,\"users\":[{\"id\":\"u\",\"flow\":\"xtls-rprx-direct\",\"encryption\":\"none\"}]}]},\"streamSettings\":{\"network\":\"tcp\"}}]}", "");
	CHECK(r.status == SB_UNSUPPORTED && notes_have(&r.notes, "flow"));
	r = convert("{\"outbounds\":[{\"tag\":\"x\",\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"a\",\"port\":1,\"users\":[{\"id\":\"u\",\"encryption\":\"none\"}]}]},\"streamSettings\":{\"network\":\"kcp\"}}]}", "");
	CHECK(r.status == SB_UNSUPPORTED && notes_have(&r.notes, "transport"));
	r = convert("{\"outbounds\":[{\"tag\":\"x\",\"protocol\":\"shadowsocks\",\"settings\":{\"servers\":[{\"address\":\"s\",\"port\":1,\"method\":\"nope\",\"password\":\"p\"}]}}]}", "");
	CHECK(r.status == SB_UNSUPPORTED && notes_have(&r.notes, "method"));
}

static void test_vless_reality(void)
{
	Json *o, *tls, *reality, *utls;
	GROUP("VLESS REALITY");
	o = single(vless_reality, ""); if (!o) return;
	STREQ("vless", j_opt_str(o, "type", ""));
	STREQ("example.com", j_opt_str(o, "server", ""));
	CHECK(j_opt_int(o, "server_port", 0) == 443);
	STREQ("11111111-2222-3333-4444-555555555555", j_opt_str(o, "uuid", ""));
	STREQ("xtls-rprx-vision", j_opt_str(o, "flow", ""));
	STREQ("My Server", j_opt_str(o, "tag", ""));
	tls = xj_obj(o, "tls"); CHECK(tls && j_opt_bool(tls, "enabled", 0));
	STREQ("www.microsoft.com", j_opt_str(tls, "server_name", ""));
	reality = xj_obj(tls, "reality"); CHECK(reality && j_opt_bool(reality, "enabled", 0));
	STREQ("HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw", j_opt_str(reality, "public_key", ""));
	STREQ("abcd", j_opt_str(reality, "short_id", ""));
	utls = xj_obj(tls, "utls"); CHECK(utls && j_opt_bool(utls, "enabled", 0));
	STREQ("chrome", j_opt_str(utls, "fingerprint", ""));
}

static void test_vless_ws(void)
{
	Json *o, *transport, *tls, *alpn;
	GROUP("VLESS WebSocket");
	o = single(vless_ws, ""); if (!o) return;
	STREQ("uuid-here", j_opt_str(o, "uuid", ""));
	CHECK(!j_has(o, "flow"));
	transport = xj_obj(o, "transport");
	STREQ("ws", j_opt_str(transport, "type", ""));
	STREQ("/path", j_opt_str(transport, "path", ""));
	STREQ("cdn.example.com", j_opt_str(xj_obj(transport, "headers"), "Host", ""));
	tls = xj_obj(o, "tls"); alpn = xj_arr(tls, "alpn");
	CHECK(alpn && alpn->len == 2);
	STREQ("h2", j_arr_str(alpn, 0)); STREQ("http/1.1", j_arr_str(alpn, 1));
	CHECK(xj_obj(tls, "utls") != NULL);
}

static void test_vmess_trojan_ss(void)
{
	Json *o;
	GROUP("VMess Trojan Shadowsocks");
	o = single("{\"remarks\":\"V\",\"outbounds\":[{\"tag\":\"v\",\"protocol\":\"vmess\",\"settings\":{\"vnext\":[{\"address\":\"v.com\",\"port\":80,\"users\":[{\"id\":\"uid\",\"security\":\"auto\",\"alterId\":0}]}]},\"streamSettings\":{\"network\":\"tcp\"}}]}", "");
	STREQ("vmess", j_opt_str(o, "type", "")); STREQ("uid", j_opt_str(o, "uuid", ""));
	STREQ("auto", j_opt_str(o, "security", "")); CHECK(j_opt_int(o, "alter_id", -1) == 0);
	o = single("{\"remarks\":\"T\",\"outbounds\":[{\"tag\":\"t\",\"protocol\":\"trojan\",\"settings\":{\"servers\":[{\"address\":\"b.com\",\"port\":443,\"password\":\"pw\"}]},\"streamSettings\":{\"network\":\"grpc\",\"security\":\"tls\",\"grpcSettings\":{\"serviceName\":\"svc\"}}}]}", "");
	STREQ("trojan", j_opt_str(o, "type", "")); STREQ("pw", j_opt_str(o, "password", ""));
	STREQ("grpc", j_opt_str(xj_obj(o, "transport"), "type", ""));
	STREQ("svc", j_opt_str(xj_obj(o, "transport"), "service_name", ""));
	o = single("{\"remarks\":\"SS\",\"outbounds\":[{\"tag\":\"ss\",\"protocol\":\"shadowsocks\",\"settings\":{\"servers\":[{\"address\":\"9.9.9.9\",\"port\":8388,\"method\":\"chacha20-poly1305\",\"password\":\"pw\"}]}}]}", "");
	STREQ("9.9.9.9", j_opt_str(o, "server", "")); CHECK(j_opt_int(o, "server_port", 0) == 8388);
	STREQ("chacha20-ietf-poly1305", j_opt_str(o, "method", ""));
}

static void test_vmess_auto_tls(void)
{
	static const char *users[] = {
		"{\"id\":\"uid\",\"security\":\"auto\"}", "{\"id\":\"uid\"}",
		"{\"id\":\"uid\",\"security\":\"zero\"}"
	};
	size_t i;
	GROUP("VMess auto under TLS");
	for (i = 0; i < 3; i++) {
		char body[700];
		struct SbResult r;
		snprintf(body, sizeof body, "{\"remarks\":\"V\",\"outbounds\":[{\"tag\":\"v\",\"protocol\":\"vmess\",\"settings\":{\"vnext\":[{\"address\":\"v.com\",\"port\":443,\"users\":[%s]}]},\"streamSettings\":{\"network\":\"ws\",\"security\":\"tls\"}}]}", users[i]);
		STREQ("aes-128-gcm", j_opt_str(single(body, ""), "security", ""));
		r = convert(body, ""); CHECK(notes_have(&r.notes, "auto is zero under TLS"));
	}
}

static void test_other_protocols(void)
{
	Json *o, *peer;
	GROUP("WireGuard SOCKS HTTP transports");
	o = single("{\"remarks\":\"W\",\"outbounds\":[{\"tag\":\"w\",\"protocol\":\"wireguard\",\"settings\":{\"secretKey\":\"cKX1G0yg4Uyq6M6l7xX6h4L3s8m3Jo2eZk1v7d9n2ZA=\",\"address\":[\"10.0.0.2/32\"],\"peers\":[{\"endpoint\":\"w.com:51820\",\"publicKey\":\"HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=\"}],\"mtu\":1420}}]}", "");
	STREQ("wireguard", j_opt_str(o, "type", ""));
	STREQ("cKX1G0yg4Uyq6M6l7xX6h4L3s8m3Jo2eZk1v7d9n2ZA=", j_opt_str(o, "private_key", ""));
	CHECK(j_opt_int(o, "mtu", 0) == 1420);
	peer = j_arr_obj(xj_arr(o, "peers"), 0);
	STREQ("w.com", j_opt_str(peer, "address", "")); CHECK(j_opt_int(peer, "port", 0) == 51820);
	o = single("{\"remarks\":\"S\",\"outbounds\":[{\"tag\":\"s\",\"protocol\":\"socks\",\"settings\":{\"servers\":[{\"address\":\"s.com\",\"port\":1080,\"users\":[{\"user\":\"u\",\"pass\":\"p\"}]}]}}]}", "");
	STREQ("u", j_opt_str(o, "username", "")); STREQ("p", j_opt_str(o, "password", ""));
	o = single("{\"remarks\":\"H\",\"outbounds\":[{\"tag\":\"h\",\"protocol\":\"vmess\",\"settings\":{\"vnext\":[{\"address\":\"h.com\",\"port\":80,\"users\":[{\"id\":\"uid\"}]}]},\"streamSettings\":{\"network\":\"tcp\",\"tcpSettings\":{\"header\":{\"type\":\"http\",\"request\":{\"path\":[\"/p\"],\"headers\":{\"Host\":[\"h.example\"]}}}}}}]}", "");
	STREQ("http", j_opt_str(xj_obj(o, "transport"), "type", ""));
	STREQ("/p", j_opt_str(xj_obj(o, "transport"), "path", ""));
	STREQ("h.example", j_arr_str(xj_arr(xj_obj(o, "transport"), "host"), 0));
	o = single("{\"remarks\":\"U\",\"outbounds\":[{\"tag\":\"u\",\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"u.com\",\"port\":443,\"users\":[{\"id\":\"u\",\"encryption\":\"none\"}]}]},\"streamSettings\":{\"network\":\"httpupgrade\",\"security\":\"tls\",\"httpupgradeSettings\":{\"path\":\"/up\",\"host\":\"up.example\"}}}]}", "");
	STREQ("httpupgrade", j_opt_str(xj_obj(o, "transport"), "type", ""));
	STREQ("/up", j_opt_str(xj_obj(o, "transport"), "path", ""));
	STREQ("up.example", j_opt_str(xj_obj(o, "transport"), "host", ""));
	o = single("{\"remarks\":\"Plain\",\"outbounds\":[{\"tag\":\"p\",\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"a.com\",\"port\":443,\"users\":[{\"id\":\"u\",\"encryption\":\"none\"}]}]},\"streamSettings\":{\"network\":\"tcp\",\"security\":\"tls\"}}]}", "");
	CHECK(!j_has(o, "transport"));
}

static void test_names_and_document(void)
{
	struct SbOutbounds list;
	Json *cfg, *dns;
	GROUP("names and document");
	list = outbounds("{\"remarks\":\"Multi\",\"outbounds\":[{\"tag\":\"a\",\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"a.com\",\"port\":443,\"users\":[{\"id\":\"u1\",\"encryption\":\"none\"}]}]},\"streamSettings\":{\"network\":\"tcp\",\"security\":\"tls\"}},{\"tag\":\"b\",\"protocol\":\"trojan\",\"settings\":{\"servers\":[{\"address\":\"b.com\",\"port\":443,\"password\":\"pw\"}]},\"streamSettings\":{\"network\":\"grpc\",\"security\":\"tls\",\"grpcSettings\":{\"serviceName\":\"svc\"}}},{\"tag\":\"direct\",\"protocol\":\"freedom\"}]}", "");
	CHECK(list.status == SB_OK && list.outbounds.n == 2);
	if (list.outbounds.n == 2) {
		STREQ("Multi #a", j_opt_str(list.outbounds.v[0], "tag", ""));
		STREQ("Multi #b", j_opt_str(list.outbounds.v[1], "tag", ""));
	}
	STREQ("FromArg", j_opt_str(single("{\"outbounds\":[{\"tag\":\"t\",\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"f.com\",\"port\":443,\"users\":[{\"id\":\"u\",\"encryption\":\"none\"}]}]},\"streamSettings\":{\"network\":\"tcp\",\"security\":\"tls\"}}]}", "FromArg"), "tag", ""));
	cfg = full(vless_reality, "");
	STREQ("My Server", j_opt_str(xj_obj(cfg, "route"), "final", ""));
	CHECK(j_opt_bool(xj_obj(cfg, "route"), "auto_detect_interface", 0));
	CHECK(by_tag(cfg, "direct") != NULL && by_tag(cfg, "My Server") != NULL);
	dns = xj_obj(cfg, "dns"); STREQ("local", j_opt_str(dns, "final", ""));
	STREQ("local", j_opt_str(j_arr_obj(xj_arr(dns, "servers"), 0), "tag", ""));
	CHECK(xj_arr(cfg, "inbounds") && xj_arr(cfg, "inbounds")->len == 0);
}

static void test_merge(void)
{
	Json *a, *b, *configs[2], *merged, *selector, *autotest, *members;
	GROUP("merge");
	CHECK(sb_merge_unified(NULL, 0) == NULL);
	a = full("{\"remarks\":\"Alpha\",\"outbounds\":[{\"tag\":\"a\",\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"a.com\",\"port\":443,\"users\":[{\"id\":\"u\",\"encryption\":\"none\"}]}]},\"streamSettings\":{\"network\":\"tcp\",\"security\":\"tls\"}}]}", "");
	b = full("{\"remarks\":\"Beta\",\"outbounds\":[{\"tag\":\"b\",\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"b.com\",\"port\":443,\"users\":[{\"id\":\"u\",\"encryption\":\"none\"}]}]},\"streamSettings\":{\"network\":\"tcp\",\"security\":\"tls\"}}]}", "");
	configs[0] = a; configs[1] = b; merged = sb_merge_unified(configs, 2);
	CHECK(merged != NULL); if (!merged) return;
	selector = by_tag(merged, "proxy"); autotest = by_tag(merged, "auto");
	STREQ("selector", j_opt_str(selector, "type", "")); STREQ("auto", j_opt_str(selector, "default", ""));
	members = xj_arr(selector, "outbounds"); CHECK(members && members->len == 4);
	STREQ("auto", j_arr_str(members, 0)); STREQ("Alpha", j_arr_str(members, 1));
	STREQ("Beta", j_arr_str(members, 2)); STREQ("direct", j_arr_str(members, 3));
	STREQ("urltest", j_opt_str(autotest, "type", ""));
	members = xj_arr(autotest, "outbounds"); CHECK(members && members->len == 2);
	STREQ("Alpha", j_arr_str(members, 0)); STREQ("Beta", j_arr_str(members, 1));
	STREQ("proxy", j_opt_str(xj_obj(merged, "route"), "final", ""));
	CHECK(by_tag(merged, "Alpha") && by_tag(merged, "Beta"));
	STREQ("mixed", j_opt_str(j_arr_obj(xj_arr(merged, "inbounds"), 0), "type", ""));
	CHECK(j_opt_int(j_arr_obj(xj_arr(merged, "inbounds"), 0), "listen_port", 0) > 0);
	STREQ("xtls-rprx-vision", sb_normalize_flow("xtls-rprx-vision-udp443"));
	STREQ("xtls-rprx-vision", sb_normalize_flow("xtls-rprx-vision"));
	STREQ("", sb_normalize_flow(""));
}

static Json *quic_single(const char *settings, const char *protocol, const char *extra)
{
	char body[5000];
	snprintf(body, sizeof body, "{\"remarks\":\"Q\",\"outbounds\":[{\"protocol\":\"%s\",\"tag\":\"n\",\"settings\":%s%s%s,\"streamSettings\":{\"security\":\"tls\",\"tlsSettings\":{\"serverName\":\"a.example.com\"}}}]}", protocol, settings, extra ? "," : "", extra ? extra : "");
	return single(body, "N");
}

static void test_hysteria2(void)
{
	Json *o;
	struct SbOutbounds r;
	GROUP("Hysteria2");
	o = quic_single("{\"servers\":[{\"address\":\"a.example.com\",\"port\":443,\"password\":\"pw\"}]}", "hysteria2", NULL);
	STREQ("hysteria2", j_opt_str(o, "type", "")); STREQ("pw", j_opt_str(o, "password", ""));
	CHECK(j_opt_bool(xj_obj(o, "tls"), "enabled", 0));
	STREQ("a.example.com", j_opt_str(xj_obj(o, "tls"), "server_name", ""));
	o = quic_single("{\"servers\":[{\"address\":\"a.example.com\",\"port\":443,\"password\":\"pw\",\"up\":\"100 Mbps\",\"down\":\"200 Mbps\"}]}", "hysteria2", NULL);
	CHECK(j_opt_int(o, "up_mbps", 0) == 100 && j_opt_int(o, "down_mbps", 0) == 200);
	o = quic_single("{\"servers\":[{\"address\":\"a.example.com\",\"port\":443,\"password\":\"pw\",\"upMbps\":100,\"downMbps\":200}]}", "hysteria2", NULL);
	CHECK(j_opt_int(o, "up_mbps", 0) == 100 && j_opt_int(o, "down_mbps", 0) == 200);
	o = quic_single("{\"servers\":[{\"address\":\"a.example.com\",\"port\":443,\"password\":\"pw\",\"up_mbps\":100,\"down_mbps\":200}]}", "hysteria2", NULL);
	CHECK(j_opt_int(o, "up_mbps", 0) == 100 && j_opt_int(o, "down_mbps", 0) == 200);
	o = quic_single("{\"servers\":[{\"address\":\"a.example.com\",\"port\":443,\"password\":\"pw\"}],\"obfs\":\"salamander\",\"obfsPassword\":\"secret\"}", "hysteria2", NULL);
	STREQ("salamander", j_opt_str(xj_obj(o, "obfs"), "type", ""));
	STREQ("secret", j_opt_str(xj_obj(o, "obfs"), "password", ""));
	o = quic_single("{\"servers\":[{\"address\":\"a.example.com\",\"port\":443,\"password\":\"pw\"}],\"obfs\":{\"type\":\"salamander\",\"salamander\":{\"password\":\"secret\"}}}", "hysteria2", NULL);
	STREQ("secret", j_opt_str(xj_obj(o, "obfs"), "password", ""));
	r = outbounds("{\"remarks\":\"Q\",\"outbounds\":[{\"protocol\":\"hysteria2\",\"tag\":\"n\",\"settings\":{\"servers\":[{\"address\":\"a.example.com\",\"port\":443,\"password\":\"pw\"}],\"obfs\":\"gecko\",\"obfsPassword\":\"s\"},\"streamSettings\":{\"security\":\"tls\",\"tlsSettings\":{\"serverName\":\"a.example.com\"}}}]}", "N");
	CHECK(r.status == SB_UNSUPPORTED && notes_have(&r.notes, "1.14"));
	o = quic_single("{\"servers\":[{\"address\":\"a.example.com\",\"port\":443,\"ports\":\"443-8443,9000\",\"password\":\"pw\"}]}", "hysteria2", "\"hopInterval\":\"30s\"");
	STREQ("443:8443", j_arr_str(xj_arr(o, "server_ports"), 0));
	STREQ("9000:9000", j_arr_str(xj_arr(o, "server_ports"), 1));
	STREQ("30s", j_opt_str(o, "hop_interval", ""));
	o = quic_single("{\"servers\":[{\"address\":\"a.example.com\",\"port\":443,\"password\":\"pw\",\"up\":\"640 KBps\",\"down\":\"640 KBps\"}]}", "hysteria2", NULL);
	CHECK(j_opt_int(o, "up_mbps", 0) == 1);
}

static void test_hysteria1_tuic(void)
{
	Json *o;
	struct SbResult r;
	GROUP("Hysteria v1 and TUIC");
	o = quic_single("{\"servers\":[{\"address\":\"a.example.com\",\"port\":443,\"auth\":\"pw\",\"up_mbps\":100,\"down_mbps\":200}],\"obfs\":\"xplus\"}", "hysteria", NULL);
	STREQ("hysteria", j_opt_str(o, "type", "")); STREQ("pw", j_opt_str(o, "auth_str", ""));
	STREQ("xplus", j_opt_str(o, "obfs", "")); CHECK(!j_has(o, "auth"));
	CHECK(j_opt_int(o, "up_mbps", 0) == 100 && j_opt_int(o, "down_mbps", 0) == 200);
	o = quic_single("{\"servers\":[{\"address\":\"a.example.com\",\"port\":443,\"auth_str\":\"pw\",\"up\":\"640 KBps\",\"down\":\"640 KBps\"}]}", "hysteria", NULL);
	STREQ("640 KBps", j_opt_str(o, "up", "")); STREQ("640 KBps", j_opt_str(o, "down", ""));
	o = quic_single("{\"servers\":[{\"address\":\"a.example.com\",\"port\":443,\"auth_str\":\"pw\",\"up\":\"2 Gbps\",\"down\":\"2 Gbps\"}]}", "hysteria", NULL);
	CHECK(j_opt_int(o, "up_mbps", 0) == 2000);
	r = convert("{\"remarks\":\"Q\",\"outbounds\":[{\"protocol\":\"hysteria\",\"tag\":\"n\",\"settings\":{\"servers\":[{\"address\":\"a.example.com\",\"port\":443,\"auth\":\"pw\"}]},\"streamSettings\":{\"security\":\"tls\",\"tlsSettings\":{\"serverName\":\"a.example.com\"}}}]}", "N");
	CHECK(r.status == SB_UNSUPPORTED && notes_have(&r.notes, "up and down rates"));
	o = quic_single("{\"servers\":[{\"address\":\"a.example.com\",\"port\":443,\"uuid\":\"9b4b0b7e-5a1e-4a2b-9f2f-3a3f0a1c2d3e\",\"password\":\"pw\"}],\"congestion_control\":\"bbr\",\"udp_relay_mode\":\"native\",\"reduce_rtt\":true,\"heartbeat_interval\":10000}", "tuic", NULL);
	STREQ("tuic", j_opt_str(o, "type", "")); STREQ("9b4b0b7e-5a1e-4a2b-9f2f-3a3f0a1c2d3e", j_opt_str(o, "uuid", ""));
	STREQ("bbr", j_opt_str(o, "congestion_control", "")); STREQ("native", j_opt_str(o, "udp_relay_mode", ""));
	CHECK(j_opt_bool(o, "zero_rtt_handshake", 0)); STREQ("10000ms", j_opt_str(o, "heartbeat", ""));
	o = quic_single("{\"servers\":[{\"address\":\"a.example.com\",\"port\":443,\"uuid\":\"9b4b0b7e-5a1e-4a2b-9f2f-3a3f0a1c2d3e\",\"password\":\"pw\"}],\"congestion_control\":\"bbr2\",\"udp_relay_mode\":\"weird\"}", "tuic", NULL);
	CHECK(!j_has(o, "congestion_control") && !j_has(o, "udp_relay_mode"));
	r = convert("{\"remarks\":\"Q\",\"outbounds\":[{\"protocol\":\"tuic\",\"tag\":\"n\",\"settings\":{\"servers\":[{\"address\":\"a.example.com\",\"port\":443,\"token\":\"tok\"}]},\"streamSettings\":{\"security\":\"tls\",\"tlsSettings\":{\"serverName\":\"a.example.com\"}}}]}", "N");
	CHECK(r.status == SB_UNSUPPORTED && notes_have(&r.notes, "uuid"));
}

static void test_ech(void)
{
	static const char *values[] = {
		"AEb+DQBCAAAgACD1Vz6VxpJMbBSfibk+Nb0r49aCMDGRPGxVY4AW+JT/ewAMAAEAAQABAAIAAQADAAtleGFtcGxlLmNvbQAA",
		"https://1.1.1.1/dns-query", "!!!not base64 at all!!!"
	};
	size_t i;
	GROUP("ECH");
	for (i = 0; i < 3; i++) {
		char body[1800];
		Json *o, *ech, *config;
		snprintf(body, sizeof body, "{\"remarks\":\"E\",\"outbounds\":[{\"protocol\":\"vless\",\"tag\":\"a\",\"settings\":{\"vnext\":[{\"address\":\"a.example.com\",\"port\":443,\"users\":[{\"id\":\"b831381d-6324-4d53-ad4f-8cda48b30811\",\"encryption\":\"none\"}]}]},\"streamSettings\":{\"network\":\"tcp\",\"security\":\"tls\",\"tlsSettings\":{\"serverName\":\"a.example.com\",\"echConfigList\":\"%s\"}}}]}", values[i]);
		o = single(body, ""); ech = xj_obj(xj_obj(o, "tls"), "ech");
		CHECK(ech && j_opt_bool(ech, "enabled", 0)); CHECK(!j_has(ech, "config_path"));
		config = xj_arr(ech, "config");
		if (i == 0) {
			CHECK(config && config->len >= 3);
			STREQ("-----BEGIN ECH CONFIGS-----", j_arr_str(config, 0));
			STREQ(values[0], j_arr_str(config, 1));
			STREQ("-----END ECH CONFIGS-----", j_arr_str(config, config->len - 1));
		} else CHECK(!j_has(ech, "config"));
	}
}

static Json *with_proxy(const char *prefix, const char *suffix)
{
	struct Buf body = {0, 0, 0};
	Json *result;
	bputs(&body, "{\"outbounds\":[");
	bputs(&body, proxy);
	bputs(&body, "]");
	if (prefix) { bputs(&body, ","); bputs(&body, prefix); }
	if (suffix) { bputs(&body, ","); bputs(&body, suffix); }
	bputs(&body, "}");
	result = full(body.p, "FB");
	return result;
}

static void test_inbounds_and_sniffing(void)
{
	Json *cfg, *inbound;
	struct SbResult r;
	GROUP("inbounds and sniffing");
	cfg = with_proxy("\"inbounds\":[{\"tag\":\"in\",\"port\":10808,\"protocol\":\"socks\",\"settings\":{}}]", NULL);
	CHECK(!rule_action_exists(cfg, "sniff"));
	cfg = with_proxy("\"inbounds\":[{\"tag\":\"in\",\"port\":10808,\"protocol\":\"socks\",\"settings\":{},\"sniffing\":{\"enabled\":true,\"destOverride\":[\"tls\"]}}]", NULL);
	CHECK(rule_action_exists(cfg, "sniff"));
	cfg = with_proxy(NULL, NULL); CHECK(rule_action_exists(cfg, "sniff"));
	r = convert("{\"remarks\":\"N\",\"inbounds\":[{\"tag\":\"in\",\"protocol\":\"tun\",\"settings\":{\"mtu\":9000}}],\"outbounds\":[{\"protocol\":\"vless\",\"tag\":\"proxy\",\"settings\":{\"vnext\":[{\"address\":\"a.example.com\",\"port\":443,\"users\":[{\"id\":\"u\",\"encryption\":\"none\"}]}]},\"streamSettings\":{\"network\":\"tcp\"}}]}", "FB");
	CHECK(r.status == SB_OK && xj_arr(r.config, "inbounds")->len == 0);
	CHECK(notes_have(&r.notes, "tun inbound has no form"));
	cfg = with_proxy("\"inbounds\":[{\"tag\":\"in\",\"protocol\":\"socks\",\"port\":\"10808\",\"listen\":\"127.0.0.1\"}]", NULL);
	inbound = j_arr_obj(xj_arr(cfg, "inbounds"), 0);
	CHECK(xj_opt(inbound, "listen_port") && xj_opt(inbound, "listen_port")->t == J_NUM);
	CHECK(j_opt_int(inbound, "listen_port", 0) == 10808);
	cfg = with_proxy("\"inbounds\":[{\"tag\":\"dns-in\",\"protocol\":\"dokodemo-door\",\"port\":\"10853\",\"listen\":\"127.0.0.1\",\"settings\":{\"address\":\"1.1.1.1\",\"port\":\"53\",\"network\":\"tcp,udp\"}}]", NULL);
	inbound = j_arr_obj(xj_arr(cfg, "inbounds"), 0);
	STREQ("direct", j_opt_str(inbound, "type", "")); STREQ("1.1.1.1", j_opt_str(inbound, "override_address", ""));
	CHECK(xj_opt(inbound, "override_port")->t == J_NUM && j_opt_int(inbound, "override_port", 0) == 53);
	CHECK(!j_has(inbound, "network"));
	r = convert("{\"remarks\":\"N\",\"inbounds\":[{\"tag\":\"in\",\"port\":\"10000-10100\",\"protocol\":\"socks\",\"settings\":{}}],\"outbounds\":[{\"protocol\":\"vless\",\"tag\":\"proxy\",\"settings\":{\"vnext\":[{\"address\":\"a.example.com\",\"port\":443,\"users\":[{\"id\":\"u\",\"encryption\":\"none\"}]}]},\"streamSettings\":{\"network\":\"tcp\"}}]}", "FB");
	CHECK(notes_have(&r.notes, "no single port"));
	r = convert("{\"remarks\":\"N\",\"inbounds\":[{\"tag\":\"in\",\"port\":443,\"protocol\":\"vless\",\"settings\":{\"clients\":[]}}],\"outbounds\":[{\"protocol\":\"vless\",\"tag\":\"proxy\",\"settings\":{\"vnext\":[{\"address\":\"a.example.com\",\"port\":443,\"users\":[{\"id\":\"u\",\"encryption\":\"none\"}]}]},\"streamSettings\":{\"network\":\"tcp\"}}]}", "FB");
	CHECK(notes_have(&r.notes, "listens for other clients"));
}

static void test_routing(void)
{
	Json *cfg, *rules, *rule, *sets;
	struct SbResult r;
	char *text;
	GROUP("routing");
	cfg = with_proxy("\"routing\":{\"rules\":[{\"type\":\"field\",\"port\":\"53,80,443-8443\",\"outboundTag\":\"p\"}]}", NULL);
	text = j_compact(cfg);
	CONTAINS(text, "\"port\":[53,80]"); CONTAINS(text, "\"port_range\":[\"443:8443\"]");
	cfg = full("{\"outbounds\":[{\"tag\":\"p\",\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"a.com\",\"port\":443,\"users\":[{\"id\":\"u\",\"encryption\":\"none\"}]}]},\"streamSettings\":{\"network\":\"tcp\"}},{\"tag\":\"direct\",\"protocol\":\"freedom\"},{\"tag\":\"block\",\"protocol\":\"blackhole\"}],\"routing\":{\"rules\":[{\"type\":\"field\",\"domain\":[\"geosite:category-ads-all\"],\"outboundTag\":\"block\"},{\"type\":\"field\",\"ip\":[\"geoip:private\"],\"outboundTag\":\"direct\"}]}}", "FB");
	sets = xj_arr(xj_obj(cfg, "route"), "rule_set"); CHECK(sets && sets->len > 0);
	text = j_compact(sets); CONTAINS(text, "geosite-category-ads-all");
	cfg = full("{\"outbounds\":[{\"tag\":\"p\",\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"a.com\",\"port\":443,\"users\":[{\"id\":\"u\",\"encryption\":\"none\"}]}]},\"streamSettings\":{\"network\":\"tcp\"}},{\"tag\":\"direct\",\"protocol\":\"freedom\"}],\"routing\":{\"rules\":[{\"type\":\"field\",\"ip\":[\"10.0.0.0/8\"],\"outboundTag\":\"direct\"}]}}", "FB");
	CONTAINS(j_compact(cfg), "\"ip_cidr\":[\"10.0.0.0/8\"]");
	cfg = full("{\"outbounds\":[{\"tag\":\"p\",\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"a.com\",\"port\":443,\"users\":[{\"id\":\"u\",\"encryption\":\"none\"}]}]},\"streamSettings\":{\"network\":\"tcp\"}},{\"tag\":\"direct\",\"protocol\":\"freedom\"}],\"routing\":{\"rules\":[{\"type\":\"field\",\"source\":[\"geoip:cn\"],\"outboundTag\":\"direct\"}]}}", "FB");
	rules = xj_arr(xj_obj(cfg, "route"), "rules"); rule = rules->v[rules->len - 1];
	STREQ("[\"geoip-cn\"]", j_compact(xj_arr(rule, "rule_set")));
	CHECK(j_opt_bool(rule, "rule_set_ip_cidr_match_source", 0));
	cfg = full("{\"outbounds\":[{\"tag\":\"p\",\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"a.com\",\"port\":443,\"users\":[{\"id\":\"u\",\"encryption\":\"none\"}]}]},\"streamSettings\":{\"network\":\"tcp\"}},{\"tag\":\"direct\",\"protocol\":\"freedom\"}],\"routing\":{\"rules\":[{\"type\":\"field\",\"source\":[\"geoip:!ru\"],\"outboundTag\":\"direct\"}]}}", "FB");
	rules = xj_arr(xj_obj(cfg, "route"), "rules"); rule = rules->v[rules->len - 1];
	STREQ("[\"geoip-ru\"]", j_compact(xj_arr(rule, "rule_set")));
	CHECK(j_opt_bool(rule, "rule_set_ip_cidr_match_source", 0) && j_opt_bool(rule, "invert", 0));
	cfg = full("{\"outbounds\":[{\"tag\":\"p\",\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"a.com\",\"port\":443,\"users\":[{\"id\":\"u\",\"encryption\":\"none\"}]}]},\"streamSettings\":{\"network\":\"tcp\"}},{\"tag\":\"direct\",\"protocol\":\"freedom\"}],\"routing\":{\"rules\":[{\"type\":\"field\",\"ip\":[\"geoip:!private\"],\"outboundTag\":\"direct\"}]}}", "FB");
	rules = xj_arr(xj_obj(cfg, "route"), "rules"); rule = rules->v[rules->len - 1]; text = j_compact(rule);
	STREQ("logical", j_opt_str(rule, "type", "")); STREQ("and", j_opt_str(rule, "mode", ""));
	CONTAINS(text, "0.0.0.0/0"); CONTAINS(text, "\"ip_is_private\":true"); NOT_CONTAINS(text, "rule_set");
	cfg = full("{\"outbounds\":[{\"tag\":\"p\",\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"a.com\",\"port\":443,\"users\":[{\"id\":\"u\",\"encryption\":\"none\"}]}]},\"streamSettings\":{\"network\":\"tcp\"}},{\"tag\":\"direct\",\"protocol\":\"freedom\"}],\"routing\":{\"rules\":[{\"type\":\"field\",\"source\":[\"10.0.0.0/8\",\"geoip:cn\"],\"ip\":[\"geoip:us\"],\"outboundTag\":\"direct\"}]}}", "FB");
	rules = xj_arr(xj_obj(cfg, "route"), "rules"); rule = rules->v[rules->len - 1]; text = j_compact(rule);
	CONTAINS(text, "\"source_ip_cidr\":[\"10.0.0.0/8\"]"); CONTAINS(text, "\"geoip-us\"");
	CONTAINS(text, "rule_set_ip_cidr_match_source");
	r = convert("{\"outbounds\":[{\"tag\":\"p\",\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"a.com\",\"port\":443,\"users\":[{\"id\":\"u\",\"encryption\":\"none\"}]}]},\"streamSettings\":{\"network\":\"tcp\"}},{\"protocol\":\"freedom\",\"tag\":\"direct\"}],\"routing\":{\"rules\":[{\"type\":\"field\",\"domain\":[\"domain:a.example\"],\"outboundTag\":\"direct\"},{\"type\":\"field\",\"domain\":[\"domain:b.example\"],\"outboundTag\":\"nowhere\"}]}}", "FB");
	CHECK(notes_have(&r.notes, "routing.rules[1] points at \"nowhere\""));
}

static void test_query_strategy(void)
{
	static const struct { const char *raw, *expected; } cases[] = {
		{"UseIPv4", "ipv4_only"}, {"useipv4", "ipv4_only"}, {"use_ip_v4", "ipv4_only"},
		{"USE-IP4", "ipv4_only"}, {"useip4", "ipv4_only"}, {"UseIPv6", "ipv6_only"},
		{"useip6", "ipv6_only"}, {"use-ipv6", "ipv6_only"}, {"UseIP", "prefer_ipv4"},
		{"UseIPv4v6", "prefer_ipv4"}, {"nonsense", "prefer_ipv4"}, {"", ""}
	};
	size_t i;
	GROUP("queryStrategy");
	for (i = 0; i < sizeof cases / sizeof cases[0]; i++) {
		char body[1000];
		Json *cfg;
		snprintf(body, sizeof body, "{\"remarks\":\"N\",\"dns\":{\"servers\":[\"8.8.8.8\"],\"queryStrategy\":\"%s\"},\"outbounds\":[%s]}", cases[i].raw, proxy);
		cfg = full(body, "FB");
		STREQ(cases[i].expected, j_opt_str(xj_obj(xj_obj(cfg, "route"), "default_domain_resolver"), "strategy", ""));
	}
}

static Json *dns_server(const Json *cfg, const char *address)
{
	Json *servers = xj_arr(xj_obj(cfg, "dns"), "servers");
	size_t i;
	for (i = 0; servers && i < servers->len; i++) {
		Json *server = j_arr_obj(servers, i);
		if (server && !strcmp(j_opt_str(server, "server", ""), address)) return server;
	}
	return NULL;
}

static void test_dns_basics(void)
{
	Json *cfg, *server, *servers, *dns;
	struct SbResult r;
	GROUP("DNS basics");
	cfg = with_proxy("\"dns\":{\"servers\":[{\"address\":\"8.8.8.8\",\"port\":\"5353\"}]}", NULL);
	server = dns_server(cfg, "8.8.8.8");
	CHECK(xj_opt(server, "server_port")->t == J_NUM && j_opt_int(server, "server_port", 0) == 5353);
	cfg = with_proxy("\"dns\":{\"servers\":[\"https://1.1.1.1/dns-query\"]}", NULL);
	STREQ("https", j_opt_str(dns_server(cfg, "1.1.1.1"), "type", ""));
	cfg = with_proxy("\"dns\":{\"servers\":[\"h3://1.1.1.1/dns-query\"]}", NULL);
	STREQ("h3", j_opt_str(dns_server(cfg, "1.1.1.1"), "type", ""));
	NOT_CONTAINS(j_compact(cfg), "\"http3\"");
	cfg = with_proxy("\"dns\":{\"servers\":[{\"address\":\"1.1.1.1\",\"queryStrategy\":\"UseIPv4\"}]}", NULL);
	server = dns_server(cfg, "1.1.1.1"); CHECK(!j_has(server, "domain_strategy") && !j_has(server, "strategy"));
	cfg = with_proxy("\"fakedns\":[{\"ipPool\":\"198.18.0.0/15\",\"poolSize\":65535}],\"dns\":{\"servers\":[\"fakedns\",\"8.8.8.8\"]}", NULL);
	servers = xj_arr(xj_obj(cfg, "dns"), "servers"); CHECK(servers != NULL);
	CONTAINS(j_compact(servers), "\"type\":\"fakeip\"");
	cfg = with_proxy("\"log\":{\"loglevel\":\"debug\"}", NULL);
	STREQ("debug", j_opt_str(xj_obj(cfg, "log"), "level", ""));
	cfg = with_proxy("\"log\":{\"loglevel\":\"chatty\"}", NULL);
	STREQ("warn", j_opt_str(xj_obj(cfg, "log"), "level", ""));
	cfg = with_proxy("\"dns\":{\"servers\":[\"tcp+local://9.9.9.9\",{\"address\":\"https+local://dns.google/dns-query\",\"domains\":[\"geosite:google\"]},\"1.1.1.1\"]}", NULL);
	CHECK(!j_has(dns_server(cfg, "9.9.9.9"), "detour"));
	CHECK(!j_has(dns_server(cfg, "dns.google"), "detour"));
	STREQ("FB", j_opt_str(dns_server(cfg, "1.1.1.1"), "detour", ""));
	r = convert("{\"dns\":{\"servers\":[\"1.1.1.1\",\"8.8.8.8\",\"9.9.9.9\"]},\"outbounds\":[{\"protocol\":\"vless\",\"tag\":\"proxy\",\"settings\":{\"vnext\":[{\"address\":\"a.example.com\",\"port\":443,\"users\":[{\"id\":\"u\",\"encryption\":\"none\"}]}]},\"streamSettings\":{\"network\":\"tcp\"}}]}", "FB");
	CHECK(notes_have(&r.notes, "2 servers") && notes_have(&r.notes, "never reached"));
	r = convert("{\"dns\":{\"servers\":[{\"address\":\"1.1.1.1\",\"domains\":[\"domain:scoped.example\"]},{\"address\":\"8.8.8.8\"}]},\"outbounds\":[{\"protocol\":\"vless\",\"tag\":\"proxy\",\"settings\":{\"vnext\":[{\"address\":\"a.example.com\",\"port\":443,\"users\":[{\"id\":\"u\",\"encryption\":\"none\"}]}]},\"streamSettings\":{\"network\":\"tcp\"}}]}", "FB");
	CHECK(!notes_have(&r.notes, "never reached"));
	dns = xj_obj(r.config, "dns"); STREQ("8.8.8.8", j_opt_str(dns_server(r.config, "8.8.8.8"), "server", ""));
	server = NULL; servers = xj_arr(dns, "servers");
	{ size_t i; for (i = 0; servers && i < servers->len; i++) if (!strcmp(j_opt_str(servers->v[i], "tag", ""), j_opt_str(dns, "final", ""))) server = servers->v[i]; }
	STREQ("8.8.8.8", j_opt_str(server, "server", ""));
}

static void test_dns_special(void)
{
	Json *cfg, *servers, *server = NULL, *rules;
	size_t i;
	GROUP("DNS special cases");
	cfg = with_proxy("\"dns\":{\"servers\":[\"fakedns\"]}", NULL);
	servers = xj_arr(xj_obj(cfg, "dns"), "servers");
	for (i = 0; servers && i < servers->len; i++) if (!strcmp(j_opt_str(servers->v[i], "tag", ""), j_opt_str(xj_obj(cfg, "dns"), "final", ""))) server = servers->v[i];
	STREQ("local", j_opt_str(server, "type", ""));
	CONTAINS(j_compact(servers), "\"type\":\"fakeip\"");
	cfg = with_proxy("\"dns\":{\"servers\":[\"fakedns\",\"1.1.1.1\",{\"address\":\"fakedns\",\"domains\":[\"full:b.example.com\"]}]}", NULL);
	servers = xj_arr(xj_obj(cfg, "dns"), "servers");
	{ int count = 0; for (i = 0; servers && i < servers->len; i++) if (!strcmp(j_opt_str(servers->v[i], "type", ""), "fakeip")) count++; CHECK(count == 1); }
	rules = xj_arr(xj_obj(cfg, "dns"), "rules"); CONTAINS(j_compact(rules), "b.example.com");
	cfg = with_proxy("\"dns\":{\"servers\":[{\"address\":\"1.1.1.1\",\"domains\":[\"domain:a.example\"],\"skipFallback\":true},{\"address\":\"8.8.8.8\",\"domains\":[\"domain:b.example\"]}]}", NULL);
	server = NULL; servers = xj_arr(xj_obj(cfg, "dns"), "servers");
	for (i = 0; servers && i < servers->len; i++) if (!strcmp(j_opt_str(servers->v[i], "tag", ""), j_opt_str(xj_obj(cfg, "dns"), "final", ""))) server = servers->v[i];
	STREQ("8.8.8.8", j_opt_str(server, "server", ""));
	cfg = with_proxy("\"dns\":{\"servers\":[\"localhost\",\"localhost\",\"8.8.8.8\"]}", NULL);
	servers = xj_arr(xj_obj(cfg, "dns"), "servers");
	CHECK(servers && servers->len == 3);
	if (servers && servers->len == 3) {
		CHECK(strcmp(j_opt_str(servers->v[0], "tag", ""), j_opt_str(servers->v[1], "tag", "")));
		CHECK(strcmp(j_opt_str(servers->v[1], "tag", ""), j_opt_str(servers->v[2], "tag", "")));
	}
}

static int before(const char *text, const char *first, const char *second)
{
	const char *a = strstr(text, first), *b = strstr(text, second);
	return a && b && a < b;
}

static void test_resolve_and_logical_rules(void)
{
	Json *cfg, *rules, *rule;
	char *text;
	GROUP("resolve and logical rules");
	cfg = full("{\"routing\":{\"domainStrategy\":\"IPIfNonMatch\",\"rules\":[{\"type\":\"field\",\"ip\":[\"127.0.0.0/8\"],\"outboundTag\":\"direct\"}]},\"outbounds\":[{\"protocol\":\"vless\",\"tag\":\"proxy\",\"settings\":{\"vnext\":[{\"address\":\"a.example.com\",\"port\":443,\"users\":[{\"id\":\"u\",\"encryption\":\"none\"}]}]},\"streamSettings\":{\"network\":\"tcp\"}},{\"protocol\":\"freedom\",\"tag\":\"direct\"}]}", "FB");
	text = j_compact(xj_arr(xj_obj(cfg, "route"), "rules")); CHECK(before(text, "\"action\":\"resolve\"", "\"ip_cidr\""));
	cfg = full("{\"routing\":{\"domainStrategy\":\"IPIfNonMatch\",\"rules\":[{\"type\":\"field\",\"domain\":[\"full:a.example.org\"],\"outboundTag\":\"proxy\"},{\"type\":\"field\",\"ip\":[\"127.0.0.0/8\"],\"outboundTag\":\"direct\"}]},\"outbounds\":[{\"protocol\":\"vless\",\"tag\":\"proxy\",\"settings\":{\"vnext\":[{\"address\":\"a.example.com\",\"port\":443,\"users\":[{\"id\":\"u\",\"encryption\":\"none\"}]}]},\"streamSettings\":{\"network\":\"tcp\"}},{\"protocol\":\"freedom\",\"tag\":\"direct\"}]}", "FB");
	text = j_compact(xj_arr(xj_obj(cfg, "route"), "rules"));
	CHECK(before(text, "a.example.org", "\"action\":\"resolve\"")); CHECK(before(text, "\"action\":\"resolve\"", "\"ip_cidr\""));
	cfg = full("{\"routing\":{\"domainStrategy\":\"AsIs\",\"rules\":[{\"type\":\"field\",\"ip\":[\"127.0.0.0/8\"],\"outboundTag\":\"direct\"}]},\"outbounds\":[{\"protocol\":\"vless\",\"tag\":\"proxy\",\"settings\":{\"vnext\":[{\"address\":\"a.example.com\",\"port\":443,\"users\":[{\"id\":\"u\",\"encryption\":\"none\"}]}]},\"streamSettings\":{\"network\":\"tcp\"}},{\"protocol\":\"freedom\",\"tag\":\"direct\"}]}", "FB");
	CHECK(!rule_action_exists(cfg, "resolve"));
	cfg = full("{\"routing\":{\"domainStrategy\":\"IPIfNonMatch\",\"rules\":[{\"type\":\"field\",\"domain\":[\"full:a.example.org\"],\"ip\":[\"10.0.0.0/8\"],\"outboundTag\":\"direct\"}]},\"outbounds\":[{\"protocol\":\"vless\",\"tag\":\"proxy\",\"settings\":{\"vnext\":[{\"address\":\"a.example.com\",\"port\":443,\"users\":[{\"id\":\"u\",\"encryption\":\"none\"}]}]},\"streamSettings\":{\"network\":\"tcp\"}},{\"protocol\":\"freedom\",\"tag\":\"direct\"}]}", "FB");
	rules = xj_arr(xj_obj(cfg, "route"), "rules"); rule = rules->v[rules->len - 1];
	STREQ("logical", j_opt_str(rule, "type", "")); STREQ("and", j_opt_str(rule, "mode", ""));
	CHECK(xj_arr(rule, "rules") && xj_arr(rule, "rules")->len == 2);
	cfg = full("{\"routing\":{\"domainStrategy\":\"IPIfNonMatch\",\"rules\":[{\"type\":\"field\",\"ip\":[\"geoip:cn\"],\"outboundTag\":\"direct\"}]},\"outbounds\":[{\"protocol\":\"vless\",\"tag\":\"proxy\",\"settings\":{\"vnext\":[{\"address\":\"a.example.com\",\"port\":443,\"users\":[{\"id\":\"u\",\"encryption\":\"none\"}]}]},\"streamSettings\":{\"network\":\"tcp\"}},{\"protocol\":\"freedom\",\"tag\":\"direct\"}]}", "FB");
	text = j_compact(xj_arr(xj_obj(cfg, "route"), "rules")); CHECK(before(text, "\"action\":\"resolve\"", "geoip-cn"));
}

static void test_shaped_and_split_nodes(void)
{
	Json *o, *cfg;
	struct SbResult r;
	struct SbOutbounds list;
	GROUP("sing-box shaped and split nodes");
	o = single("{\"outbounds\":[{\"protocol\":\"vless\",\"tag\":\"v\",\"server\":\"b.example.com\",\"server_port\":443,\"uuid\":\"b831381d-6324-4d53-ad4f-8cda48b30811\",\"flow\":\"xtls-rprx-vision\",\"streamSettings\":{\"network\":\"tcp\",\"security\":\"tls\",\"tlsSettings\":{\"serverName\":\"b.example.com\"}}}]}", "N");
	STREQ("b.example.com", j_opt_str(o, "server", "")); STREQ("xtls-rprx-vision", j_opt_str(o, "flow", ""));
	o = single("{\"outbounds\":[{\"protocol\":\"trojan\",\"tag\":\"t\",\"server\":\"c.example.com\",\"server_port\":443,\"password\":\"pw\",\"streamSettings\":{\"network\":\"ws\",\"security\":\"tls\",\"tlsSettings\":{\"serverName\":\"c.example.com\"},\"wsSettings\":{\"path\":\"/t\"}}}]}", "N");
	STREQ("ws", j_opt_str(xj_obj(o, "transport"), "type", ""));
	o = single("{\"outbounds\":[{\"protocol\":\"hysteria2\",\"tag\":\"h\",\"server\":\"d.example.com\",\"server_port\":443,\"password\":\"pw\",\"up_mbps\":50,\"down_mbps\":100,\"obfs\":{\"type\":\"salamander\",\"password\":\"ob\"},\"server_ports\":[\"20000:30000\"],\"hop_interval\":\"30s\",\"tls\":{\"enabled\":true,\"server_name\":\"d.example.com\",\"insecure\":true}}]}", "N");
	STREQ("20000:30000", j_arr_str(xj_arr(o, "server_ports"), 0));
	STREQ("ob", j_opt_str(xj_obj(o, "obfs"), "password", ""));
	CHECK(j_opt_bool(xj_obj(o, "tls"), "insecure", 0));
	r = convert("{\"outbounds\":[{\"protocol\":\"vmess\",\"tag\":\"m\",\"server\":\"e.example.com\",\"server_port\":443,\"uuid\":\"b831381d-6324-4d53-ad4f-8cda48b30811\",\"tls\":{\"enabled\":true,\"server_name\":\"e.example.com\"}}]}", "N");
	CHECK(r.status == SB_UNSUPPORTED && notes_have(&r.notes, "without TLS"));
	r = convert("{\"protocol\":\"vmess\",\"tag\":\"m\",\"server\":\"e.example.com\",\"server_port\":443,\"uuid\":\"b831381d-6324-4d53-ad4f-8cda48b30811\",\"tls\":{\"enabled\":true,\"server_name\":\"e.example.com\"}}", "N");
	CHECK(r.status == SB_AS_WRITTEN && notes_have(&r.notes, "without TLS"));
	r = convert("{\"outbounds\":[{\"protocol\":\"trojan\",\"tag\":\"t\",\"server\":\"c.example.com\",\"server_port\":443,\"password\":\"pw\",\"streamSettings\":{\"security\":\"tls\",\"tlsSettings\":{\"serverName\":\"c.example.com\"}},\"transport\":{\"type\":\"grpc\",\"service_name\":\"s\"}}]}", "N");
	CHECK(r.status == SB_UNSUPPORTED && notes_have(&r.notes, "over raw TCP rather than grpc"));
	list = outbounds("{\"remarks\":\"S\",\"outbounds\":[{\"tag\":\"v\",\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"a.example.com\",\"port\":443,\"users\":[{\"id\":\"one\",\"encryption\":\"none\"},{\"id\":\"two\",\"encryption\":\"none\"}]},{\"address\":\"b.example.com\",\"port\":8443,\"users\":[{\"id\":\"three\",\"encryption\":\"none\"}]}]},\"streamSettings\":{\"network\":\"tcp\",\"security\":\"tls\"}}]}", "");
	CHECK(list.status == SB_OK && list.outbounds.n == 3);
	if (list.outbounds.n == 3) {
		STREQ("a.example.com", j_opt_str(list.outbounds.v[0], "server", ""));
		STREQ("a.example.com", j_opt_str(list.outbounds.v[1], "server", ""));
		STREQ("b.example.com", j_opt_str(list.outbounds.v[2], "server", ""));
		CHECK(strstr(j_opt_str(list.outbounds.v[2], "tag", ""), "b.example.com:8443") != NULL);
	}
	cfg = full("{\"remarks\":\"S\",\"outbounds\":[{\"tag\":\"v\",\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"a.example.com\",\"port\":443,\"users\":[{\"id\":\"one\",\"encryption\":\"none\"}]},{\"address\":\"b.example.com\",\"port\":8443,\"users\":[{\"id\":\"two\",\"encryption\":\"none\"}]}]},\"streamSettings\":{\"network\":\"tcp\",\"security\":\"tls\"}}]}", "");
	CHECK(by_tag(cfg, "S") && !strcmp(j_opt_str(by_tag(cfg, "S"), "type", ""), "urltest"));
}

static void test_chains_and_merge_safety(void)
{
	Json *a, *b, *configs[2], *merged, *outs;
	struct SbResult r;
	size_t i;
	GROUP("chains and merge safety");
	r = convert("{\"outbounds\":[{\"tag\":\"p\",\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"a.com\",\"port\":443,\"users\":[{\"id\":\"u\",\"encryption\":\"none\"}]}]},\"streamSettings\":{\"network\":\"tcp\",\"sockopt\":{\"dialerProxy\":\"missing\"}}}]}", "");
	CHECK(r.status == SB_UNSUPPORTED && notes_have(&r.notes, "produced no outbound"));
	r = convert("{\"outbounds\":[{\"tag\":\"p\",\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"a.com\",\"port\":443,\"users\":[{\"id\":\"u\",\"encryption\":\"none\"}]}]},\"proxySettings\":{\"tag\":\"q\"},\"streamSettings\":{\"network\":\"tcp\"}},{\"tag\":\"q\",\"protocol\":\"trojan\",\"settings\":{\"servers\":[{\"address\":\"b.com\",\"port\":443,\"password\":\"pw\"}]},\"proxySettings\":{\"tag\":\"p\"}}]}", "");
	CHECK(r.status == SB_UNSUPPORTED && notes_have(&r.notes, "circle"));
	a = full("{\"remarks\":\"A\",\"outbounds\":[{\"tag\":\"p\",\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"a.com\",\"port\":443,\"users\":[{\"id\":\"u\",\"encryption\":\"none\"}]}]},\"streamSettings\":{\"network\":\"tcp\"}}]}", "");
	b = full("{\"remarks\":\"B\",\"dns\":{\"servers\":[\"tcp+local://9.9.9.9\"]},\"outbounds\":[{\"tag\":\"p\",\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"b.com\",\"port\":443,\"users\":[{\"id\":\"u\",\"encryption\":\"none\"}]}]},\"streamSettings\":{\"network\":\"tcp\",\"sockopt\":{\"dialerProxy\":\"direct\"}}},{\"protocol\":\"freedom\",\"tag\":\"direct\",\"settings\":{\"domainStrategy\":\"UseIPv4\"}}]}", "");
	configs[0] = a; configs[1] = b; merged = sb_merge_unified(configs, 2);
	CHECK(merged != NULL); if (!merged) return;
	outs = xj_arr(merged, "outbounds");
	for (i = 0; outs && i < outs->len; i++) CHECK(strcmp(j_opt_str(outs->v[i], "detour", ""), "direct"));
	CHECK(dns_server(merged, "9.9.9.9") && strcmp(j_opt_str(dns_server(merged, "9.9.9.9"), "detour", ""), "direct"));
}

static Json *tls_case(const char *settings)
{
	char body[2500];
	snprintf(body, sizeof body, "{\"remarks\":\"T\",\"outbounds\":[{\"protocol\":\"vless\",\"tag\":\"n\",\"settings\":{\"vnext\":[{\"address\":\"a.example.com\",\"port\":443,\"users\":[{\"id\":\"u\",\"encryption\":\"none\"}]}]},\"streamSettings\":{\"network\":\"tcp\",\"security\":\"tls\",\"tlsSettings\":%s}}]}", settings);
	return single(body, "N");
}

static void test_tls_validation(void)
{
	static const char *valid[] = {"1.0", "1.1", "1.2", "1.3"};
	static const char *invalid[] = {"TLS1.2", "1.4", "nonsense", "1"};
	size_t i;
	struct SbResult r;
	GROUP("TLS core validation");
	for (i = 0; i < 4; i++) {
		char settings[300];
		snprintf(settings, sizeof settings, "{\"serverName\":\"a.example.com\",\"minVersion\":\"%s\"}", valid[i]);
		STREQ(valid[i], j_opt_str(xj_obj(tls_case(settings), "tls"), "min_version", ""));
	}
	for (i = 0; i < 4; i++) {
		char settings[300], body[2500];
		Json *o;
		snprintf(settings, sizeof settings, "{\"serverName\":\"a.example.com\",\"minVersion\":\"%s\"}", invalid[i]);
		o = tls_case(settings); CHECK(!j_has(xj_obj(o, "tls"), "min_version"));
		snprintf(body, sizeof body, "{\"outbounds\":[{\"protocol\":\"vless\",\"tag\":\"n\",\"settings\":{\"vnext\":[{\"address\":\"a.example.com\",\"port\":443,\"users\":[{\"id\":\"u\",\"encryption\":\"none\"}]}]},\"streamSettings\":{\"network\":\"tcp\",\"security\":\"tls\",\"tlsSettings\":%s}}]}", settings);
		r = convert(body, "N"); CHECK(notes_have(&r.notes, invalid[i]));
	}
	CHECK(!j_has(xj_obj(tls_case("{\"serverName\":\"a.example.com\",\"maxVersion\":\"1.4\"}"), "tls"), "max_version"));
	CHECK(!j_has(xj_obj(tls_case("{\"serverName\":\"a.example.com\",\"certificates\":[{\"usage\":\"verify\",\"certificateFile\":\"/etc/xray/ca.pem\"}]}"), "tls"), "certificate_path"));
	CHECK(j_has(xj_obj(tls_case("{\"serverName\":\"a.example.com\",\"certificates\":[{\"usage\":\"verify\",\"certificate\":[\"-----BEGIN CERTIFICATE-----\\nMIIBhTCCASugAwIBAgIUMB/k82WRxi+BSNoWANL9eplJB7YwCgYIKoZIzj0EAwIw\\nFzEVMBMGA1UEAwwMdGVzdC5leGFtcGxlMCAXDTI2MDkyNDAyMzE1M1oYDzIxMjYw\\nODMxMDIzMTUzWjAXMRUwEwYDVQQDDAx0ZXN0LmV4YW1wbGUwWTATBgcqhkjOPQIB\\nBggqhkjOPQMBBwNCAAQMJfyJelOeNmwTMspeAEB3FzUSVjlXjMYRunui7zOUnSQI\\nhQXmwz6CPUGrJu0FQyq7pkM970rfwlqCl1s4Y4gvo1MwUTAdBgNVHQ4EFgQUS+iZ\\nxrDVaAa4Fr+C5s51y1CGLiMwHwYDVR0jBBgwFoAUS+iZxrDVaAa4Fr+C5s51y1CG\\nLiMwDwYDVR0TAQH/BAUwAwEB/zAKBggqhkjOPQQDAgNIADBFAiEA0FOntslprby/\\nZKbXVQGerVa2yEUmRRL+qhRvmjQ469kCIH1SWUNg9xQmh4wj40a6go1BolFGnECR\\n0RNnHF1Chkli\\n-----END CERTIFICATE-----\"]}]}"), "tls"), "certificate"));
}

static Json *wireguard_case(const char *extra)
{
	char body[3500];
	snprintf(body, sizeof body, "{\"remarks\":\"W\",\"outbounds\":[{\"protocol\":\"wireguard\",\"tag\":\"n\",\"settings\":{\"secretKey\":\"cKX1G0yg4Uyq6M6l7xX6h4L3s8m3Jo2eZk1v7d9n2ZA=\",\"address\":[\"10.0.0.2/32\"],%s\"peers\":[{\"endpoint\":\"a.example.com:51820\",\"publicKey\":\"HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=\",\"allowedIPs\":[\"0.0.0.0/0\"]}]}}]}", extra);
	return single(body, "N");
}

static void test_wireguard_validation(void)
{
	Json *o, *peer;
	struct SbResult r;
	GROUP("WireGuard core validation");
	o = wireguard_case("\"reserved\":[1,2,3],");
	peer = j_arr_obj(xj_arr(o, "peers"), 0);
	CHECK(!j_has(o, "reserved") && xj_arr(peer, "reserved") && xj_arr(peer, "reserved")->len == 3);
	o = wireguard_case("\"reserved\":[1,2,3,4],"); CHECK(!j_has(j_arr_obj(xj_arr(o, "peers"), 0), "reserved"));
	o = wireguard_case("\"reserved\":[1.5,2,3],"); CHECK(!j_has(j_arr_obj(xj_arr(o, "peers"), 0), "reserved"));
	o = wireguard_case("\"reserved\":\"AQID\",");
	STREQ("[1,2,3]", j_compact(xj_arr(j_arr_obj(xj_arr(o, "peers"), 0), "reserved")));
	o = wireguard_case("\"reserved\":[2.0,0,255],");
	STREQ("[2,0,255]", j_compact(xj_arr(j_arr_obj(xj_arr(o, "peers"), 0), "reserved")));
	o = single("{\"outbounds\":[{\"protocol\":\"wireguard\",\"tag\":\"n\",\"settings\":{\"secretKey\":\"cKX1G0yg4Uyq6M6l7xX6h4L3s8m3Jo2eZk1v7d9n2ZA=\",\"address\":[\"10.0.0.2/32\",\"10.0.0.2/32\"],\"peers\":[{\"endpoint\":\"a.example.com:51820\",\"publicKey\":\"HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=\"}]}}]}", "N");
	CHECK(xj_arr(o, "address") && xj_arr(o, "address")->len == 1);
	o = single("{\"outbounds\":[{\"protocol\":\"wireguard\",\"tag\":\"n\",\"settings\":{\"secretKey\":\"cKX1G0yg4Uyq6M6l7xX6h4L3s8m3Jo2eZk1v7d9n2ZA=\",\"address\":[null,\"\",\"10.0.0.2/32\"],\"peers\":[{\"endpoint\":\"a.example.com:51820\",\"publicKey\":\"HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=\"}]}}]}", "N");
	CHECK(xj_arr(o, "address") && xj_arr(o, "address")->len == 1);
	STREQ("10.0.0.2/32", j_arr_str(xj_arr(o, "address"), 0));
	r = convert("{\"outbounds\":[{\"protocol\":\"wireguard\",\"tag\":\"n\",\"settings\":{\"secretKey\":\"bad\",\"address\":[\"10.0.0.2/32\"],\"peers\":[{\"endpoint\":\"a.example.com:51820\",\"publicKey\":\"HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=\"}]}}]}", "N");
	CHECK(r.status == SB_UNSUPPORTED && notes_have(&r.notes, "32 bytes"));
}

static void test_dns_hosts_and_filters(void)
{
	struct SbResult r;
	Json *servers, *hosts = NULL, *rules;
	size_t i;
	GROUP("DNS hosts and answer filters");
	r = convert("{\"outbounds\":[{\"tag\":\"proxy\",\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"p.example.com\",\"port\":443,\"users\":[{\"id\":\"u\",\"encryption\":\"none\"}]}]},\"streamSettings\":{\"network\":\"tcp\"}}],\"dns\":{\"hosts\":{\"domain:example.test\":\"1.2.3.4\",\"keyword:kw\":\"7.7.7.7\",\"alias.example.com\":\"real.example.com\"},\"servers\":[\"8.8.8.8\"]}}", "N");
	CHECK(r.status == SB_OK);
	servers = xj_arr(xj_obj(r.config, "dns"), "servers");
	for (i = 0; servers && i < servers->len; i++) if (!strcmp(j_opt_str(servers->v[i], "type", ""), "hosts")) hosts = servers->v[i];
	CHECK(hosts != NULL);
	STREQ("1.2.3.4", j_arr_str(xj_arr(xj_obj(hosts, "predefined"), "example.test"), 0));
	CHECK(notes_have(&r.notes, "is carried and the names under it"));
	CHECK(notes_have(&r.notes, "keyword:kw") && notes_have(&r.notes, "alias.example.com"));
	r = convert("{\"outbounds\":[{\"tag\":\"proxy\",\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"p.example.com\",\"port\":443,\"users\":[{\"id\":\"u\",\"encryption\":\"none\"}]}]},\"streamSettings\":{\"network\":\"tcp\"}}],\"dns\":{\"hosts\":{\"domain:example.test\":\"1.2.3.4\",\"full:example.test\":\"5.6.7.8\"},\"servers\":[\"8.8.8.8\"]}}", "N");
	servers = xj_arr(xj_obj(r.config, "dns"), "servers"); hosts = NULL;
	for (i = 0; servers && i < servers->len; i++) if (!strcmp(j_opt_str(servers->v[i], "type", ""), "hosts")) hosts = servers->v[i];
	STREQ("5.6.7.8", j_arr_str(xj_arr(xj_obj(hosts, "predefined"), "example.test"), 0));
	CHECK(notes_have(&r.notes, "keeps its own entry"));
	r = convert("{\"outbounds\":[{\"tag\":\"proxy\",\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"p.example.com\",\"port\":443,\"users\":[{\"id\":\"u\",\"encryption\":\"none\"}]}]},\"streamSettings\":{\"network\":\"tcp\"}}],\"dns\":{\"servers\":[{\"address\":\"94.140.14.14\",\"expectIPs\":[\"geoip:cn\"]},\"8.8.8.8\"]}}", "N");
	rules = xj_arr(xj_obj(r.config, "dns"), "rules"); CONTAINS(j_compact(rules), "geoip-cn");
	STREQ(j_opt_str(dns_server(r.config, "8.8.8.8"), "tag", ""), j_opt_str(xj_obj(r.config, "dns"), "final", ""));
	CHECK(!notes_have(&r.notes, "answer filter"));
	r = convert("{\"outbounds\":[{\"tag\":\"proxy\",\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"p.example.com\",\"port\":443,\"users\":[{\"id\":\"u\",\"encryption\":\"none\"}]}]},\"streamSettings\":{\"network\":\"tcp\"}}],\"fakedns\":[{\"ipPool\":\"198.18.0.0/15\"}],\"dns\":{\"servers\":[{\"address\":\"94.140.14.14\",\"expectIPs\":[\"geoip:cn\"]},\"8.8.8.8\",\"fakedns\"]}}", "N");
	NOT_CONTAINS(j_compact(xj_obj(r.config, "dns")), "geoip-cn"); CHECK(notes_have(&r.notes, "1.14 core refuses it"));
	r = convert("{\"outbounds\":[{\"tag\":\"proxy\",\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"p.example.com\",\"port\":443,\"users\":[{\"id\":\"u\",\"encryption\":\"none\"}]}]},\"streamSettings\":{\"network\":\"tcp\"}}],\"dns\":{\"disableFallback\":true,\"servers\":[{\"address\":\"94.140.14.14\",\"expectIPs\":[\"geoip:cn\"]},\"8.8.8.8\"]}}", "N");
	NOT_CONTAINS(j_compact(r.config), "geoip-cn"); CHECK(notes_have(&r.notes, "returns nothing for an answer that fails it"));
	r = convert("{\"outbounds\":[{\"tag\":\"proxy\",\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"p.example.com\",\"port\":443,\"users\":[{\"id\":\"u\",\"encryption\":\"none\"}]}]},\"streamSettings\":{\"network\":\"tcp\"}}],\"dns\":{\"servers\":[{\"address\":\"94.140.14.14\",\"expectIPs\":[\"geoip:cn\"],\"finalQuery\":true},\"8.8.8.8\"]}}", "N");
	NOT_CONTAINS(j_compact(r.config), "geoip-cn"); CHECK(notes_have(&r.notes, "with finalQuery"));
	r = convert("{\"outbounds\":[{\"tag\":\"proxy\",\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"p.example.com\",\"port\":443,\"users\":[{\"id\":\"u\",\"encryption\":\"none\"}]}]},\"streamSettings\":{\"network\":\"tcp\"}}],\"dns\":{\"servers\":[{\"address\":\"8.8.8.8\",\"expectIPs\":[\"10.0.0.0/8\"]}]}}", "N");
	CHECK(notes_have(&r.notes, "no server comes after it")); CHECK(xj_arr(xj_obj(r.config, "dns"), "rules")->len == 0);
	r = convert("{\"outbounds\":[{\"tag\":\"proxy\",\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"p.example.com\",\"port\":443,\"users\":[{\"id\":\"u\",\"encryption\":\"none\"}]}]},\"streamSettings\":{\"network\":\"tcp\"}}],\"dns\":{\"servers\":[\"1.1.1.1\",{\"address\":\"8.8.8.8\",\"expectIPs\":[\"10.0.0.0/8\"]}]}}", "N");
	CHECK(notes_have(&r.notes, "answers every name"));
}

static void test_balancers_and_coherence(void)
{
	struct SbResult r;
	Json *cfg, *bal, *configs[2], *merged, *servers;
	size_t i;
	GROUP("balancers and coherence");
	r = convert("{\"remarks\":\"N\",\"outbounds\":[{\"protocol\":\"vless\",\"tag\":\"node-a\",\"settings\":{\"vnext\":[{\"address\":\"a.example.com\",\"port\":0,\"users\":[{\"id\":\"u\",\"encryption\":\"none\"}]}]},\"streamSettings\":{\"network\":\"tcp\"}},{\"protocol\":\"vless\",\"tag\":\"node-b\",\"settings\":{\"vnext\":[{\"address\":\"b.example.com\",\"port\":443,\"users\":[{\"id\":\"u\",\"encryption\":\"none\"}]}]},\"streamSettings\":{\"network\":\"tcp\"}},{\"protocol\":\"vless\",\"tag\":\"spare\",\"settings\":{\"vnext\":[{\"address\":\"c.example.com\",\"port\":443,\"users\":[{\"id\":\"u\",\"encryption\":\"none\"}]}]},\"streamSettings\":{\"network\":\"tcp\"}}],\"routing\":{\"rules\":[{\"domain\":[\"x.com\"],\"balancerTag\":\"bal\"}],\"balancers\":[{\"tag\":\"bal\",\"selector\":[\"node-\"],\"fallbackTag\":\"spare\"}]}}", "N");
	CHECK(r.status == SB_OK); bal = by_tag(r.config, "bal");
	CHECK(bal && xj_arr(bal, "outbounds")->len == 1);
	STREQ("N #node-b", j_arr_str(xj_arr(bal, "outbounds"), 0));
	CHECK(notes_have(&r.notes, "\"spare\" as its fallback"));
	r = convert("{\"remarks\":\"N\",\"outbounds\":[{\"protocol\":\"vless\",\"tag\":\"node-a\",\"settings\":{\"vnext\":[{\"address\":\"a.example.com\",\"port\":443,\"users\":[{\"id\":\"u\",\"encryption\":\"none\"}]}]},\"streamSettings\":{\"network\":\"tcp\"}}],\"observatory\":{\"subjectSelector\":[\"node\"],\"probeURL\":\"https://probe.example.com/204\",\"probeInterval\":\"90s\"},\"routing\":{\"balancers\":[{\"tag\":\"bal\",\"selector\":[\"node\"],\"strategy\":{\"type\":\"leastPing\"}}],\"rules\":[{\"type\":\"field\",\"network\":\"tcp\",\"balancerTag\":\"bal\"}]}}", "N");
	bal = by_tag(r.config, "bal"); STREQ("https://probe.example.com/204", j_opt_str(bal, "url", "")); STREQ("90s", j_opt_str(bal, "interval", ""));
	r = convert("{\"remarks\":\"N\",\"outbounds\":[{\"protocol\":\"vless\",\"tag\":\"node-a\",\"settings\":{\"vnext\":[{\"address\":\"a.example.com\",\"port\":443,\"users\":[{\"id\":\"u\",\"encryption\":\"none\"}]}]},\"streamSettings\":{\"network\":\"tcp\"}}],\"routing\":{\"balancers\":[{\"tag\":\"bal\",\"selector\":[\"zzz\"]}],\"rules\":[{\"domain\":[\"x.com\"],\"balancerTag\":\"bal\"}]}}", "N");
	CHECK(!by_tag(r.config, "bal")); CHECK(notes_have(&r.notes, "selects no outbound written here"));
	NOT_CONTAINS(j_compact(xj_arr(xj_obj(r.config, "route"), "rules")), "\"outbound\":\"bal\"");
	r = convert("{\"remarks\":\"N\",\"outbounds\":[{\"protocol\":\"vless\",\"tag\":\"proxy\",\"settings\":{\"vnext\":[{\"address\":\"a.example.com\",\"port\":443,\"users\":[{\"id\":\"u\",\"encryption\":\"none\"}]}]},\"streamSettings\":{\"network\":\"tcp\"}},{\"protocol\":\"freedom\",\"tag\":\"DIRECT\"}],\"routing\":{\"rules\":[{\"domain\":[\"ex.com\"],\"outboundTag\":\"DIRECT\"}],\"balancers\":[]}}", "N");
	cfg = r.config; CHECK(by_tag(cfg, "N") && by_tag(cfg, "DIRECT"));
	STREQ("N", j_opt_str(xj_obj(cfg, "route"), "final", ""));
	configs[0] = full("{\"remarks\":\"A\",\"dns\":{\"servers\":[\"8.8.8.8\",{\"address\":\"1.1.1.1\",\"domains\":[\"geosite:cn\"]}]},\"outbounds\":[{\"protocol\":\"vless\",\"tag\":\"proxy\",\"settings\":{\"vnext\":[{\"address\":\"a.example.com\",\"port\":443,\"users\":[{\"id\":\"u\",\"encryption\":\"none\"}]}]},\"streamSettings\":{\"network\":\"tcp\"}}]}", "N");
	configs[1] = full("{\"remarks\":\"B\",\"dns\":{\"servers\":[\"8.8.8.8\",{\"address\":\"1.1.1.1\",\"domains\":[\"geosite:cn\"]}]},\"outbounds\":[{\"protocol\":\"vless\",\"tag\":\"proxy\",\"settings\":{\"vnext\":[{\"address\":\"b.example.com\",\"port\":443,\"users\":[{\"id\":\"u\",\"encryption\":\"none\"}]}]},\"streamSettings\":{\"network\":\"tcp\"}}]}", "N");
	merged = sb_merge_unified(configs, 2); CHECK(merged != NULL);
	servers = xj_arr(xj_obj(merged, "dns"), "servers"); CHECK(servers && servers->len <= 3);
	for (i = 0; servers && i < servers->len; i++) {
		const char *detour = j_opt_str(servers->v[i], "detour", "");
		CHECK(!*detour || !strcmp(detour, "proxy"));
	}
	CHECK(xj_arr(xj_obj(merged, "dns"), "rules")->len == 1);
}

static void test_document_missing_material(void)
{
	struct SbResult r;
	GROUP("document missing material");
	r = convert("{\"remarks\":\"N\",\"outbounds\":[{\"protocol\":\"vless\",\"tag\":\"good\",\"settings\":{\"vnext\":[{\"address\":\"a.example.com\",\"port\":443,\"users\":[{\"id\":\"u\",\"encryption\":\"none\"}]}]},\"streamSettings\":{\"network\":\"tcp\"}},{\"protocol\":\"vless\",\"tag\":\"r\",\"settings\":{\"vnext\":[{\"address\":\"b.example.com\",\"port\":443,\"users\":[{\"id\":\"u\",\"encryption\":\"none\"}]}]},\"streamSettings\":{\"network\":\"tcp\",\"security\":\"reality\",\"realitySettings\":{\"serverName\":\"s.example.com\",\"shortId\":\"aa\"}}},{\"protocol\":\"wireguard\",\"tag\":\"w\",\"settings\":{\"secretKey\":\"cHJpdmF0ZWtleXByaXZhdGVrZXlwcml2YXRla2V5cHI=\",\"address\":[\"10.0.0.2/32\"],\"peers\":[{\"endpoint\":\"c.example.com:51820\"}]}}]}", "N");
	CHECK(r.status == SB_OK);
	CONTAINS(j_compact(r.config), "a.example.com"); NOT_CONTAINS(j_compact(r.config), "b.example.com");
	NOT_CONTAINS(j_compact(r.config), "c.example.com"); NOT_CONTAINS(j_compact(r.config), "\"public_key\":\"\"");
	r = convert("{\"remarks\":\"N\",\"outbounds\":[{\"protocol\":\"vless\",\"tag\":\"good\",\"settings\":{\"vnext\":[{\"address\":\"g.example.com\",\"port\":443,\"users\":[{\"id\":\"u\",\"encryption\":\"none\"}]}]},\"streamSettings\":{\"network\":\"tcp\"}},{\"protocol\":\"hysteria2\",\"tag\":\"h\",\"settings\":{\"servers\":[{\"address\":\"a.example.com\",\"port\":443,\"password\":\"\"}]},\"streamSettings\":{\"security\":\"tls\",\"tlsSettings\":{\"serverName\":\"a.example.com\"}}}]}", "N");
	CHECK(r.status == SB_OK && notes_have(&r.notes, "no password"));
	CONTAINS(j_compact(r.config), "g.example.com"); NOT_CONTAINS(j_compact(r.config), "\"type\":\"hysteria2\"");
}

static void test_subscription_pipeline(void)
{
	static const char *one = "{\"remarks\":\"A\",\"outbounds\":[{\"protocol\":\"vless\",\"tag\":\"proxy\",\"settings\":{\"vnext\":[{\"address\":\"a.example.com\",\"port\":443,\"users\":[{\"id\":\"u\",\"encryption\":\"none\"}]}]},\"streamSettings\":{\"network\":\"tcp\"}}]}";
	static const char *two = "{\"remarks\":\"B\",\"outbounds\":[{\"protocol\":\"vless\",\"tag\":\"proxy\",\"settings\":{\"vnext\":[{\"address\":\"b.example.com\",\"port\":443,\"users\":[{\"id\":\"u\",\"encryption\":\"none\"}]}]},\"streamSettings\":{\"network\":\"tcp\"}}]}";
	struct Buf body = {0, 0, 0};
	Sv out;
	Json *doc;
	GROUP("subscription pipeline");
	out = sb_convert_all(sv_mk(one, strlen(one)), 0);
	doc = j_parse(out.p, out.n); CHECK(doc && by_tag(doc, "A") && by_tag(doc, "direct"));
	bputs(&body, "["); bputs(&body, one); bputc(&body, ','); bputs(&body, two); bputc(&body, ']');
	out = sb_convert_all(sv_mk(body.p, body.n), 0);
	doc = j_parse(out.p, out.n); CHECK(doc && by_tag(doc, "A") && by_tag(doc, "B"));
	CHECK(doc && by_tag(doc, "proxy") && by_tag(doc, "auto"));
	body.n = 0; bputs(&body, "vless://u@c.example.com:443?encryption=none&type=tcp#C\n"); bputs(&body, one);
	out = sb_convert_all(sv_mk(body.p, body.n), 0);
	CONTAINS(out.p, "a.example.com"); CONTAINS(out.p, "vless://u@c.example.com");
	out = sb_convert_all(sv_mk("{\"route\":{},\"outbounds\":[{\"type\":\"vless\",\"tag\":\"t\"}]}", 54), 0);
	CONTAINS(out.p, "\"route\"");
	body.n = 0; bputs(&body, "["); bputs(&body, one);
	bputs(&body, ",{\"outbounds\":[{\"protocol\":\"vless\",\"tag\":\"bad\",\"settings\":{\"vnext\":[{\"address\":\"bad.example.com\",\"port\":0,\"users\":[{\"id\":\"u\",\"encryption\":\"none\"}]}]}}]}]");
	out = sb_convert_all(sv_mk(body.p, body.n), 0);
	CONTAINS(out.p, "a.example.com"); NOT_CONTAINS(out.p, "bad.example.com");
}

int main(void)
{
	threads_init();
	test_classification();
	test_unsupported();
	test_vless_reality();
	test_vless_ws();
	test_vmess_trojan_ss();
	test_vmess_auto_tls();
	test_other_protocols();
	test_names_and_document();
	test_merge();
	test_hysteria2();
	test_hysteria1_tuic();
	test_ech();
	test_inbounds_and_sniffing();
	test_routing();
	test_query_strategy();
	test_dns_basics();
	test_dns_special();
	test_resolve_and_logical_rules();
	test_shaped_and_split_nodes();
	test_chains_and_merge_safety();
	test_tls_validation();
	test_wireguard_validation();
	test_dns_hosts_and_filters();
	test_balancers_and_coherence();
	test_document_missing_material();
	test_subscription_pipeline();
	printf("sbtest: %d checks, %d failures\n", checks, failures);
	return failures ? 1 : 0;
}
