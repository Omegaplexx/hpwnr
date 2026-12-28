#include "hpwnr.h"
#include "xray.h"
#include "convert.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#ifdef main
#undef main
#endif

/* Shared-reader boundaries and end-to-end URI/codec regressions. */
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
#define ACCEPTS(a) do { const char *a_ = (a); checks++; if (a_) { failures++; \
	fprintf(stderr, "FAIL %s:%d [%s] unexpected refusal: %s\n", __FILE__, __LINE__, group, a_); } } while (0)
#define REFUSES(a) do { const char *a_ = (a); checks++; if (!a_) { failures++; \
	fprintf(stderr, "FAIL %s:%d [%s] expected a refusal\n", __FILE__, __LINE__, group); } } while (0)
#define GROUP(name) do { group = (name); } while (0)

static Json *parse(const char *text)
{
	Json *v = j_parse(text, strlen(text));
	CHECK(v != NULL);
	if (!v) { fprintf(stderr, "cannot parse test fixture in %s\n", group); exit(2); }
	return v;
}

static int list_has(const struct StrList *l, const char *needle)
{
	size_t i;
	for (i = 0; i < l->n; i++) if (strstr(l->v[i], needle)) return 1;
	return 0;
}

static int notes_have(const struct UdpHop *h, const char *needle)
{
	return list_has(&h->notes, needle);
}

static Sv uri_one(const char *json, struct SvList *out)
{
	Json *v = parse(json);
	Sv fallback = sv_mk(json, strlen(json));
	uri_emit(v, fallback, out);
	return out->n == 1 ? out->v[0] : sv_mk("", 0);
}

static char *uri_text(const char *json)
{
	struct SvList out = {0};
	Sv result = uri_one(json, &out);
	return xdupn(result.p, result.n);
}

static char *convert_uri_text(const char *json)
{
	size_t n;
	const char *result = cv_convert(json, strlen(json), CV_LINKS, &n);
	return xdupn(result, n);
}

static void test_proxy_links(void)
{
	char *s, *decoded;
	size_t n;
	struct SvList out = {0};
	Json *array;

	GROUP("Proxy URI base formats");

	s = uri_text("{\"remarks\":\"Vless node\",\"outbounds\":[{\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"v.example.com\",\"port\":443,\"users\":[{\"id\":\"u-1\",\"encryption\":\"none\",\"flow\":\"xtls-rprx-vision\"}]}]},\"streamSettings\":{\"network\":\"tcp\",\"security\":\"tls\",\"tlsSettings\":{\"serverName\":\"s.example.com\"}}}]}");
	STREQ("vless://u-1@v.example.com:443?encryption=none&flow=xtls-rprx-vision&fp=&pbk=&security=tls&sid=&sni=s.example.com&type=tcp#Vless%20node", s);

	s = uri_text("{\"remarks\":\"VMess node\",\"outbounds\":[{\"protocol\":\"vmess\",\"tag\":\"vm\",\"settings\":{\"vnext\":[{\"address\":\"m.example.com\",\"port\":8443,\"users\":[{\"id\":\"id\"}]}]},\"streamSettings\":{\"network\":\"ws\",\"security\":\"tls\",\"wsSettings\":{\"path\":\"/ws\",\"headers\":{\"Host\":\"ws.example.com\"}}}}]}");
	CHECK(!strncmp(s, "vmess://", 8));
	decoded = (char *)cv_b64_decode_any(s + 8, &n);
	CHECK(decoded != NULL);
	if (decoded) {
		decoded[n] = 0;
		Json *vmess = parse(decoded);
		STREQ("2", j_opt_str(vmess, "v", ""));
		STREQ("m.example.com", j_opt_str(vmess, "add", ""));
		STREQ("8443", j_opt_str(vmess, "port", ""));
		STREQ("ws", j_opt_str(vmess, "net", ""));
		STREQ("/ws", j_opt_str(vmess, "path", ""));
		STREQ("ws.example.com", j_opt_str(vmess, "host", ""));
	}

	s = uri_text("{\"remarks\":\"SS node\",\"outbounds\":[{\"protocol\":\"shadowsocks\",\"settings\":{\"servers\":[{\"address\":\"ss.example.com\",\"port\":8388,\"method\":\"aes-256-gcm\",\"password\":\"p@ss\"}]}}]}");
	STREQ("ss://YWVzLTI1Ni1nY206cEBzcw@ss.example.com:8388#SS%20node", s);

	s = uri_text("{\"remarks\":\"Trojan node\",\"outbounds\":[{\"protocol\":\"trojan\",\"settings\":{\"servers\":[{\"address\":\"t.example.com\",\"port\":443,\"password\":\"p@ss\"}]},\"streamSettings\":{\"network\":\"ws\",\"security\":\"tls\",\"tlsSettings\":{\"serverName\":\"s.example.com\"},\"wsSettings\":{\"path\":\"/trojan\",\"headers\":{\"Host\":\"w.example.com\"}}}}]}");
	STREQ("trojan://p%40ss@t.example.com:443?host=w.example.com&path=%2Ftrojan&security=tls&sni=s.example.com&type=ws#Trojan%20node", s);

	s = uri_text("{\"remarks\":\"HY2 node\",\"outbounds\":[{\"protocol\":\"hysteria2\",\"settings\":{\"servers\":[{\"address\":\"h.example.com\",\"port\":443}]},\"streamSettings\":{\"hy2Settings\":{\"password\":\"secret\",\"obfs\":{\"type\":\"salamander\",\"password\":\"obfs-pass\"}},\"tlsSettings\":{\"serverName\":\"h.example.com\"}}}]}");
	STREQ("hysteria2://secret@h.example.com:443/?obfs=salamander&obfs-password=obfs-pass&sni=h.example.com#HY2%20node", s);

	s = uri_text("{\"protocol\":\"tuic\",\"tag\":\"TUIC node\",\"server\":\"u.example.com\",\"server_port\":443,\"uuid\":\"11111111-2222-3333-4444-555555555555\",\"password\":\"pass\",\"congestion_control\":\"bbr\",\"udp_relay_mode\":\"native\",\"tls\":{\"enabled\":true,\"server_name\":\"u.example.com\",\"alpn\":[\"h3\"],\"insecure\":true}}");
	STREQ("tuic://11111111-2222-3333-4444-555555555555:pass@u.example.com:443?allow_insecure=1&alpn=h3&congestion_control=bbr&sni=u.example.com&udp_relay_mode=native#TUIC%20node", s);

	s = uri_text("{\"remarks\":\"IPv6 node #1\",\"outbounds\":[{\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"2001:db8::1\",\"port\":443,\"users\":[{\"id\":\"u\",\"encryption\":\"none\"}]}]},\"streamSettings\":{\"network\":\"tcp\",\"security\":\"none\"}}]}");
	CHECK(strstr(s, "@[%s]:443") == NULL);
	CONTAINS(s, "@[2001:db8::1]:443");
	CONTAINS(s, "#IPv6%20node%20%231");

	s = uri_text("{\"remarks\":\"  Padded  \",\"outbounds\":[{\"protocol\":\"trojan\",\"settings\":{\"servers\":[{\"address\":\"t.example.com\",\"port\":443,\"password\":\"pw\"}]}}]}");
	CONTAINS(s, "#%20%20Padded%20%20");

	s = uri_text("{\"remarks\":\"name/with?reserved&chars\",\"outbounds\":[{\"protocol\":\"trojan\",\"settings\":{\"servers\":[{\"address\":\"[2001:db8::2]\",\"port\":443,\"password\":\"p@ss/#?\"}]}}]}");
	CONTAINS(s, "trojan://p%40ss%2F%23%3F@[2001:db8::2]:443");
	CONTAINS(s, "#name%2Fwith%3Freserved%26chars");

	s = uri_text("{\"remarks\":\"incomplete\",\"outbounds\":[{\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"a.example.com\",\"port\":443,\"users\":[]}]}}]}");
	STREQ("{\"remarks\":\"incomplete\",\"outbounds\":[{\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"a.example.com\",\"port\":443,\"users\":[]}]}}]}", s);

	s = uri_text("{\"remarks\":\"gRPC\",\"outbounds\":[{\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"g.example.com\",\"port\":443,\"users\":[{\"id\":\"u\",\"encryption\":\"none\"}]}]},\"streamSettings\":{\"network\":\"grpc\",\"security\":\"tls\",\"grpcSettings\":{\"serviceName\":\"svc/name\",\"multiMode\":true}}}]}");
	CONTAINS(s, "&serviceName=svc%2Fname");
	CONTAINS(s, "&mode=multi");

	s = uri_text("{\"remarks\":\"XHTTP\",\"outbounds\":[{\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"x.example.com\",\"port\":443,\"users\":[{\"id\":\"u\",\"encryption\":\"none\"}]}]},\"streamSettings\":{\"network\":\"xhttp\",\"security\":\"tls\",\"xhttpSettings\":{\"path\":\"/x\",\"host\":\"cdn.example.com\",\"mode\":\"auto\",\"extra\":{\"xPaddingBytes\":\"100-200\"}}}}]}");
	CONTAINS(s, "&path=%2Fx"); CONTAINS(s, "&host=cdn.example.com"); CONTAINS(s, "&mode=auto");
	CONTAINS(s, "&extra=%7B%22xPaddingBytes%22%3A%22100-200%22%7D");

	s = uri_text("{\"remarks\":\"TLS fields\",\"outbounds\":[{\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"a.example.com\",\"port\":443,\"users\":[{\"id\":\"u\",\"encryption\":\"none\"}]}]},\"streamSettings\":{\"network\":\"tcp\",\"security\":\"tls\",\"tlsSettings\":{\"serverName\":\"a.example.com\",\"pinnedPeerCertSha256\":[\"PIN-A\",\"PIN-B\"],\"verifyPeerCertByName\":[\"verify.example.com\"],\"echConfigList\":\"ECH-CONFIG\"}}}]}");
	CONTAINS(s, "&pcs=PIN-A%2CPIN-B"); CONTAINS(s, "&vcn=verify.example.com"); CONTAINS(s, "&ech=ECH-CONFIG");

	s = uri_text("{\"remarks\":\"REALITY fields\",\"outbounds\":[{\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"r.example.com\",\"port\":443,\"users\":[{\"id\":\"u\",\"encryption\":\"none\"}]}]},\"streamSettings\":{\"network\":\"tcp\",\"security\":\"reality\",\"realitySettings\":{\"serverName\":\"front.example.com\",\"publicKey\":\"HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw\",\"shortId\":\"aa\",\"mldsa65Verify\":\"PQ\"}}}]}");
	CONTAINS(s, "&pqv=PQ");
	s = uri_text("{\"outbounds\":[{\"protocol\":\"vless\",\"settings\":{\"address\":\"r.example.com\",\"port\":443,\"id\":\"u\"},\"streamSettings\":{\"network\":\"raw\",\"security\":\"reality\",\"realitySettings\":{\"password\":\"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8\",\"serverName\":\"front.example.com\",\"shortId\":\"0123\"}}}]}");
	CONTAINS(s, "vless://u@r.example.com:443?"); CONTAINS(s, "&pbk=AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8");
	CONTAINS(s, "&type=tcp");
	s = uri_text("{\"outbounds\":[{\"protocol\":\"vless\",\"settings\":{\"address\":\"flat.example.com\",\"port\":443,\"id\":\"flat-id\"}}]}");
	CONTAINS(s, "vless://flat-id@flat.example.com:443");

	s = uri_text("{\"remarks\":\"mask\",\"outbounds\":[{\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"m.example.com\",\"port\":443,\"users\":[{\"id\":\"u\",\"encryption\":\"none\"}]}]},\"streamSettings\":{\"network\":\"tcp\",\"finalmask\":{\"tcp\":[{\"type\":\"fragment\"}]}}}]}");
	CONTAINS(s, "&fm=%7B%22tcp%22%3A%5B%7B%22type%22%3A%22fragment%22%7D%5D%7D");

	s = uri_text("{\"remarks\":\"HY2 TLS\",\"outbounds\":[{\"protocol\":\"hysteria2\",\"settings\":{\"servers\":[{\"address\":\"h.example.com\",\"port\":443}]},\"streamSettings\":{\"hy2Settings\":{\"password\":\"pw\"},\"tlsSettings\":{\"serverName\":\"h.example.com\",\"pinnedPeerCertSha256\":[\"PIN\"],\"echConfigList\":\"ECH\"}}}]}");
	CONTAINS(s, "&pinSHA256=PIN"); CONTAINS(s, "&ech=ECH");

	s = uri_text("{\"remarks\":\"HY2 TLS pins\",\"outbounds\":[{\"protocol\":\"hysteria2\",\"settings\":{\"servers\":[{\"address\":\"h.example.com\",\"port\":443,\"password\":\"pw\"}]},\"streamSettings\":{\"security\":\"tls\",\"tlsSettings\":{\"pinnedPeerCertSha256\":[\"PIN-A\",\"PIN-B\"]}}}]}");
	STREQ("", s);

	GROUP("Hysteria2 URI fidelity refusals");
	s = uri_text("{\"outbounds\":[{\"protocol\":\"hysteria\",\"settings\":{\"address\":\"h.example.com\",\"port\":443,\"version\":2},\"streamSettings\":{\"hysteriaSettings\":{\"auth\":\"pw\"},\"tlsSettings\":{\"pinnedPeerCertSha256\":\"PIN-A,PIN-B\"}}}]}");
	STREQ("", s);
	s = uri_text("{\"outbounds\":[{\"protocol\":\"hysteria2\",\"settings\":{\"address\":\"h.example.com\",\"port\":443,\"password\":\"pw\"},\"streamSettings\":{\"finalmask\":{\"udp\":[{\"type\":\"xicmp\",\"settings\":{\"dgram\":true}}]}}}]}");
	STREQ("", s);
	s = uri_text("{\"outbounds\":[{\"protocol\":\"hysteria2\",\"settings\":{\"address\":\"h.example.com\",\"port\":443,\"password\":\"pw\"},\"streamSettings\":{\"finalmask\":{\"udp\":[{\"type\":\"gecko\",\"settings\":{\"password\":\"secret\"}}]}}}]}");
	STREQ("", s);
	s = uri_text("{\"outbounds\":[{\"protocol\":\"hysteria2\",\"settings\":{\"address\":\"h.example.com\",\"port\":443,\"password\":\"pw\"},\"streamSettings\":{\"finalmask\":{\"udp\":[{\"type\":\"salamander\",\"settings\":{\"password\":\"one\"}},{\"type\":\"salamander\",\"settings\":{\"password\":\"two\"}}]}}}]}");
	STREQ("", s);
	s = uri_text("{\"outbounds\":[{\"protocol\":\"hysteria2\",\"settings\":{\"address\":\"h.example.com\",\"port\":443,\"password\":\"pw\"},\"streamSettings\":{\"finalmask\":{\"udp\":[{\"type\":\"salamander\",\"settings\":{\"password\":\"secret\",\"packetSize\":\"100-200\"}}]}}}]}");
	STREQ("", s);
	s = uri_text("{\"outbounds\":[{\"protocol\":\"hysteria2\",\"settings\":{\"address\":\"h.example.com\",\"port\":443,\"password\":\"pw\"},\"streamSettings\":{\"hy2Settings\":{\"obfs\":{\"type\":\"salamander\",\"password\":\"secret\"}}}}]}");
	CONTAINS(s, "obfs=salamander&obfs-password=secret");

	GROUP("XHTTP URI extra normalization");
	s = uri_text("{\"outbounds\":[{\"protocol\":\"vless\",\"settings\":{\"address\":\"x.example.com\",\"port\":443,\"id\":\"u\"},\"streamSettings\":{\"network\":\"xhttp\",\"xhttpSettings\":{\"host\":\"outer\",\"path\":\"/outer\",\"mode\":\"stream-up\",\"xPaddingBytes\":\"900-1400\",\"noGRPCHeader\":true,\"extra\":{\"host\":\"inner\",\"path\":\"/inner\",\"mode\":\"stream-one\",\"xPaddingBytes\":120,\"xmux\":{\"maxConnections\":2}}}}}]}");
	CONTAINS(s, "&path=%2Fouter&host=outer&mode=stream-up");
	CONTAINS(s, "xPaddingBytes%22%3A%22120%22");
	CONTAINS(s, "xmux%22%3A%7B%22maxConnections%22%3A2%7D");
	NOT_CONTAINS(s, "inner"); NOT_CONTAINS(s, "noGRPCHeader");
	s = uri_text("{\"outbounds\":[{\"protocol\":\"vless\",\"settings\":{\"address\":\"x.example.com\",\"port\":443,\"id\":\"u\"},\"streamSettings\":{\"network\":\"xhttp\",\"xhttpSettings\":{\"xPaddingBytes\":\"900-1400\",\"noGRPCHeader\":true}}}]}");
	CONTAINS(s, "xPaddingBytes%22%3A%22900-1400%22"); CONTAINS(s, "noGRPCHeader%22%3Atrue");
	s = uri_text("{\"outbounds\":[{\"protocol\":\"vless\",\"settings\":{\"address\":\"x.example.com\",\"port\":443,\"id\":\"u\"},\"streamSettings\":{\"network\":\"xhttp\",\"xhttpSettings\":{\"extra\":{\"xPaddingBytes\":120}}}}]}");
	CONTAINS(s, "xPaddingBytes%22%3A%22120%22");

	GROUP("URI exact deduplication");
	s = convert_uri_text("{\"outbounds\":[{\"protocol\":\"vless\",\"settings\":{\"address\":\"a.example.com\",\"port\":443,\"id\":\"u\"},\"streamSettings\":{\"network\":\"xhttp\",\"xhttpSettings\":{\"mode\":\"stream-up\"}}},{\"protocol\":\"vless\",\"settings\":{\"address\":\"a.example.com\",\"port\":443,\"id\":\"u\"},\"streamSettings\":{\"network\":\"xhttp\",\"xhttpSettings\":{\"mode\":\"stream-one\"}}},{\"protocol\":\"vless\",\"settings\":{\"address\":\"a.example.com\",\"port\":443,\"id\":\"u\"},\"streamSettings\":{\"network\":\"xhttp\",\"xhttpSettings\":{\"mode\":\"stream-up\"}}}]}");
	CHECK(strstr(s, "mode=stream-up") != NULL && strstr(s, "mode=stream-one") != NULL);
	CHECK(strstr(strstr(s, "mode=stream-up") + 1, "mode=stream-up") == NULL);
	{
		int lines = 0; char *p;
		for (p = s; *p; p++) if (*p == '\n') lines++;
		CHECK(lines == 1);
	}

	s = uri_text("{\"remarks\":\"bad flow\",\"outbounds\":[{\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"a.example.com\",\"port\":443,\"users\":[{\"id\":\"u\",\"encryption\":\"none\",\"flow\":\"gone-flow\"}]}]},\"streamSettings\":{\"network\":\"tcp\",\"security\":\"tls\"}}]}");
	CHECK(strstr(s, "vless://") == NULL);
	CONTAINS(s, "\"flow\":\"gone-flow\"");

	{
		const unsigned char *body = (const unsigned char *)s;
		size_t outn;
		int ok;
		struct CvDiagnostics diagnostics = {0};
		const char *converted = cv_apply_ex(body, strlen((const char *)body), CV_LINKS, &outn, &ok, &diagnostics);
		CHECK(converted != NULL && ok == 0 && outn == strlen((const char *)body));
		CHECK(diagnostics.n == 1);
		if (diagnostics.n) CONTAINS(diagnostics.v[0], "no usable link");
		cv_diag_free(&diagnostics);
	}

	{
		const char *mixed = "[{\"remarks\":\"good\",\"outbounds\":[{\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"good.example.com\",\"port\":443,\"users\":[{\"id\":\"u\"}]}]}}]},{\"remarks\":\"bad\",\"outbounds\":[{\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"bad.example.com\",\"port\":0,\"users\":[{\"id\":\"u\"}]}]}}]}]";
		size_t outn;
		int ok;
		struct CvDiagnostics diagnostics = {0};
		const char *converted = cv_apply_ex((const unsigned char *)mixed, strlen(mixed), CV_LINKS, &outn, &ok, &diagnostics);
		CHECK(converted != NULL && ok == 1 && outn > 0);
		CHECK(strstr(converted, "vless://") != NULL && strstr(converted, "good.example.com") != NULL);
		CHECK(diagnostics.n == 1);
		if (diagnostics.n) {
			CONTAINS(diagnostics.v[0], "outbound 0 (vless)");
			CONTAINS(diagnostics.v[0], "no usable link");
		}
		cv_diag_free(&diagnostics);
	}

#ifndef HPWNR_NO_SINGBOX
	{
		const char *bad_sb = "{\"remarks\":\"mixed\",\"outbounds\":[{\"protocol\":\"shadowsocks\",\"settings\":{\"servers\":[{\"address\":\"bad.example.com\",\"port\":8388,\"method\":\"nope\",\"password\":\"pw\"}]}},{\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"good.example.com\",\"port\":443,\"users\":[{\"id\":\"u\",\"encryption\":\"none\"}]}]}}]}";
		size_t outn;
		int ok;
		struct CvDiagnostics diagnostics = {0};
		const char *converted = cv_apply_ex((const unsigned char *)bad_sb, strlen(bad_sb), CV_SINGBOX, &outn, &ok, &diagnostics);
		CHECK(converted != NULL && ok == 1 && outn > 0);
		CHECK(strstr(converted, "good.example.com") != NULL);
		CHECK(diagnostics.n > 0);
		if (diagnostics.n) CONTAINS(diagnostics.v[0], "sing-box:");
		cv_diag_free(&diagnostics);
	}
#endif

	array = parse("[{\"outbounds\":[{\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"a.example.com\",\"port\":443,\"users\":[{\"id\":\"a\"}]}]}}]},{\"plain\":true},null,\"  raw line  \"]");
	uri_emit(array, sv_mk("fallback", 8), &out);
	CHECK(out.n == 3);
	CHECK(out.n > 0 && !strncmp(out.v[0].p, "vless://", 8));
	CHECK(out.n > 1 && strstr(out.v[1].p, "plain"));
	CHECK(out.n > 2 && out.v[2].n == 8 && !memcmp(out.v[2].p, "raw line", 8));

	GROUP("URI outbound iteration and Xray Hysteria v2");
	s = uri_text("{\"remarks\":\"Set\",\"outbounds\":[{\"protocol\":\"hysteria\",\"tag\":\"hy\",\"settings\":{\"version\":2,\"address\":\"h.example.com\",\"port\":443},\"streamSettings\":{\"network\":\"hysteria\",\"hysteriaSettings\":{\"version\":2,\"auth\":\"secret\"},\"tlsSettings\":{\"serverName\":\"h.example.com\"}}},{\"protocol\":\"socks\",\"tag\":\"local\",\"settings\":{\"servers\":[{\"address\":\"127.0.0.1\",\"port\":1080,\"users\":[{\"user\":\"u\",\"pass\":\"p\"}]}]}},{\"protocol\":\"freedom\"}]}");
	CONTAINS(s, "hysteria2://secret@h.example.com:443/?sni=h.example.com#Set%20%23hy");
	CONTAINS(s, "\nsocks://dTpw@127.0.0.1:1080#Set%20%23local");
	NOT_CONTAINS(s, "freedom");

	s = uri_text("{\"outbounds\":[{\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"a.example.com\",\"port\":443,\"users\":[{\"id\":\"a\"},{\"id\":\"b\"}]},{\"address\":\"b.example.com\",\"port\":8443,\"users\":[{\"id\":\"c\"}]}]}}]}");
	CONTAINS(s, "vless://a@a.example.com:443");
	CONTAINS(s, "\nvless://b@a.example.com:443");
	CONTAINS(s, "\nvless://c@b.example.com:8443");
	CONTAINS(s, "#vless-b.example.com%3A8443");

	s = uri_text("{\"outbound\":{\"protocol\":\"http\",\"settings\":{\"address\":\"http.example.com\",\"port\":8080}}}");
	CONTAINS(s, "http://http.example.com:8080");

	GROUP("URI transport and credential fidelity");
	s = uri_text("{\"outbounds\":[{\"protocol\":\"vless\",\"settings\":{\"address\":\"v.example.com\",\"port\":443,\"id\":\"u\"},\"streamSettings\":{\"network\":\"httpupgrade\",\"security\":\"tls\",\"httpupgradeSettings\":{\"host\":\"cdn.example.com\",\"path\":\"/up\"}}}]}");
	CONTAINS(s, "&sni=v.example.com");
	CONTAINS(s, "&host=cdn.example.com");
	CONTAINS(s, "&path=%2Fup");

	s = uri_text("{\"outbounds\":[{\"protocol\":\"shadowsocks\",\"settings\":{\"address\":\"ss.example.com\",\"port\":443,\"method\":\"aes-256-gcm\",\"password\":\"pw\"},\"streamSettings\":{\"network\":\"ws\",\"security\":\"tls\",\"wsSettings\":{\"host\":\"cdn.example.com\",\"path\":\"/ss\"}}}]}");
	CONTAINS(s, "/?plugin=v2ray-plugin%3Bmode%3Dwebsocket%3Bhost%3Dcdn.example.com%3Bpath%3D%2Fss%3Btls");

	s = uri_text("{\"protocol\":\"shadowsocks\",\"settings\":{\"address\":\"ss.example.com\",\"port\":8388,\"method\":\"2022-blake3-aes-128-gcm\",\"password\":\"MDEyMzQ1Njc4OWFiY2RlZg==\"}}");
	CONTAINS(s, "ss://2022-blake3-aes-128-gcm:MDEyMzQ1Njc4OWFiY2RlZg%3D%3D@");

	s = uri_text("{\"protocol\":\"tuic\",\"settings\":{\"servers\":[{\"address\":\"tuic.example.com\",\"port\":443,\"uuid\":\"11111111-2222-3333-4444-555555555555\",\"password\":\"p@ss/#?\"}],\"congestion_control\":\"bbr\"},\"streamSettings\":{\"security\":\"tls\",\"tlsSettings\":{\"alpn\":[\"h3\",\"h2\"]}}}");
	CONTAINS(s, ":p%40ss%2F%23%3F@tuic.example.com:443");
	CONTAINS(s, "alpn=h3%2Ch2");
	CONTAINS(s, "congestion_control=bbr");

	s = uri_text("{\"outbounds\":[{\"protocol\":\"unknown\"}]}");
	STREQ("{\"outbounds\":[{\"protocol\":\"unknown\"}]}", s);
}

static void test_json_accessors(void)
{
	Json *s, *v;
	struct StrList list;
	struct JVec objects;
	GROUP("XrayJsonTest");
	s = parse("{\"s\":\"text\",\"padded\":\"  spaced  \",\"n\":443,\"quoted\":\"443\","
		"\"float\":1.9,\"bTrue\":true,\"bFalse\":false,\"one\":1,\"zero\":0,"
		"\"yes\":\"YES\",\"off\":\"off\",\"nul\":null,\"o\":{\"k\":\"v\"},"
		"\"arr\":[1,2],\"empty\":\"\",\"big\":\"9007199254740993\"}");
	CHECK(xj_opt(s, "absent") == NULL);
	CHECK(xj_opt(s, "nul") == NULL);
	CHECK(xj_opt(NULL, "anything") == NULL);
	CHECK(xj_opt(s, "n")->t == J_NUM && xj_opt(s, "n")->n == 443);
	STREQ("v", xj_str(xj_obj(s, "o"), "k"));
	CHECK(xj_obj(s, "s") == NULL && xj_obj(s, "arr") == NULL);
	CHECK(xj_arr(s, "arr") && xj_arr(s, "arr")->len == 2);
	CHECK(xj_arr(s, "o") == NULL && xj_arr(s, "absent") == NULL);
	STREQ("text", xj_str(s, "s"));
	STREQ("spaced", xj_str(s, "padded"));
	STREQ("443", xj_str(s, "n"));
	STREQ("true", xj_str(s, "bTrue"));
	STREQ("", xj_str(s, "o"));
	STREQ("", xj_str(s, "arr"));
	STREQ("", xj_str(s, "nul"));
	STREQ("", xj_str(s, "absent"));
	STREQ("text", xj_str_of(s, "absent", "empty", "s", NULL));
	STREQ("", xj_str_of(s, "absent", "empty", "nul", NULL));
	STREQ("text", xj_str_of(s, "s", "quoted", NULL));
	CHECK(xj_int(s, "n") == 443 && xj_int(s, "quoted") == 443);
	CHECK(xj_int(s, "float") == 0);
	CHECK(xj_int(s, "s") == 0 && xj_int(s, "bTrue") == 0 && xj_int(s, "nul") == 0);
	CHECK(xj_int(s, "absent") == 0 && xj_int(s, "o") == 0);
	CHECK(xj_long(s, "big") == INT64_C(9007199254740993));
	CHECK(xj_long(s, "quoted") == 443 && xj_long(s, "absent") == 0);
	CHECK(xj_bool(s, "bTrue") && xj_bool(s, "one") && xj_bool(s, "yes"));
	CHECK(!xj_bool(s, "bFalse") && !xj_bool(s, "zero") && !xj_bool(s, "off"));
	CHECK(!xj_bool(s, "s") && !xj_bool(s, "nul") && !xj_bool(s, "absent"));
	CHECK(xj_has(s, "s") && xj_has(s, "bFalse") && xj_has(s, "empty"));
	CHECK(!xj_has(s, "nul") && !xj_has(s, "absent"));
	v = parse("{\"alpn\":[\"h2\",\" http/1.1 \"]}");
	list = xj_str_list(v, "alpn");
	CHECK(list.n == 2 && !strcmp(list.v[0], "h2") && !strcmp(list.v[1], "http/1.1"));
	v = parse("{\"alpn\":\"h2, http/1.1\"}");
	list = xj_str_list(v, "alpn");
	CHECK(list.n == 2 && !strcmp(list.v[0], "h2") && !strcmp(list.v[1], "http/1.1"));
	v = parse("{\"v\":[\"a\",null,\"\",\"  \",\"b\"]}");
	list = xj_str_list(v, "v");
	CHECK(list.n == 2 && !strcmp(list.v[0], "a") && !strcmp(list.v[1], "b"));
	v = parse("{\"v\":\"a,,  ,b\"}");
	list = xj_str_list(v, "v");
	CHECK(list.n == 2 && !strcmp(list.v[0], "a") && !strcmp(list.v[1], "b"));
	v = parse("{\"v\":[1,true]}");
	list = xj_str_list(v, "v");
	CHECK(list.n == 2 && !strcmp(list.v[0], "1") && !strcmp(list.v[1], "true"));
	CHECK(xj_str_list(s, "absent").n == 0 && xj_str_list(s, "nul").n == 0 && xj_str_list(s, "o").n == 0);
	v = parse("{\"users\":[{\"id\":\"a\"},null,\"nope\",7,{\"id\":\"b\"}]}");
	objects = xj_obj_list(v, "users");
	CHECK(objects.n == 2);
	STREQ("a", xj_str(objects.v[0], "id"));
	STREQ("b", xj_str(objects.v[1], "id"));
	CHECK(objects.v[0] == xj_arr(v, "users")->v[0]);
	CHECK(xj_obj_list(s, "o").n == 0 && xj_obj_list(s, "absent").n == 0 && xj_obj_list(s, "nul").n == 0);
	CHECK(xj_obj(NULL, "k") == NULL && xj_arr(NULL, "k") == NULL);
	STREQ("", xj_str(NULL, "k"));
	STREQ("", xj_str_of(NULL, "a", "b", NULL));
	CHECK(xj_int(NULL, "k") == 0 && xj_long(NULL, "k") == 0);
	CHECK(!xj_bool(NULL, "k") && !xj_has(NULL, "k"));
	CHECK(xj_str_list(NULL, "k").n == 0 && xj_obj_list(NULL, "k").n == 0);
	STREQ("", xj_scalar(NULL));
	STREQ("raw", xj_scalar(j_str("raw")));
	STREQ("7", xj_scalar(j_int(7)));
	STREQ("false", xj_scalar(j_bool(0)));
	STREQ("", xj_scalar(j_obj()));
	STREQ("", xj_scalar(j_arr()));
	v = parse("{\"password\":\"  s3cr3t  \"}");
	STREQ("s3cr3t", xj_str(v, "password"));
	STREQ("  s3cr3t  ", xj_str_raw(v, "password"));
	v = parse("{\"a\":null}");
	STREQ("", xj_str_raw(v, "a"));
	STREQ("", xj_str_raw(v, "absent"));
	STREQ("", xj_str_raw(NULL, "a"));
	v = parse("{\"auth\":\"\",\"password\":\" pw \"}");
	STREQ(" pw ", xj_str_raw_of(v, "auth", "password", NULL));
}

static void test_ranges_and_keys(void)
{
	struct XRange r;
	Json *any, *headers, *o;
	GROUP("XrayStreamTest");
	CHECK(xr_parse("114", &r) && r.from == 114 && r.to == 114);
	STREQ("114", xr_render(&r));
	CHECK(xr_parse("114-514", &r));
	STREQ("114-514", xr_render(&r));
	CHECK(xr_parse("-114-514", &r) && r.from == -114 && r.to == 514);
	CHECK(xr_parse("514-114", &r));
	STREQ("114-514", xr_render(&r));
	CHECK(!xr_parse("114-514-999", &r));
	CHECK(!xr_parse("a-b", &r));
	memset(&r, 0, sizeof r);
	STREQ("", xr_render(&r));
	r.from = r.to = 0; r.set = 1;
	STREQ("", xr_render_nonzero(&r));

	GROUP("XrayKeysTest");
	any = parse("{\"Outbounds\":[{\"PROTOCOL\":\"vless\",\"Tag\":\"proxy\",\"Settings\":{\"VNext\":[{\"Address\":\"a.example.com\",\"Port\":443,\"Users\":[{\"ID\":\"id\",\"Encryption\":\"none\"}]}]},\"StreamSettings\":{\"Network\":\"ws\",\"SECURITY\":\"tls\",\"TLSSettings\":{\"serverNAME\":\"sni.example.com\"},\"wsSettings\":{\"PATH\":\"/p\",\"Headers\":{\"User-Agent\":\"UA\",\"X-CaSe\":\"yes\"}}}}],\"Observatory\":{\"SubjectSelector\":[\"proxy\"],\"probeUrl\":\"https://probe.example.com/\"}}");
	xk_canonicalize(any);
	CHECK(xj_arr(any, "outbounds") != NULL);
	o = xj_arr(any, "outbounds")->v[0];
	STREQ("vless", xj_str(o, "protocol"));
	STREQ("proxy", xj_str(o, "tag"));
	STREQ("id", xj_str(xj_arr(xj_arr(xj_obj(o, "settings"), "vnext")->v[0], "users")->v[0], "id"));
	CHECK(xj_int(xj_arr(xj_obj(o, "settings"), "vnext")->v[0], "port") == 443);
	STREQ("sni.example.com", xj_str(xj_obj(xj_obj(o, "streamSettings"), "tlsSettings"), "serverName"));
	STREQ("/p", xj_str(xj_obj(xj_obj(o, "streamSettings"), "wsSettings"), "path"));
	headers = xj_obj(xj_obj(xj_obj(o, "streamSettings"), "wsSettings"), "headers");
	STREQ("UA", j_opt_str(headers, "User-Agent", ""));
	STREQ("yes", j_opt_str(headers, "X-CaSe", ""));
	CHECK(j_get(headers, "useragent") == NULL);
	STREQ("https://probe.example.com/", xj_str(xj_obj(any, "observatory"), "probeURL"));
	any = parse("{\"PORT\":1,\"port\":2,\"SeEd\":\"a\",\"seed\":\"b\"}");
	xk_canonicalize(any);
	CHECK(xj_int(any, "port") == 2);
	STREQ("b", xj_str(any, "seed"));
	CHECK(j_get(any, "PORT") != NULL && j_get(any, "SeEd") != NULL);
	any = parse("{\"headers\":{\"User-Agent\":\"UA\"},\"hosts\":{\"ExAmple\":\"1.2.3.4\"},"
		"\"attrs\":{\"KeY\":\"V\"},\"levels\":{\"LeVeL\":1}}");
	xk_canonicalize(any);
	CHECK(j_get(xj_obj(any, "headers"), "User-Agent") != NULL);
	CHECK(j_get(xj_obj(any, "hosts"), "ExAmple") != NULL);
	CHECK(j_get(xj_obj(any, "attrs"), "KeY") != NULL);
	CHECK(j_get(xj_obj(any, "levels"), "LeVeL") != NULL);
}

static void test_conditions_ports_dns(void)
{
	struct XName n;
	struct XAddress a;
	struct RulePorts p;
	struct XDnsAddr d;
	size_t i;
	const char *regex_bad[] = {"", "(((", "a**", "[abc", "a{2", "a++", "(?<=a)b", "\\1", NULL};
	GROUP("XrayConditionsTest");
	n = xc_name("xample"); CHECK(n.kind == XN_KEYWORD); STREQ("xample", n.value);
	n = xc_name("full:a.test"); CHECK(n.kind == XN_EXACT); STREQ("a.test", n.value);
	n = xc_name("domain:a.test"); CHECK(n.kind == XN_SUFFIX); STREQ("a.test", n.value);
	n = xc_name("keyword:ab"); CHECK(n.kind == XN_KEYWORD); STREQ("ab", n.value);
	n = xc_name("geosite:google"); CHECK(n.kind == XN_GEOSITE); STREQ("google", n.value);
	n = xc_name("regexp:^a.*$"); CHECK(n.kind == XN_PATTERN); STREQ("^a.*$", n.value);
	CHECK(xc_name("ext:geosite.dat:cn").kind == XN_EXTERNAL);
	CHECK(xc_name("").kind == XN_UNUSABLE && xc_name("full:").kind == XN_UNUSABLE);
	CHECK(xc_name("regexp:(((").kind == XN_UNUSABLE);
	CHECK(xc_address("not-an-address").kind == XA_UNUSABLE);
	CHECK(xc_address("999.999.999.999/33").kind == XA_UNUSABLE);
	CHECK(xc_address("10.0.0.0/64").kind == XA_UNUSABLE);
	a = xc_address("10.0.0.0"); CHECK(a.kind == XA_CIDR); STREQ("10.0.0.0/32", a.value);
	a = xc_address("2001:db8::1"); CHECK(a.kind == XA_CIDR); STREQ("2001:db8::1/128", a.value);
	a = xc_address("192.168.0.0/16"); CHECK(a.kind == XA_CIDR); STREQ("192.168.0.0/16", a.value);
	a = xc_address("geoip:cn"); CHECK(a.kind == XA_COUNTRY); STREQ("cn", a.value);
	a = xc_address("geoip:!cn"); CHECK(a.kind == XA_NOT_COUNTRY); STREQ("cn", a.value);
	CHECK(xc_address("geoip:private").kind == XA_PRIVATE);
	CHECK(xc_address("geoip:!private").kind == XA_NOT_PRIVATE);
	CHECK(xc_address("geoip:").kind == XA_UNUSABLE && xc_address("geoip:!").kind == XA_UNUSABLE);
	CHECK(xc_usable_regex("^a.*$") && xc_usable_regex("a(b|c)+"));
	for (i = 0; regex_bad[i]; i++) CHECK(!xc_usable_regex(regex_bad[i]));

	GROUP("RulePortsTest");
	p = xc_rule_ports(parse("\"0-65535,0\""));
	CHECK(p.singles.n == 1 && p.singles.v[0] == 0);
	CHECK(p.ranges.n == 1 && p.ranges.lo[0] == 0 && p.ranges.hi[0] == 65535);
	p = xc_rule_ports(parse("\"443,70000,abc,8000-100\""));
	CHECK(p.singles.n == 1 && p.singles.v[0] == 443 && p.ranges.n == 0);
	CHECK(p.dropped.n == 3 && list_has(&p.dropped, "70000") && list_has(&p.dropped, "abc") && list_has(&p.dropped, "8000-100"));
	p = xc_rule_ports(parse("[\"443\",\"70000\",\"abc\",\"8000-100\"]"));
	CHECK(p.singles.n == 1 && p.singles.v[0] == 443 && p.ranges.n == 0 && p.dropped.n == 3);

	GROUP("XrayDnsAddressTest");
	d = xd_parse("8.8.8.8"); CHECK(d.kind == XD_REMOTE); STREQ("udp", d.scheme); STREQ("8.8.8.8", d.host); CHECK(!d.has_port);
	d = xd_parse("8.8.8.8:5353"); CHECK(d.has_port && d.port == 5353);
	d = xd_parse("https://1.1.1.1/dns-query"); CHECK(d.kind == XD_REMOTE); STREQ("https", d.scheme); STREQ("dns-query", d.path);
	{
		const char *forms[] = {"h3://1.1.1.1/dns-query", "http3://1.1.1.1/dns-query",
			"https3://1.1.1.1/dns-query", "https+h3://1.1.1.1/dns-query", NULL};
		for (i = 0; forms[i]; i++) { d = xd_parse(forms[i]); CHECK(d.kind == XD_REMOTE); STREQ("h3", d.scheme); }
	}
	CHECK(xd_parse("localhost").kind == XD_LOCAL);
	CHECK(xd_parse("fakedns").kind == XD_FAKEDNS);
	CHECK(xd_parse("rcode://success").kind == XD_NONE);
	CHECK(xd_parse("").kind == XD_NONE && xd_parse("nonsense://x").kind == XD_NONE);
	d = xd_parse("dhcp://auto"); CHECK(d.kind == XD_DHCP); STREQ("", d.iface);
	d = xd_parse("dhcp://eth0"); CHECK(d.kind == XD_DHCP); STREQ("eth0", d.iface);
	d = xd_parse("https+local://1.1.1.1/dns-query"); CHECK(d.direct && d.kind == XD_REMOTE);
	CONTAINS(xd_dropped_reason("h2c://dns.example/dns-query"), "cleartext HTTP/2");
}

static char *deep_brackets(int count)
{
	struct Buf b = {0,0,0};
	int i;
	for (i = 0; i < count; i++) bputc(&b, '[');
	for (i = 0; i < count; i++) bputc(&b, ']');
	return b.p;
}

static void test_depth_ip(void)
{
	int i;
	const char *good4[] = {"0.0.0.0", "255.255.255.255", "192.168.1.1", "1.2.3.4", NULL};
	const char *bad4[] = {"01.2.3.4", "010.1.1.1", "1.2.3.04", "1.2.3", "1.2.3.4.5",
		"1.2.3.", ".1.2.3", "1..2.3", "256.1.1.1", "1.2.3.-1", "1.2.3.a", "", NULL};
	const char *good6[] = {"::", "::1", "1::", "fe80::1", "2001:db8::1",
		"1:2:3:4:5:6:7:8", "0:0:0:0:0:0:0:0", "FFFF:FFFF:FFFF:FFFF:FFFF:FFFF:FFFF:FFFF",
		"1::8", "1:2::8", "1:2:3::8", "1:2:3:4::8", "1:2:3:4:5::8", "1:2:3:4:5:6::8",
		"1:2:3:4:5:6:7::", "::2:3:4:5:6:7:8", "::ffff:1.2.3.4", "0:0:0:0:0:ffff:1.2.3.4",
		"::1.2.3.4", "64:ff9b::1.2.3.4", "1:2:3:4:5:6:1.2.3.4", "1:2:3::5:6:1.2.3.4",
		"fe80::1%eth0", "fe80::1%25eth0", "2001:db8::1%1", "::%eth0", "1::%", NULL};
	const char *bad6[] = {"::1:2:3:4:5:6:7:8", "1:2:3:4:5:6:7:8::", "1:2:3:4:5::6:1.2.3.4",
		"1:2:3:4::5:6:1.2.3.4", "1:2:3:4:5:6:7:8:9", "1:2:3:4:5:6:7", "1::2::3",
		"2001:db8:::1", "2001::db8::1", ":::", ":1:2:3:4:5:6:7", "1:2:3:4:5:6:7:",
		"12345::", "gggg::1", "-1::", "::ffff:1.2.3.4.5", "::ffff:256.1.1.1",
		"::ffff:01.2.3.4", "%eth0", "", "1.2.3.4", "[::1]", NULL};
	struct CvHostPort hp;
	struct UniqueNames used = {0};
	GROUP("JsonDepthTest");
	CHECK(XRAY_JSON_MAX_DEPTH >= 120);
	CHECK(!cv_json_depth_exceeds("{\"outbounds\":[{\"settings\":{\"vnext\":[{\"users\":[{}]}]}}]}", XRAY_JSON_MAX_DEPTH));
	{
		struct Buf b = {0,0,0};
		bputs(&b, "{\"routing\":{\"rules\":[");
		for (i = 1; i <= 10000; i++) { if (i > 1) bputc(&b, ','); bputs(&b, fmt("{\"outboundTag\":\"o%d\"}", i)); }
		bputs(&b, "]}}");
		CHECK(!cv_json_depth_exceeds(b.p, 4) && cv_json_depth_exceeds(b.p, 3));
	}
	CHECK(cv_json_depth_exceeds(deep_brackets(10000), XRAY_JSON_MAX_DEPTH));
	CHECK(cv_json_depth_exceeds(fmt("{\"a\": /* \" */ %s}", deep_brackets(400)), XRAY_JSON_MAX_DEPTH));
	CHECK(cv_json_depth_exceeds(fmt("{\"a\": 1, # \"\n \"b\": %s}", deep_brackets(400)), XRAY_JSON_MAX_DEPTH));
	CHECK(cv_json_depth_exceeds(fmt("{\"a\": 1, // \"\n \"b\": %s}", deep_brackets(400)), XRAY_JSON_MAX_DEPTH));
	CHECK(cv_json_depth_exceeds(fmt("{\"a\":'\"',\"b\":%s}", deep_brackets(400)), XRAY_JSON_MAX_DEPTH));
	CHECK(cv_json_depth_exceeds(fmt("{\"a\":ab\"cd,\"b\":%s}", deep_brackets(400)), XRAY_JSON_MAX_DEPTH));
	CHECK(!cv_json_depth_exceeds("{\"a\":\"[[[[[[[\"}", 1) && cv_json_depth_exceeds("{\"a\":\"[[[[[[[\"}", 0));
	CHECK(!cv_json_depth_exceeds("{\"a\":\"\\\"[[[[[\"}", 1));
	CHECK(!cv_json_depth_exceeds("{\"a\":'[[[[['}", 1));
	CHECK(!cv_json_depth_exceeds("{\"a\":\"x\\\\\", \"b\":\"[[[\"}", 1));
	{
		const char *malformed[] = {"\\", "\f", "\\\\\\", "{\\", "[\f", "{'", "\"", "/*", "/", "#", NULL};
		for (i = 0; malformed[i]; i++) (void)cv_json_depth_exceeds(malformed[i], 0);
	}
	CHECK(!cv_json_depth_exceeds("", 0));
	CHECK(!cv_json_depth_exceeds("}]}]{[", 2) && cv_json_depth_exceeds("}]}]{[", 1));
	CHECK(!cv_json_depth_exceeds("[a\r]", 1));
	STREQ("text follows the closing bracket", cv_json_problem("{} x"));
	CHECK(cv_json_problem("{}") == NULL);
	STREQ("{\"a\":\"//not comment\",\"b\":[1,2]}", cv_strip_json_comments("{/*x*/\"a\":\"//not comment\",\"b\":[1,2,],}"));
	CHECK(cv_is_whole_json("{\"a\":1}") && !cv_is_whole_json("{\"a\":1} trailing"));

	GROUP("IpLiteralTest");
	for (i = 0; good4[i]; i++) CHECK(cv_parse_inet4(good4[i]));
	for (i = 0; bad4[i]; i++) CHECK(!cv_parse_inet4(bad4[i]));
	for (i = 0; good6[i]; i++) CHECK(cv_parse_inet6(good6[i]));
	CHECK(cv_parse_inet6("::1:2:3:4:5:6:7"));
	for (i = 0; bad6[i]; i++) CHECK(!cv_parse_inet6(bad6[i]));
	CHECK(cv_is_ip_literal("1.2.3.4") && cv_is_ip_literal("::1") && cv_is_ip_literal("fe80::1%eth0"));
	CHECK(!cv_is_ip_literal("example.com") && !cv_is_ip_literal("geosite:ads") && !cv_is_ip_literal(NULL));
	hp = cv_split_host_port("a.example.com:443"); STREQ("a.example.com", hp.host); CHECK(hp.has_port && hp.port == 443);
	hp = cv_split_host_port("a.example.com"); STREQ("a.example.com", hp.host); CHECK(!hp.has_port);
	hp = cv_split_host_port("[2001:db8::1]:443"); STREQ("2001:db8::1", hp.host); CHECK(hp.has_port && hp.port == 443);
	hp = cv_split_host_port("[2001:db8::1]"); STREQ("2001:db8::1", hp.host); CHECK(!hp.has_port);
	hp = cv_split_host_port("2001:db8::1"); STREQ("2001:db8::1", hp.host); CHECK(!hp.has_port);
	hp = cv_split_host_port(""); STREQ("", hp.host); CHECK(!hp.has_port);
	hp = cv_split_host_port("a.example.com:http"); STREQ("a.example.com:http", hp.host); CHECK(!hp.has_port);
	STREQ("n", un_take(&used, "n"));
	STREQ("n #2", un_take(&used, "n"));
	STREQ("n #3", un_take(&used, "n"));
	STREQ("n (7)", un_take(&used, "n (7)"));
	STREQ(cv_canonical_ip("fd00::2"), cv_canonical_ip("FD00:0:0:0:0:0:0:0002"));
	STREQ(cv_canonical_ip("::ffff:1.2.3.4"), cv_canonical_ip("::FFFF:102:304"));
	CHECK(strcmp(cv_canonical_ip("1.2.3.4"), cv_canonical_ip("::ffff:1.2.3.4")) != 0);
	CHECK(strcmp(cv_canonical_ip("fe80::1%eth0"), cv_canonical_ip("fe80::1%eth1")) != 0);
	STREQ("1.2.3.4", cv_canonical_ip("1.2.3.4"));
	CHECK(cv_canonical_ip("example.com") == NULL && cv_canonical_ip("01.2.3.4") == NULL);
	CHECK(xs_same_name_sent("bücher.example", "xn--bcher-kva.example"));
	CHECK(xs_same_name_sent("H.Example.COM.", "h.example.com"));
}

static char *yaml_value(const char *text, int flow)
{
	struct YVal *m = y_map(), *v = flow ? y_seq(1) : NULL;
	char *out, *end;
	if (flow) ys_push(v, y_str(text));
	ym_set(m, "k", flow ? v : y_str(text));
	out = yaml_encode(m);
	CHECK(!strncmp(out, "k: ", 3));
	out += 3;
	end = out + strlen(out);
	if (end > out && end[-1] == '\n') end[-1] = 0;
	return out;
}

static int no_escaped_content(const char *yaml)
{
	const char *p = strchr(yaml, '\n');
	if (!p) return 1;
	p++;
	while (*p) {
		if (*p != '\n' && *p != ' ' && *p != '#') return 0;
		p = strchr(p, '\n');
		if (!p) break;
		p++;
	}
	return 1;
}

static int trailing_space(const char *text)
{
	const char *p = text;
	while (*p) {
		const char *e = strchr(p, '\n');
		size_t n = e ? (size_t)(e-p) : strlen(p);
		if (n && (p[n-1] == ' ' || p[n-1] == '\t')) return 1;
		if (!e) break;
		p = e + 1;
	}
	return 0;
}

static void test_yaml(void)
{
	struct YVal *entry, *seq, *doc, *inner, *outer;
	char *out;
	GROUP("YamlQuotingTest");
	STREQ("'2024-01-01'", yaml_value("2024-01-01", 0));
	STREQ("'2024-1-1'", yaml_value("2024-1-1", 0));
	STREQ("'2002-12-14'", yaml_value("2002-12-14", 0));
	STREQ("'2001-12-14t21:59:43.10-05:00'", yaml_value("2001-12-14t21:59:43.10-05:00", 0));
	STREQ("'1_000'", yaml_value("1_000", 0));
	STREQ("'12345678901234567890'", yaml_value("12345678901234567890", 0));
	STREQ("'99999999999999999999999999'", yaml_value("99999999999999999999999999", 0));
	STREQ("'0x1f'", yaml_value("0x1f", 0));
	STREQ("'0o17'", yaml_value("0o17", 0));
	STREQ("'0b1011'", yaml_value("0b1011", 0));
	STREQ("'0123'", yaml_value("0123", 0));
	STREQ("\"\\x85\"", yaml_value("\xc2\x85", 0));
	STREQ("\"\\u2028\"", yaml_value("\xe2\x80\xa8", 0));
	STREQ("\"\\u2029\"", yaml_value("\xe2\x80\xa9", 0));
	STREQ("a,b", yaml_value("a,b", 0));
	STREQ("['a,b']", yaml_value("a,b", 1));
	STREQ("a[b", yaml_value("a[b", 0));
	STREQ("['a[b']", yaml_value("a[b", 1));
	STREQ("['a?b']", yaml_value("a?b", 1));
	STREQ("'<<'", yaml_value("<<", 0));
	STREQ("h2", yaml_value("h2", 0));
	STREQ("http/1.1", yaml_value("http/1.1", 0));
	STREQ("chrome", yaml_value("chrome", 0));
	STREQ("www.cloudflare.com", yaml_value("www.cloudflare.com", 0));
	STREQ("xtls-rprx-vision", yaml_value("xtls-rprx-vision", 0));
	STREQ("[h2]", yaml_value("h2", 1));
	STREQ("'12:34:56'", yaml_value("12:34:56", 0));

	GROUP("YamlCommentTest");
	entry = y_map(); ym_set_string(entry, "name", "n"); ym_set_string(entry, "type", "url-test");
	seq = y_seq(0); ys_push(seq, y_commented("Xray balancer \"a\rinjected: value\", strategy random", entry));
	doc = y_map(); ym_set(doc, "proxy-groups", seq); out = yaml_encode(doc);
	CHECK(no_escaped_content(out)); NOT_CONTAINS(out, "\ninjected");
	{
		const char *br[] = {"\xc2\x85", "\xe2\x80\xa8", "\xe2\x80\xa9", NULL};
		int i;
		for (i = 0; br[i]; i++) {
			entry = y_map(); ym_set_string(entry, "name", "n"); ym_set_string(entry, "type", "url-test");
			seq = y_seq(0); ys_push(seq, y_commented(fmt("tag%sinjected: value", br[i]), entry));
			doc = y_map(); ym_set(doc, "proxy-groups", seq); out = yaml_encode(doc);
			CHECK(no_escaped_content(out));
		}
	}
	entry = y_map(); ym_set_string(entry, "name", "n"); ym_set_string(entry, "type", "url-test");
	seq = y_seq(0); ys_push(seq, y_commented("first\nsecond", entry));
	doc = y_map(); ym_set(doc, "proxy-groups", seq); out = yaml_encode(doc);
	CONTAINS(out, "# first"); CONTAINS(out, "# second"); CHECK(no_escaped_content(out));
	entry = y_map(); ym_set_string(entry, "name", "n");
	seq = y_seq(0); ys_push(seq, y_commented("tag\0with\acontrol", entry));
	doc = y_map(); ym_set(doc, "proxy-groups", seq); out = yaml_encode(doc);
	/* C strings end at NUL; exercise the remaining control in a separate comment. */
	CONTAINS(out, "# tag");
	entry = y_map(); ym_set_string(entry, "name", "n");
	seq = y_seq(0); ys_push(seq, y_commented("tagwith\acontrol", entry));
	doc = y_map(); ym_set(doc, "proxy-groups", seq); out = yaml_encode(doc);
	CONTAINS(out, "# tagwithcontrol");
	entry = y_map(); ym_set_string(entry, "name", "n");
	seq = y_seq(0); ys_push(seq, y_commented("Xray balancer \"bal\", strategy leastPing", entry));
	doc = y_map(); ym_set(doc, "proxy-groups", seq); out = yaml_encode(doc);
	CONTAINS(out, "# Xray balancer \"bal\", strategy leastPing");
	inner = y_seq(0); ys_push(inner, y_commented("why", y_str("member-a"))); ys_push(inner, y_str("member-b"));
	outer = y_seq(0); ys_push(outer, inner);
	doc = y_map(); ym_set(doc, "groups", outer); out = yaml_encode(doc);
	CONTAINS(out, "# why"); CONTAINS(out, "- member-a"); CONTAINS(out, "- member-b"); CHECK(!trailing_space(out));
	inner = y_seq(0); ys_push(inner, y_str("member-a")); ys_push(inner, y_commented("later", y_str("member-b")));
	outer = y_seq(0); ys_push(outer, inner);
	doc = y_map(); ym_set(doc, "groups", outer); out = yaml_encode(doc);
	STREQ("groups:\n  - - member-a\n    # later\n    - member-b\n", out);
}

static char *url_b64(const char *std, int strip_padding)
{
	char *p, *out = xdup(std);
	for (p = out; *p; p++) { if (*p == '+') *p = '-'; else if (*p == '/') *p = '_'; }
	if (strip_padding) {
		size_t n = strlen(out);
		while (n && out[n-1] == '=') out[--n] = 0;
	}
	return out;
}

static char *wrap_at(const char *text, size_t width, const char *eol)
{
	struct Buf b = {0,0,0};
	size_t n = strlen(text), i;
	for (i = 0; i < n; i += width) {
		size_t take = n-i < width ? n-i : width;
		bput(&b, text+i, take); bputs(&b, eol);
	}
	return b.p;
}

static void test_base64(void)
{
	const char *body = "{\"remarks\":\"N\",\"outbounds\":[{\"protocol\":\"vless\"}]}";
	const char *long_body = "{\"remarks\":\"NNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNN\",\"outbounds\":[]}";
	char *std = cv_b64_encode_plain(body), *long_std = cv_b64_encode_plain(long_body);
	char *raw, *url, *wrapped, *encoded;
	struct CvB64 w;
	int i;
	GROUP("Base64BodyTest");
	CHECK(cv_b64_unwrap(std, &w)); STREQ(body, w.decoded); CHECK(!w.url_safe && w.had_padding);
	raw = xdup(std);
	{ size_t n = strlen(raw); while (n && raw[n-1] == '=') raw[--n] = 0; }
	CHECK(cv_b64_unwrap(raw, &w)); STREQ(body, w.decoded); CHECK(!w.had_padding);
	url = url_b64(std, 0); CHECK(cv_b64_unwrap(url, &w)); STREQ(body, w.decoded);
	url = url_b64(std, 1); CHECK(cv_b64_unwrap(url, &w)); STREQ(body, w.decoded);
	wrapped = wrap_at(long_std, 76, "\n"); CHECK(cv_b64_unwrap(wrapped, &w)); STREQ(long_body, w.decoded); CHECK(w.had_newlines && !w.had_crlf);
	wrapped = wrap_at(long_std, 64, "\r\n"); CHECK(cv_b64_unwrap(wrapped, &w)); STREQ(long_body, w.decoded); CHECK(w.had_newlines && w.had_crlf);
	CHECK(!cv_b64_unwrap("abcd-efg+hij_klm/nop", &w));
	CHECK(!cv_b64_unwrap("just a line of text that is long enough", &w));
	{
		unsigned char noise[64];
		for (i = 0; i < 64; i++) noise[i] = (unsigned char)(i*7+0x80);
		CHECK(!cv_b64_unwrap(cv_b64_encode_std(noise, sizeof noise), &w));
	}
	CHECK(cv_b64_unwrap(cv_b64_encode_plain("#profile-title: Name VPN\n#change-user-agent: xray\n{\"outbounds\":[]}"), &w));
	CHECK(!cv_b64_unwrap(cv_b64_encode_plain("#profile-title: Name VPN\n#change-user-agent: xray\n"), &w));

	GROUP("Base64ResultTest");
	for (i = 0; i < 61; i++) {
		struct Buf b = {0,0,0};
		int j;
		bputs(&b, "{\"remarks\":\"S");
		for (j = 0; j < i; j++) bputs(&b, "\xc3\xbf");
		bputs(&b,"\",\"outbounds\":[]}");
		std = cv_b64_encode_plain(b.p);
		if (strpbrk(std, "+/")) { body = b.p; break; }
	}
	CHECK(i < 61);
	std = cv_b64_encode_plain(body); url = url_b64(std, 1);
	CHECK(cv_b64_unwrap(url, &w)); CHECK(w.url_safe && !w.had_padding);
	encoded = cv_b64_encode_like(body, &w);
	CHECK(strpbrk(encoded, "-_") && !strpbrk(encoded, "+/"));
	CHECK(encoded[strlen(encoded)-1] != '=');
	CHECK(cv_b64_unwrap(std, &w)); CHECK(!w.url_safe && w.had_padding);
	encoded = cv_b64_encode_like(body, &w); CHECK(strpbrk(encoded, "+/") != NULL);
	wrapped = wrap_at(long_std, 76, "\r\n");
	CHECK(cv_b64_unwrap(wrapped, &w)); STREQ(long_body, w.decoded);
	encoded = cv_b64_encode_like(long_body, &w); CONTAINS(encoded, "\r\n"); CHECK(!trailing_space(encoded));
	CHECK(cv_b64_unwrap(encoded, &w)); STREQ(long_body, w.decoded);
	std = cv_b64_encode_plain(body);
	wrapped = fmt("%s\r\n", std); CHECK(cv_b64_unwrap(wrapped, &w));
	CHECK(w.had_trailing_crlf && w.had_trailing_newline);
	encoded = cv_b64_encode_like(body, &w); CHECK(!strcmp(encoded + strlen(encoded)-2, "\r\n"));
}

static Json *stream_with_mask(const char *mask)
{
	return parse(fmt("{\"network\":\"hysteria\",\"finalmask\":{\"udp\":[{\"type\":\"udphop\",\"settings\":%s}]}}", mask));
}

static void test_masks(void)
{
	struct UdpHop h;
	struct KcpMask k;
	Json *s, *o;
	GROUP("UdpHopMaskTest");
	s = stream_with_mask("{\"mode\":\"intervalRemote\",\"remotePorts\":\"20000-30000\",\"interval\":\"5\"}");
	CHECK(xs_udp_hop_mask(s, &h)); STREQ("20000-30000", h.remote_ports); STREQ("5", h.interval);
	s = stream_with_mask("{\"mode\":\"intervalLocal\",\"interval\":\"30\"}");
	CHECK(xs_udp_hop_mask(s, &h)); STREQ("", h.remote_ports); CHECK(notes_have(&h, "intervalLocal"));
	s = stream_with_mask("{\"mode\":\"perConnRemote\",\"remotePorts\":\"20000-30000\"}");
	CHECK(xs_udp_hop_mask(s, &h)); STREQ("20000-30000", h.remote_ports); CHECK(notes_have(&h, "perConnRemote"));
	s = stream_with_mask("{\"mode\":\"intervalRemote\",\"remotePorts\":\"20000-30000\",\"remoteIPs\":[\"1.2.3.4\"]}");
	CHECK(xs_udp_hop_mask(s, &h)); CHECK(notes_have(&h, "remoteIPs"));
	{
		const char *bad[] = {"{\"remotePorts\":\"20000-30000\"}",
			"{\"mode\":\"intervalRemote, intervalLocal\",\"remotePorts\":\"20000-30000\"}",
			"{\"mode\":\"hop\",\"remotePorts\":\"20000-30000\"}", NULL};
		const char *why[] = {"names no mode", "names the mode \" intervallocal\"", "names the mode \"hop\""};
		int i;
		for (i = 0; bad[i]; i++) {
			o = parse(fmt("{\"protocol\":\"hysteria\",\"streamSettings\":%s}", j_compact(stream_with_mask(bad[i]))));
			CONTAINS(xs_mask_refusal(o, 1), why[i]);
		}
	}
	o = parse("{\"protocol\":\"vless\",\"streamSettings\":{\"network\":\"kcp\",\"finalmask\":{\"udp\":[{\"type\":\"udphop\",\"settings\":{\"mode\":\"intervalRemote\",\"remotePorts\":\"20000-30000\"}}]}}}");
	CONTAINS(xs_finalmask_refusal(o), "server ports in remotePorts alone");
	o = parse(fmt("{\"protocol\":\"hysteria\",\"streamSettings\":%s}", j_compact(stream_with_mask("{\"mode\":\"intervalRemote\",\"remotePorts\":\"20000-30000\",\"interval\":\"3\"}"))));
	CONTAINS(xs_mask_refusal(o, 1), "has the interval \"3\"");
	o = parse(fmt("{\"protocol\":\"hysteria\",\"streamSettings\":%s}", j_compact(stream_with_mask("{\"mode\":\"intervalRemote\",\"remotePorts\":\"20000-30000\",\"remoteIPs\":[\"not-an-ip\"]}"))));
	CONTAINS(xs_mask_refusal(o, 1), "remote IP \"not-an-ip\"");
	GROUP("MkcpMaskTest");
	s = parse("{\"network\":\"kcp\",\"finalmask\":{\"udp\":[{\"type\":\"header-wechat\"},{\"type\":\"mkcp-aes128gcm\",\"settings\":{\"password\":\"s3cret\"}}]}}");
	k = xs_kcp_mask(s); STREQ("s3cret", k.seed); STREQ("wechat-video", k.header_type); CHECK(!k.refusal && !k.unlike);
	s = parse("{\"network\":\"kcp\",\"finalmask\":{\"udp\":[{\"type\":\"mkcp-legacy\",\"settings\":{\"value\":\"s3cret\"}},{\"type\":\"mkcp-legacy\",\"settings\":{\"header\":\"wechat\"}}]}}");
	k = xs_kcp_mask(s); STREQ("s3cret", k.seed); STREQ("wechat-video", k.header_type); CHECK(k.several_legacy && !k.refusal);
	s = parse("{\"network\":\"kcp\",\"finalmask\":{\"udp\":[{\"type\":\"mkcp-aes128gcm\",\"settings\":{\"password\":\"s3cret\"}},{\"type\":\"header-wechat\"}]}}");
	k = xs_kcp_mask(s); CONTAINS(k.unlike, "puts the mKCP header under the seed");
	s = parse("{\"network\":\"kcp\",\"finalmask\":{\"udp\":[{\"type\":\"header-srtp\"}]}}");
	k = xs_kcp_mask(s); CONTAINS(k.unlike, "with no seed or original mask under it");
	s = parse("{\"network\":\"kcp\",\"kcpSettings\":{\"seed\":\"\"}}");
	k = xs_kcp_mask(s); CHECK(k.blank_seed && k.stated); STREQ("", k.seed);
	s = parse("{\"network\":\"kcp\",\"finalmask\":{\"udp\":[{\"type\":\"mkcp-aes128gcm\"}]}}");
	k = xs_kcp_mask(s); CHECK(k.blank_seed && k.in_finalmask);
	s = parse("{\"network\":\"kcp\",\"kcpSettings\":{\"header\":{\"type\":\"dns\"}}}");
	k = xs_kcp_mask(s); CHECK(!k.refusal); STREQ("dns", k.header_type);
	s = parse("{\"network\":\"kcp\",\"finalmask\":{\"udp\":[{\"type\":\"header-foo\"},{\"type\":\"mkcp-original\"}]}}");
	k = xs_kcp_mask(s); CONTAINS(k.refusal, "header \"foo\"");
	s = parse("{\"network\":\"kcp\",\"finalmask\":{\"udp\":[{\"type\":\"mkcp-legacy\"},{\"type\":\"header-srtp\"}]}}");
	k = xs_kcp_mask(s); CONTAINS(k.refusal, "two Xray generations");
	s = parse("{\"network\":\"kcp\",\"kcpSettings\":{\"header\":{\"type\":\"wechat\"}}}");
	k = xs_kcp_mask(s); CONTAINS(k.refusal, "header \"wechat\"");
	s = parse("{\"network\":\"kcp\",\"kcpSettings\":{\"header\":null}}");
	k = xs_kcp_mask(s); CONTAINS(k.refusal, "no object");
	s = parse("{\"network\":\"kcp\",\"finalmask\":{\"udp\":[{\"type\":\"MKCP-Legacy\",\"settings\":{\"value\":\"s3cret\"}}]}}");
	k = xs_kcp_mask(s); STREQ("s3cret", k.seed);
	s = parse("{\"network\":\"kcp\",\"finalmask\":{\"udp\":[{\"type\":\"Header-SRTP\"},{\"type\":\"MKCP-Original\"}]}}");
	k = xs_kcp_mask(s); STREQ("srtp", k.header_type);

	GROUP("SIP003 plugin readers");
	o = parse("{\"plugin\":\"obfs\",\"plugin_opts\":\"mode=http;host=a.example\"}");
	{
		struct ServerPlugin p = xs_server_plugin_of(o);
		CHECK(p.present); STREQ("obfs-local", p.name); STREQ("http", sip_get(&p.options, "obfs")); STREQ("a.example", sip_get(&p.options, "obfs-host"));
		xs_plugin_own_defaults(&p); STREQ("a.example", sip_get(&p.options, "obfs-host"));
	}
	o = parse("{\"plugin\":\"v2ray-plugin\",\"pluginOpts\":{\"tls\":true,\"cert\":\"local.pem\"}}");
	{
		struct ServerPlugin p = xs_server_plugin_of(o);
		CHECK(p.present && !p.refusal); CHECK(sip_has(&p.options, "tls")); CHECK(!sip_has(&p.options, "cert")); CHECK(list_has(&p.notes, "cert file"));
		xs_plugin_own_defaults(&p); STREQ("cloudfront.com", sip_get(&p.options, "host"));
	}
}

static char *raw_url_bytes(const unsigned char *bytes, size_t n)
{
	return url_b64(cv_b64_encode_std(bytes, n), 1);
}

static void test_vless_encryption(void)
{
	char key[44];
	struct Buf b = {0,0,0};
	unsigned char bytes[1184];
	char *mlkem;
	GROUP("XrayFormsTest: VLESS encryption");
	memset(key, 'A', 43); key[43] = 0;
	bputs(&b, "mlkem768x25519plus.native.1rtt.100-35-35."); bputs(&b, key);
	ACCEPTS(xs_encryption_refusal(b.p));
	ACCEPTS(xs_encryption_refusal(fmt("mlkem768x25519plus.native.1rtt..%s", key)));
	REFUSES(xs_encryption_refusal(fmt("mlkem768x25519plus.native.1rtt.%s.100-35-35", key)));
	ACCEPTS(xs_encryption_refusal(fmt("mlkem768x25519plus.native.1rtt.100-35-35.99999999999-1-1.%s", key)));
	REFUSES(xs_encryption_refusal(fmt("mlkem768x25519plus.native.1rtt.\xd9\xa1\xd9\xa0\xd9\xa0-35-35.%s", key)));
	CONTAINS(xs_encryption_refusal(fmt("mlkem768x25519plus.native.1rtt.90-35.%s", key)),
		"has a padding \"90-35\" that is not three numbers a-b-c");
	CONTAINS(xs_encryption_refusal(fmt("mlkem768x25519plus.native.1rtt.99-35-35.%s", key)),
		"has a first padding \"99-35-35\" below the 100-35-35 it must reach");
	REFUSES(xs_encryption_refusal(fmt("mlkem768x25519plus.native.1rtt.100-35-35.0-0-0.0-2147483647-2147483647.0-0-0.0-2147483647-2147483647.%s", key)));
	ACCEPTS(xs_encryption_refusal(fmt("mlkem768x25519plus.native.1rtt.100-35-35.0-0-0.0-65518-1.%s", key)));
	REFUSES(xs_encryption_refusal(fmt("mlkem768x25519plus.native.1rtt.100-35-35.0-0-0.0-65519-1.%s", key)));
	memset(bytes, 0, sizeof bytes);
	bytes[0] = 0x00; bytes[1] = 0x0d; bytes[2] = 0x00; mlkem = raw_url_bytes(bytes, sizeof bytes);
	ACCEPTS(xs_encryption_refusal(fmt("mlkem768x25519plus.native.1rtt.100-35-35.%s", mlkem)));
	bytes[0] = 0x01; mlkem = raw_url_bytes(bytes, sizeof bytes);
	REFUSES(xs_encryption_refusal(fmt("mlkem768x25519plus.native.1rtt.100-35-35.%s", mlkem)));
	memset(bytes, 0, sizeof bytes); bytes[2] = 0xd0; mlkem = raw_url_bytes(bytes, sizeof bytes);
	ACCEPTS(xs_encryption_refusal(fmt("mlkem768x25519plus.native.1rtt.100-35-35.%s", mlkem)));
	bytes[1] = 0x10; mlkem = raw_url_bytes(bytes, sizeof bytes);
	REFUSES(xs_encryption_refusal(fmt("mlkem768x25519plus.native.1rtt.100-35-35.%s", mlkem)));
}

static void test_hysteria(void)
{
	struct HopInterval h;
	struct HopPorts p;
	char *note;
	size_t i;
	GROUP("XrayHysteria: durations and intervals");
	{
		const char *raw[] = {"30s", "1m", "500ms", "2h", "45", "1.1s", "0", "0ms", "bad", "-1s", "1.5", NULL};
		int expected[] = {30, 60, 1, 7200, 45, 2, 0, 1, -1, -1, -1};
		for (i = 0; raw[i]; i++) CHECK(xh_duration_seconds(raw[i]) == expected[i]);
	}
	h = xh_hop_interval("5-10"); STREQ("5", h.low); STREQ("10", h.high);
	h = xh_hop_interval("500ms"); STREQ("1", h.low); STREQ("", h.high);
	h = xh_hop_interval("0"); STREQ("0", h.low); STREQ("", h.high);
	h = xh_hop_interval("0-0"); STREQ("0", h.low); STREQ("0", h.high);
	h = xh_hop_interval("bad"); STREQ("", h.low); STREQ("", h.high);
	h = xh_dialable_hop_interval("3", &note); STREQ("5", h.low); CONTAINS(note, "is under 5 seconds");
	h = xh_dialable_hop_interval("0-10", &note); STREQ("5", h.low); STREQ("10", h.high); CHECK(note != NULL);
	h = xh_dialable_hop_interval("0", &note); STREQ("0", h.low); CHECK(note == NULL);
	h = xh_dialable_hop_interval("5", &note); STREQ("5", h.low); CHECK(note == NULL);
	h = xh_dialable_hop_interval(" 5", &note); STREQ("5", h.low); CHECK(note == NULL);

	GROUP("XrayHysteria: hop ports and rates");
	p = xh_hop_ports("20000-30000,70000,abc,9000-8000,443,30000:40000");
	CHECK(p.ranges.n == 3);
	CHECK(p.ranges.lo[0] == 20000 && p.ranges.hi[0] == 30000);
	CHECK(p.ranges.lo[1] == 443 && p.ranges.hi[1] == 443);
	CHECK(p.ranges.lo[2] == 30000 && p.ranges.hi[2] == 40000);
	CHECK(p.dropped.n == 3 && !strcmp(p.dropped.v[0], "70000") && !strcmp(p.dropped.v[1], "abc") && !strcmp(p.dropped.v[2], "9000-8000"));
	CHECK(p.colons.n == 1 && !strcmp(p.colons.v[0], "30000:40000"));
	STREQ("20000-30000,443,30000-40000", xh_hop_ports_joined(&p));
	CHECK(xh_first_port_of_range("20000-30000,40000") == 20000);
	CHECK(xh_first_port_of_range("bad") == -1);
	CHECK(xh_bits_per_second("1g", 2) == INT64_C(1000000000));
	CHECK(xh_bits_per_second("512 KBPS", 2) == INT64_C(512000));
	CHECK(xh_bits_per_second("640 KBps", 1) == INT64_C(5120000));
	CHECK(xh_bits_per_second("100", 2) == INT64_C(100000000));
	CHECK(xh_bits_per_second("fast", 2) == -1);
	CHECK(xh_mbps_number("640 KBps", 2) == 1);
	CHECK(xh_mbps_number("640 KBps", 1) == -1);
	CHECK(xh_mbps_number("100 Mbps", 1) == 100);
	CHECK(xh_mbps_number("9223372036854775807 b", 2) == -1);
	STREQ("", xh_core_rate_string("9223372036854775807", 2));
	CHECK(xh_xray_bits_per_second("999999999999999999999999999999999999999999 b") == INT64_MAX);
	STREQ("1 Gbps", xh_core_rate_string("1g", 2));
	STREQ("512 Kbps", xh_core_rate_string("512 KBPS", 2));
	STREQ("100 Mbps", xh_core_rate_string("100 Mbps", 2));
	STREQ("640 Kbps", xh_core_rate_string("640 KBps", 2));
	STREQ("640 KBps", xh_core_rate_string("640 KBps", 1));
	STREQ("1 MBps", xh_core_rate_string("1 MBps", 1));
	STREQ("100 Mbps", xh_core_rate_string("100 mbps", 1));
	STREQ("50 Mbps", xh_core_rate_string("50", 2));
	CHECK(xh_core_rate_string("fast", 2) == NULL);
	STREQ("", xh_core_rate_string("0", 2));
	STREQ("1000000 bps", xh_mbps_string(1));
	CHECK(xh_xray_bits_per_second("1 kbps") == 1024);
	CHECK(xh_xray_bits_per_second("1.5 mbps") == 1572864);
	CHECK(xh_xray_bits_per_second("bad") == -1);

	GROUP("XrayJson: DNS client subnet");
	STREQ("9.9.9.0/24", xj_client_subnet("9.9.9.9"));
	STREQ("1.2.3.0/24", xj_client_subnet("1.2.3.4"));
	STREQ("2001:db8:1:2:3:4:0:0/96", xj_client_subnet("2001:db8:1:2:3:4:5:6"));
	CHECK(xj_client_subnet("example.com") == NULL);

	GROUP("XrayHysteria: endpoint and TUIC readers");
	{
		Json *settings = parse("{\"servers\":[{\"address\":\"a.example.com\",\"port\":443,\"password\":\"pw\","
			"\"ports\":\"20000-30000\",\"hopInterval\":\"5-10\"}],\"up\":\"100 Mbps\",\"down\":\"200 Mbps\"}");
		struct HysteriaEndpoints e = xh_endpoints(settings, NULL);
		CHECK(e.n == 1); STREQ("a.example.com", e.v[0].address); CHECK(e.v[0].port == 443);
		STREQ("pw", e.v[0].password); STREQ("20000-30000", e.v[0].ports); STREQ("5-10", e.v[0].hop_interval);
		STREQ("100 Mbps", e.v[0].up); STREQ("200 Mbps", e.v[0].down);
	}
	{
		Json *server = parse("{\"heartbeatInterval\":\"500ms\",\"reduce_rtt\":true}");
		Json *settings = parse("{\"heartbeatInterval\":\"3s\",\"heartbeat_interval\":7000,\"reduceRtt\":false}");
		Json *fallback = parse("{\"heartbeatInterval\":\"3s\"}");
		Json *overflow = parse("{\"heartbeatInterval\":\"2147483647s\"}");
		CHECK(xh_tuic_heartbeat_ms(server, settings) == 7000);
		CHECK(xh_tuic_heartbeat_ms(server, fallback) == 1000);
		CHECK(xh_tuic_flag(server, settings, XH_TUIC_ZERO_RTT_NAMES));
		STREQ("500ms", xh_tuic_setting(server, settings, "heartbeatInterval", "heartbeat", NULL));
		CHECK(xh_tuic_heartbeat_ms(NULL, settings) == 7000);
		CHECK(xh_tuic_heartbeat_ms(NULL, overflow) == -1000);
	}
}

static const char OWN_CERT[] =
"-----BEGIN CERTIFICATE-----\n"
"MIIBzDCCAXKgAwIBAgIUMemC5RNBPB3wZYmrx1iDRXLjUy4wCgYIKoZIzj0EAwIw\n"
"GDEWMBQGA1UEAwwNaC5leGFtcGxlLmNvbTAgFw0yNjEwMTAwNzMxMTBaGA8yMTI2\n"
"MDkxNjA3MzExMFowGDEWMBQGA1UEAwwNaC5leGFtcGxlLmNvbTBZMBMGByqGSM49\n"
"AgEGCCqGSM49AwEHA0IABLDbmKIxDMKyqvlYlXCJoqa3lV9RXSiojqAmqHHHLq18\n"
"BvlC19GhvDKX8B6So7eYuAbjlxCkGpB0KDp460NvnwqjgZcwgZQwHQYDVR0OBBYE\n"
"FJ2Num9GHECX4F8ghf/Lja8IiyO4MB8GA1UdIwQYMBaAFJ2Num9GHECX4F8ghf/L\n"
"ja8IiyO4MA8GA1UdEwEB/wQFMAMBAf8wQQYDVR0RBDowOIINaC5leGFtcGxlLmNv\n"
"bYIPKi53LmV4YW1wbGUuY29thwTAAAIKhxAgAQ24AAAAAAAAAAAAAAABMAoGCCqG\n"
"SM49BAMCA0gAMEUCIQDZaE7raXNw7ua8a6gToj572MSXl47mY6EAhVJDy45QjwIg\n"
"ddLUxZs/ZccVZI7p8lTdUzGe9j3rKO91urrU6NKKSlQ=\n"
"-----END CERTIFICATE-----";
static const char ISSUING_CERT[] =
"-----BEGIN CERTIFICATE-----\n"
"MIIBsDCCAVegAwIBAgIULoTyJ+e+JA84Lc3iVwkoZ/RliU8wCgYIKoZIzj0EAwIw\n"
"GDEWMBQGA1UEAwwNaC5leGFtcGxlLmNvbTAgFw0yNjEwMTAwNzMxMTBaGA8yMTI2\n"
"MDkxNjA3MzExMFowGDEWMBQGA1UEAwwNaC5leGFtcGxlLmNvbTBZMBMGByqGSM49\n"
"AgEGCCqGSM49AwEHA0IABJgCRah0ly5TZzz2zGUluUnDZZU7VMXQjIPfmLOM6j2o\n"
"shAJJrya2ZOpHkiKI7LdBzI9RnhFI3d4o4CEDhgdf0ejfTB7MB0GA1UdDgQWBBRX\n"
"+GshW/OebZ+AGd+xLrnJTmxVVDAfBgNVHSMEGDAWgBRX+GshW/OebZ+AGd+xLrnJ\n"
"TmxVVDAPBgNVHRMBAf8EBTADAQH/MBgGA1UdEQQRMA+CDWguZXhhbXBsZS5jb20w\n"
"DgYDVR0PAQH/BAQDAgKEMAoGCCqGSM49BAMCA0cAMEQCIC4jxxuXkFM2bEBNuotl\n"
"ioVkLCWzKqukiqM25KLtE9gkAiBEsxWCJzY3AXvznS9RKJhUo/ny367rCdMhUzvM\n"
"5godIw==\n"
"-----END CERTIFICATE-----";
static const char CLIENT_CERT[] =
"-----BEGIN CERTIFICATE-----\n"
"MIIBHTCBwwIUGfrmKZGHBs4P/z5ACcYuh71iy/4wCgYIKoZIzj0EAwIwETEPMA0G\n"
"A1UEAwwGZTJlIENBMB4XDTI2MTAwNDIyNDEzMFoXDTI2MTEwMzIyNDEzMFowETEP\n"
"MA0GA1UEAwwGY2xpZW50MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEbsEkNCMd\n"
"M9w5T7FqdUgRIPh0lO+XSp/1b/V5mUpJoQ+EhbsEBHUwy4JOvPIIC5j1X7ehCLzu\n"
"PT5gtsH91fGwuDAKBggqhkjOPQQDAgNJADBGAiEA6zF1uRj4ybdLmDaiZLrgHQF+\n"
"IKV8zZxc2+P1VYtH7kMCIQDEWpXGxPXseGniwRHPPPuHh2sk32Z6+Cna0yKV1Q+s\n"
"2g==\n"
"-----END CERTIFICATE-----";
static const char CLIENT_PKCS8[] =
"-----BEGIN PRIVATE KEY-----\n"
"MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQggdyHiR+mu7XV3wrI\n"
"hhITZoFq93RNkoJ/PvNSKZDJ7b2hRANCAARuwSQ0Ix0z3DlPsWp1SBEg+HSU75dK\n"
"n/Vv9XmZSkmhD4SFuwQEdTDLgk688ggLmPVft6EIvO49PmC2wf3V8bC4\n"
"-----END PRIVATE KEY-----";
static const char CLIENT_SEC1[] =
"-----BEGIN EC PRIVATE KEY-----\n"
"MHcCAQEEIIHch4kfpru11d8KyIYSE2aBavd0TZKCfz7zUimQye29oAoGCCqGSM49\n"
"AwEHoUQDQgAEbsEkNCMdM9w5T7FqdUgRIPh0lO+XSp/1b/V5mUpJoQ+EhbsEBHUw\n"
"y4JOvPIIC5j1X7ehCLzuPT5gtsH91fGwuA==\n"
"-----END EC PRIVATE KEY-----";
static const char OTHER_KEY[] =
"-----BEGIN PRIVATE KEY-----\n"
"MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgQSaZhZcrVHTFn43W\n"
"Hv6kvf4L7kfO7JIYMAsec6Dws+mhRANCAAQ6qfbHtfXTJAsHkZ0EHNtT5btNeo4j\n"
"S8p6j0afUU1dcdsPtlVCT2iKhj1tCuTZvReXUyf6MFIVveAh1ylg2bLx\n"
"-----END PRIVATE KEY-----";

static void test_certificates(void)
{
	const char *named[] = {"h.example.com", "H.Example.COM.", "a.w.example.com", "192.0.2.10",
		"[2001:db8::1]", "2001:DB8:0:0:0:0:0:1", NULL};
	const char *unnamed[] = {"example.com", "w.example.com", "a.b.w.example.com", "192.0.2.11", "h.example.co", NULL};
	struct StrList hosts = {0,0,0};
	int i;
	GROUP("TlsPinningTest and client key pairs");
#ifdef HPWNR_CFG_USE_CERT
	CHECK(xc_readable_certificate(j_str(OWN_CERT)));
	CHECK(xc_readable_certificate(j_str(ISSUING_CERT)));
	CHECK(!xc_readable_certificate(j_str("not a certificate")));
	for (i = 0; named[i]; i++) {
		hosts.n = 0; sl_add(&hosts, named[i]);
		STREQ("1c07a6f2c3e9466577479174edfea27a3371b25b63c19357a7430fd8edfa0072", xc_own_certificate_pin(OWN_CERT, &hosts));
	}
	for (i = 0; unnamed[i]; i++) {
		hosts.n = 0; sl_add(&hosts, unnamed[i]);
		CHECK(xc_own_certificate_pin(OWN_CERT, &hosts) == NULL);
	}
	hosts.n = 0; sl_add(&hosts, "other.example.com"); sl_add(&hosts, "h.example.com");
	STREQ("1c07a6f2c3e9466577479174edfea27a3371b25b63c19357a7430fd8edfa0072", xc_own_certificate_pin(OWN_CERT, &hosts));
	hosts.n = 0; sl_add(&hosts, "h.example.com");
	CHECK(xc_own_certificate_pin(ISSUING_CERT, &hosts) == NULL);
	CHECK(xc_own_certificate_pin(fmt("%s\n%s", OWN_CERT, OWN_CERT), &hosts) == NULL);
	CHECK(xc_own_certificate_pin("not a certificate", &hosts) == NULL);
	CHECK(xc_client_key_pair(CLIENT_CERT, CLIENT_PKCS8));
	CHECK(xc_client_key_pair(CLIENT_CERT, CLIENT_SEC1));
	CHECK(!xc_client_key_pair(CLIENT_CERT, OTHER_KEY));
	CHECK(!xc_client_key_pair(CLIENT_CERT, "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----"));
	CHECK(!xc_client_key_pair("not a certificate", CLIENT_PKCS8));
#else
	/* preset=convert intentionally has no Mbed TLS. Certificate validation,
		certificate pins and client-key matching are unavailable there, but
		the public helpers must fail closed rather than accept bad input. */
	CHECK(xc_readable_certificate(j_str(OWN_CERT)));
	CHECK(xc_readable_certificate(j_str(ISSUING_CERT)));
	CHECK(!xc_readable_certificate(j_str("not a certificate")));
	hosts.n = 0; sl_add(&hosts, "h.example.com");
	CHECK(xc_own_certificate_pin(OWN_CERT, &hosts) == NULL);
	CHECK(xc_own_certificate_pin("not a certificate", &hosts) == NULL);
	CHECK(!xc_client_key_pair(CLIENT_CERT, CLIENT_PKCS8));
	CHECK(!xc_client_key_pair("not a certificate", CLIENT_PKCS8));
#endif
}

int main(void)
{
	threads_init();
	test_json_accessors();
	test_ranges_and_keys();
	test_conditions_ports_dns();
	test_depth_ip();
	test_yaml();
	test_base64();
	test_masks();
	test_vless_encryption();
	test_hysteria();
	test_certificates();
	test_proxy_links();
	printf("convtest: %d checks, %d failures\n", checks, failures);
	return failures ? 1 : 0;
}
