#include "hpwnr.h"
#include "mihomo.h"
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
static int occurrences(const char *text, const char *needle)
{
	int n = 0;
	size_t len = strlen(needle);
	while ((text = strstr(text, needle)) != NULL) { n++; text += len; }
	return n;
}
static struct MhResult convert(const char *text)
{
	struct MhResult result;
	mh_convert_ex(text, strlen(text), &result);
	return result;
}
static struct MhResult converted(const char *text)
{
	struct MhResult result = convert(text);
	if (result.status != MH_OK) {
		size_t i;
		fprintf(stderr, "conversion status %d in %s\n", result.status, group);
		for (i = 0; i < result.notes.n; i++) fprintf(stderr, "  %s\n", result.notes.v[i]);
	}
	CHECK(result.status == MH_OK && result.yaml != NULL);
	return result;
}
static const char *vless_config(const char *stream, const char *remarks)
{
	return fmt("{\"remarks\":\"%s\",\"outbounds\":[{\"tag\":\"proxy\",\"protocol\":\"vless\","
		"\"settings\":{\"vnext\":[{\"address\":\"a.example.com\",\"port\":443,"
		"\"users\":[{\"id\":\"b831381d-6324-4d53-ad4f-8cda48b30811\",\"encryption\":\"none\"}]}]}"
		"%s%s%s}]}", remarks, *stream ? ",\"streamSettings\":" : "", stream, *stream ? "" : "");
}
static const char *node(const char *tag)
{
	return fmt("{\"tag\":\"%s\",\"protocol\":\"vless\",\"settings\":{\"vnext\":[{"
		"\"address\":\"%s.example.com\",\"port\":443,\"users\":[{\"id\":\"u\",\"encryption\":\"none\"}]}]},"
		"\"streamSettings\":{\"network\":\"tcp\",\"security\":\"tls\","
		"\"tlsSettings\":{\"serverName\":\"%s.example.com\"}}}", tag, tag, tag);
}
static const char *routing_config(const char *routing, const char *dns, const char *fakedns)
{
	return fmt("{\"outbounds\":[{%s},{\"protocol\":\"freedom\",\"tag\":\"direct\"},"
		"{\"protocol\":\"blackhole\",\"tag\":\"block\"}],\"routing\":%s%s%s%s%s}",
		" \"protocol\":\"vless\",\"tag\":\"proxy\",\"settings\":{\"vnext\":[{\"address\":\"a.example.com\","
		"\"port\":443,\"users\":[{\"id\":\"u\",\"encryption\":\"none\"}]}]},"
		"\"streamSettings\":{\"network\":\"tcp\",\"security\":\"tls\",\"tlsSettings\":{\"serverName\":\"a.example.com\"}} ",
		routing, *dns ? ",\"dns\":" : "", dns, *fakedns ? ",\"fakedns\":" : "", fakedns);
}

static void test_classification_document(void)
{
	struct MhResult r;
	const char *one = vless_config("", "node");
	GROUP("classification and document");
	r = convert(""); CHECK(r.status == MH_NOT_XRAY);
	r = convert("vless://x@a.com:443"); CHECK(r.status == MH_NOT_XRAY);
	r = convert("not json"); CHECK(r.status == MH_NOT_XRAY);
	r = convert("[{}]"); CHECK(r.status == MH_NOT_XRAY);
	r = convert("{\"outbounds\":[]}"); CHECK(r.status == MH_NOT_XRAY);
	r = convert("{\"outbounds\":[{\"tag\":\"x\"}]}"); CHECK(r.status == MH_NOT_XRAY);
	r = convert("{\"outbounds\":[{\"type\":\"vless\",\"tag\":\"proxy\"}]}"); CHECK(r.status == MH_NOT_XRAY);
	r = converted("// comment\n[/* block */ {\"remarks\":\"node\",\"outbounds\":[{\"tag\":\"proxy\",\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"a.example.com\",\"port\":443,\"users\":[{\"id\":\"u\"}]}]}}],},]");
	CHECK(r.converted == 1); CONTAINS(r.yaml, "- name: node");
	r = converted(one);
	CONTAINS(r.yaml, "mixed-port: 7890"); CONTAINS(r.yaml, "allow-lan: false");
	CONTAINS(r.yaml, "external-controller: 127.0.0.1:9090"); CONTAINS(r.yaml, "proxies:");
	CONTAINS(r.yaml, "name: PROXY"); CONTAINS(r.yaml, "name: AUTO");
	CONTAINS(r.yaml, "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve"); CONTAINS(r.yaml, "MATCH,PROXY");
	r = converted(fmt("[%s,%s]", vless_config("", "same"), vless_config("", "same")));
	CONTAINS(r.yaml, "- name: same\n"); CONTAINS(r.yaml, "- name: 'same #2'");
	r = converted("{\"remarks\":\"n\",\"outbounds\":[{\"protocol\":\"freedom\",\"tag\":\"direct\"},{\"protocol\":\"blackhole\",\"tag\":\"block\"},{\"protocol\":\"vless\",\"tag\":\"proxy\",\"settings\":{\"vnext\":[{\"address\":\"a.example.com\",\"port\":443,\"users\":[{\"id\":\"u\"}]}]}}]}");
	CHECK(r.converted == 1 && r.skipped == 0);
	r = converted("{\"protocol\":\"vless\",\"tag\":\"Solo\",\"settings\":{\"vnext\":[{\"address\":\"a.example.com\",\"port\":443,\"users\":[{\"id\":\"u\"}]}]},\"streamSettings\":{\"network\":\"ws\",\"security\":\"tls\",\"tlsSettings\":{\"serverName\":\"sni.example.com\"},\"wsSettings\":{\"path\":\"/p\"}}}");
	CONTAINS(r.yaml, "server: a.example.com"); CONTAINS(r.yaml, "network: ws");
	r = converted("{\"remarks\":\"no-resolve\",\"outbounds\":[{\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"a.example.com\",\"port\":443,\"users\":[{\"id\":\"u\"}]}]}}]}");
	CONTAINS(r.yaml, "name: no-resolve node");
	r = converted("{\"remarks\":\"US,   LA\",\"outbounds\":[{\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"a.example.com\",\"port\":443,\"users\":[{\"id\":\"u\"}]}]}}]}");
	CONTAINS(r.yaml, "name: US LA");
}

static void test_result_lifecycle(void)
{
	struct MhResult r;
	const char *body = vless_config("{\"network\":\"tcp\",\"security\":\"tls\"}", "lifecycle");
	GROUP("result lifecycle");
	memset(&r, 0, sizeof r);
	CHECK(mh_convert_ex(body, strlen(body), &r) == MH_OK);
	CHECK(r.yaml != NULL && r.converted == 1);
	mh_result_free(&r);
	CHECK(r.yaml == NULL && r.notes.v == NULL && r.notes.n == 0 && r.converted == 0);
	mh_result_free(&r);
	CHECK(r.yaml == NULL && r.notes.v == NULL);
}

static void test_vless_encryption(void)
{
	static const char *key = "RvI5xPRmxvhVMSxOsCUDIF1uu4sN0-1Z9RXTVIrGYFk";
	struct MhResult r;
	GROUP("VLESS encryption");
	r = converted(fmt("{\"remarks\":\"pq\",\"outbounds\":[{\"protocol\":\"vless\",\"tag\":\"proxy\",\"settings\":{\"vnext\":[{\"address\":\"a.example.com\",\"port\":443,\"users\":[{\"id\":\"u\",\"encryption\":\"mlkem768x25519plus.native.1rtt.100-111-1111.75-0-111.%s\"}]}]}}]}", key));
	CONTAINS(r.yaml, fmt("encryption: mlkem768x25519plus.native.1rtt.100-111-1111.75-0-111.%s", key));
	r = convert(fmt("{\"outbounds\":[{\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"a.example.com\",\"port\":443,\"users\":[{\"id\":\"u\",\"encryption\":\"mlkem768x25519plus.native.600s.%s\"}]}]}}]}", key));
	CHECK(r.status == MH_UNSUPPORTED);
	r = convert(fmt("{\"outbounds\":[{\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"a.example.com\",\"port\":443,\"users\":[{\"id\":\"u\",\"encryption\":\"mlkem768x25519plus.native.1rtt.99-35-35.%s\"}]}]}}]}", key));
	CHECK(r.status == MH_UNSUPPORTED);
	r = convert(fmt("{\"outbounds\":[{\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"a.example.com\",\"port\":443,\"users\":[{\"id\":\"u\",\"encryption\":\"mlkem768x25519plus.sideways.1rtt.%s\"}]}]}}]}", key));
	CHECK(r.status == MH_UNSUPPORTED);
	r = convert("{\"outbounds\":[{\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"a.example.com\",\"port\":443,\"users\":[{\"id\":\"u\",\"encryption\":\"mlkem768x25519plus.native.1rtt.RvI5xPRmxvhVMSxOsCUD\"}]}]}}]}");
	CHECK(r.status == MH_UNSUPPORTED);
	r = convert(fmt("{\"outbounds\":[{\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"a.example.com\",\"port\":443,\"users\":[{\"id\":\"u\",\"encryption\":\"chacha20poly1305.native.1rtt.%s\"}]}]}}]}", key));
	CHECK(r.status == MH_UNSUPPORTED);
	r = converted(fmt("{\"outbounds\":[{\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"a.example.com\",\"port\":443,\"users\":[{\"id\":\"u\",\"encryption\":\"mlkem768x25519plus.xorpub.0rtt.100-35-35.%s\"}]}]}}]}", key));
	CONTAINS(r.yaml, "type: vless");
}

static void test_protocols(void)
{
	struct MhResult r;
	GROUP("protocols");
	r = converted(vless_config("{\"network\":\"tcp\",\"security\":\"reality\",\"realitySettings\":{\"serverNames\":[\"r.example.com\"],\"password\":\"jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0\",\"shortIds\":[\"6ba85179e30d4fc2\"],\"fingerprint\":\"chrome\"}}", "node"));
	CONTAINS(r.yaml, "type: vless"); CONTAINS(r.yaml, "uuid: b831381d-6324-4d53-ad4f-8cda48b30811");
	CONTAINS(r.yaml, "tls: true"); CONTAINS(r.yaml, "servername: r.example.com");
	CONTAINS(r.yaml, "public-key: jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0");
	CONTAINS(r.yaml, "short-id: 6ba85179e30d4fc2"); CONTAINS(r.yaml, "client-fingerprint: chrome");
	CONTAINS(r.yaml, "support-x25519mlkem768: true"); CHECK(notes_have(&r.notes, "X25519MLKEM768"));
	r = converted("{\"remarks\":\"V\",\"outbounds\":[{\"protocol\":\"vmess\",\"tag\":\"proxy\",\"settings\":{\"vnext\":[{\"address\":\"v.example.com\",\"port\":443,\"users\":[{\"id\":\"u\",\"alterId\":64,\"security\":\"auto\",\"experiments\":\"AuthenticatedLength NoTerminationSignal\"}]}]},\"streamSettings\":{\"network\":\"tcp\",\"security\":\"tls\",\"tlsSettings\":{\"serverName\":\"v.example.com\"}}}]}");
	CONTAINS(r.yaml, "type: vmess"); CONTAINS(r.yaml, "alterId: 0"); CONTAINS(r.yaml, "cipher: auto");
	CONTAINS(r.yaml, "authenticated-length: true"); CHECK(notes_have(&r.notes, "NoTerminationSignal"));
	r = converted("{\"outbounds\":[{\"protocol\":\"trojan\",\"tag\":\"proxy\",\"settings\":{\"servers\":[{\"address\":\"t.example.com\",\"port\":443,\"password\":\"12345678\"}]},\"streamSettings\":{\"security\":\"tls\"}}]}");
	CONTAINS(r.yaml, "type: trojan"); CONTAINS(r.yaml, "password: '12345678'"); NOT_CONTAINS(r.yaml, "tls: true");
	r = convert("{\"outbounds\":[{\"protocol\":\"trojan\",\"settings\":{\"servers\":[{\"address\":\"t.example.com\",\"port\":443,\"password\":\"pw\"}]},\"streamSettings\":{\"network\":\"tcp\",\"security\":\"none\"}}]}");
	CHECK(r.status == MH_UNSUPPORTED && notes_have(&r.notes, "mihomo always uses TLS"));
	r = converted("{\"outbounds\":[{\"protocol\":\"shadowsocks\",\"tag\":\"proxy\",\"settings\":{\"servers\":[{\"address\":\"s.example.com\",\"port\":8388,\"method\":\"aes-256-gcm\",\"password\":\"pw\"}]}}]}");
	CONTAINS(r.yaml, "type: ss"); CONTAINS(r.yaml, "cipher: aes-256-gcm"); CONTAINS(r.yaml, "password: pw");
	r = converted("{\"outbounds\":[{\"protocol\":\"shadowsocks\",\"settings\":{\"servers\":[{\"address\":\"s.example.com\",\"port\":8388,\"method\":\"aes-256-gcm\",\"password\":\"pw\",\"plugin\":\"obfs-local\",\"pluginOpts\":\"obfs=http;obfs-host=cdn.example.com\"}]}}]}");
	CONTAINS(r.yaml, "plugin: obfs"); CONTAINS(r.yaml, "mode: http"); CONTAINS(r.yaml, "host: cdn.example.com");
	r = convert("{\"outbounds\":[{\"protocol\":\"shadowsocks\",\"settings\":{\"servers\":[{\"address\":\"s.example.com\",\"port\":8388,\"method\":\"nope\",\"password\":\"pw\"}]}}]}");
	CHECK(r.status == MH_UNSUPPORTED && notes_have(&r.notes, "method"));
	r = converted("{\"remarks\":\"S\",\"outbounds\":[{\"protocol\":\"socks\",\"settings\":{\"servers\":[{\"address\":\"s.example.com\",\"port\":1080,\"users\":[{\"user\":\"u\",\"pass\":\"p\"}]}]}}]}");
	CONTAINS(r.yaml, "type: socks5"); CONTAINS(r.yaml, "username: u"); CONTAINS(r.yaml, "password: p");
	r = converted("{\"remarks\":\"H\",\"outbounds\":[{\"protocol\":\"http\",\"settings\":{\"servers\":[{\"address\":\"h.example.com\",\"port\":8080,\"users\":[{\"user\":\"u\",\"pass\":\"p\"}]}],\"headers\":{\"X-Test\":\"yes\"}},\"streamSettings\":{\"security\":\"tls\",\"tlsSettings\":{\"serverName\":\"h.example.com\"}}}]}");
	CONTAINS(r.yaml, "type: http"); CONTAINS(r.yaml, "tls: true"); CONTAINS(r.yaml, "sni: h.example.com"); CONTAINS(r.yaml, "X-Test: 'yes'");
	r = convert("{\"outbounds\":[{\"protocol\":\"socks\",\"settings\":{\"servers\":[{\"address\":\"s.example.com\",\"port\":1080}]},\"streamSettings\":{\"security\":\"tls\",\"tlsSettings\":{\"serverName\":\"other.example.com\"}}}]}");
	CHECK(r.status == MH_UNSUPPORTED && notes_have(&r.notes, "takes no server name"));
	r = converted("{\"remarks\":\"W\",\"outbounds\":[{\"tag\":\"w\",\"protocol\":\"wireguard\",\"settings\":{\"secretKey\":\"cKX1G0yg4Uyq6M6l7xX6h4L3s8m3Jo2eZk1v7d9n2ZA=\",\"address\":[\"10.0.0.2/32\",\"fd00::2/128\"],\"reserved\":[1,2,3],\"peers\":[{\"endpoint\":\"w.com:51820\",\"publicKey\":\"HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=\",\"allowedIPs\":[\"0.0.0.0/0\"]}],\"mtu\":1420}}]}");
	CONTAINS(r.yaml, "type: wireguard"); CONTAINS(r.yaml, "ip: 10.0.0.2"); CONTAINS(r.yaml, "ipv6: fd00::2");
	CONTAINS(r.yaml, "reserved: [1, 2, 3]"); CONTAINS(r.yaml, "mtu: 1420"); CONTAINS(r.yaml, "allowed-ips: [0.0.0.0/0]");
	r = converted("{\"outbounds\":[{\"protocol\":\"tuic\",\"settings\":{\"servers\":[{\"address\":\"t.example.com\",\"port\":443,\"uuid\":\"11111111-2222-3333-4444-555555555555\",\"password\":\"pw\",\"congestion_control\":\"bbr\",\"udp_relay_mode\":\"native\",\"reduce_rtt\":true}],\"congestion_control\":\"cubic\"}}]}");
	CONTAINS(r.yaml, "type: tuic"); CONTAINS(r.yaml, "uuid: 11111111-2222-3333-4444-555555555555");
	CONTAINS(r.yaml, "congestion-controller: bbr"); CONTAINS(r.yaml, "udp-relay-mode: native"); CONTAINS(r.yaml, "reduce-rtt: true");
	r = converted("{\"outbounds\":[{\"protocol\":\"tuic\",\"settings\":{\"address\":\"t.example.com\",\"port\":443,\"token\":\"tok\"}}]}");
	CONTAINS(r.yaml, "token: tok");
	r = convert("{\"outbounds\":[{\"protocol\":\"tuic\",\"settings\":{\"address\":\"t.example.com\",\"port\":443}}]}");
	CHECK(r.status == MH_UNSUPPORTED && notes_have(&r.notes, "neither a uuid nor a token"));
}

static void test_transport_matrix(void)
{
	static const char *const transports[] = {
		"\"network\":\"tcp\"",
		"\"network\":\"ws\",\"wsSettings\":{\"path\":\"/p\",\"host\":\"cdn.example.com\"}",
		"\"network\":\"grpc\",\"grpcSettings\":{\"serviceName\":\"gun\"}",
		"\"network\":\"httpupgrade\",\"httpupgradeSettings\":{\"path\":\"/u\",\"host\":\"cdn.example.com\"}",
		"\"network\":\"http\",\"httpSettings\":{\"path\":\"/h\",\"host\":\"cdn.example.com\"}"
	};
	static const char *const networks[] = {"", "network: ws", "network: grpc", "network: ws", "network: h2"};
	static const char *const securities[] = {
		"\"security\":\"none\"",
		"\"security\":\"tls\",\"tlsSettings\":{\"serverName\":\"sni.example.com\",\"fingerprint\":\"chrome\"}"
	};
	size_t i, j;
	struct MhResult r;
	GROUP("transport matrix");
	for (i = 0; i < sizeof transports / sizeof *transports; i++) for (j = 0; j < 2; j++) {
		r = converted(vless_config(fmt("{%s,%s}", transports[i], securities[j]), "node"));
		CONTAINS(r.yaml, "server: a.example.com"); CONTAINS(r.yaml, "port: 443");
		CONTAINS(r.yaml, "uuid: b831381d-6324-4d53-ad4f-8cda48b30811");
		CHECK(strstr(r.yaml, "tls: true") != NULL == (j == 1));
		if (*networks[i]) CONTAINS(r.yaml, networks[i]);
	}
	r = converted(vless_config("{\"network\":\"ws\",\"security\":\"tls\",\"wsSettings\":{\"path\":\"/p\"},\"tlsSettings\":{\"serverName\":\"sni.example.com\"}}", "node"));
	CONTAINS(r.yaml, "Host: sni.example.com");
	r = converted(vless_config("{\"network\":\"ws\",\"security\":\"tls\",\"wsSettings\":{\"path\":\"/p\"},\"tlsSettings\":{\"serverName\":\"a.example.com\"}}", "node"));
	NOT_CONTAINS(r.yaml, "Host:");
	r = converted(vless_config("{\"network\":\"ws\",\"security\":\"none\",\"wsSettings\":{\"path\":\"/p\"}}", "node"));
	CONTAINS(r.yaml, "Host: a.example.com");
	r = converted(vless_config("{\"network\":\"httpupgrade\",\"security\":\"none\",\"httpupgradeSettings\":{\"path\":\"/u\"}}", "node"));
	CONTAINS(r.yaml, "Host: a.example.com"); CONTAINS(r.yaml, "v2ray-http-upgrade: true");
	r = converted("{\"outbounds\":[{\"protocol\":\"vmess\",\"settings\":{\"vnext\":[{\"address\":\"a.example.com\",\"port\":443,\"users\":[{\"id\":\"u\"}]}]},\"streamSettings\":{\"network\":\"ws\",\"security\":\"none\",\"wsSettings\":{\"path\":\"/p\"}}}]}");
	NOT_CONTAINS(r.yaml, "Host:");
	r = converted(vless_config("{\"network\":\"ws\",\"security\":\"tls\",\"wsSettings\":{\"path\":\"/p\",\"host\":\"cdn.example.com\"},\"tlsSettings\":{}}", "node"));
	CONTAINS(r.yaml, "servername: a.example.com");
	r = converted(vless_config("{\"network\":\"ws\",\"security\":\"tls\",\"wsSettings\":{\"path\":\"/p\",\"host\":\"A.Example.com\"},\"tlsSettings\":{}}", "node"));
	NOT_CONTAINS(r.yaml, "servername:");
	r = converted(vless_config("{\"network\":\"ws\",\"wsSettings\":{\"path\":\"/ws?a=1&ed=2048\",\"headers\":{\"Host\":\"h.example.com\"}}}", "node"));
	CONTAINS(r.yaml, "path: /ws?a=1"); CONTAINS(r.yaml, "max-early-data: 2048");
	CONTAINS(r.yaml, "early-data-header-name: Sec-WebSocket-Protocol"); CONTAINS(r.yaml, "Host: h.example.com");
	r = converted(vless_config("{\"network\":\"tcp\",\"tcpSettings\":{\"header\":{\"type\":\"http\",\"request\":{\"method\":\"GET\",\"path\":[\"/a\",\"/b\"],\"headers\":{\"Host\":[\"cdn.example.com\"],\"X-Test\":[\"one\",\"two\"]}}}}}", "node"));
	CONTAINS(r.yaml, "network: http"); CONTAINS(r.yaml, "method: GET"); CONTAINS(r.yaml, "path: [/a, /b]");
	CONTAINS(r.yaml, "X-Test: [one, two]");
	r = convert(vless_config("{\"network\":\"quic\"}", "node"));
	CHECK(r.status == MH_UNSUPPORTED && notes_have(&r.notes, "no QUIC transport"));
	r = convert(vless_config("{\"network\":\"hysteria\"}", "node"));
	CHECK(r.status == MH_UNSUPPORTED && notes_have(&r.notes, "inside a Hysteria tunnel"));
	r = convert("{\"outbounds\":[{\"protocol\":\"trojan\",\"settings\":{\"servers\":[{\"address\":\"t.example.com\",\"port\":443,\"password\":\"pw\"}]},\"streamSettings\":{\"network\":\"h2\",\"security\":\"tls\"}}]}");
	CHECK(r.status == MH_UNSUPPORTED && notes_have(&r.notes, "h2 transport for trojan"));
}

static void test_xhttp_mkcp(void)
{
	struct MhResult r;
	GROUP("XHTTP and mKCP");
	r = converted(vless_config("{\"network\":\"xhttp\",\"xhttpSettings\":{\"host\":\"outer.example.com\",\"path\":\"/outer\",\"mode\":\"stream-up\",\"headers\":{\"X-Outer\":\"discarded\"},\"xPaddingBytes\":\"900-1400\",\"noGRPCHeader\":true,\"extra\":{\"headers\":{\"X-Inner\":\"kept\"},\"xPaddingBytes\":\"100-200\"}}}", "node"));
	CONTAINS(r.yaml, "X-Inner: kept"); NOT_CONTAINS(r.yaml, "X-Outer");
	CONTAINS(r.yaml, "x-padding-bytes: 100-200"); NOT_CONTAINS(r.yaml, "no-grpc-header");
	CONTAINS(r.yaml, "path: /outer"); CONTAINS(r.yaml, "host: outer.example.com"); CONTAINS(r.yaml, "mode: stream-up");
	r = converted(vless_config("{\"network\":\"xhttp\",\"xhttpSettings\":{\"mode\":\"auto\",\"xmux\":{\"maxConcurrency\":\"16-32\",\"maxConnections\":0,\"hKeepAlivePeriod\":45}}}", "node"));
	CONTAINS(r.yaml, "reuse-settings:"); CONTAINS(r.yaml, "max-concurrency: 16-32");
	CONTAINS(r.yaml, "h-keep-alive-period: 45"); NOT_CONTAINS(r.yaml, "max-connections");
	r = converted(vless_config("{\"network\":\"xhttp\",\"xhttpSettings\":{\"mode\":\"auto\",\"path\":\"/up\",\"downloadSettings\":{\"address\":\"dl.example.com\",\"port\":8443,\"network\":\"xhttp\",\"security\":\"tls\",\"tlsSettings\":{\"serverName\":\"dl.example.com\"},\"xhttpSettings\":{\"path\":\"/down\",\"mode\":\"auto\"}}}}", "node"));
	CONTAINS(r.yaml, "download-settings:"); CONTAINS(r.yaml, "server: dl.example.com"); CONTAINS(r.yaml, "port: 8443");
	CONTAINS(r.yaml, "path: /down"); CONTAINS(r.yaml, "servername: dl.example.com");
	r = converted(vless_config("{\"network\":\"xhttp\",\"xhttpSettings\":{\"mode\":\"auto\",\"path\":\"/up\",\"downloadSettings\":{\"address\":\"dl.example.com\",\"port\":443,\"network\":\"xhttp\",\"security\":\"reality\",\"realitySettings\":{\"serverName\":\"dl.example.com\",\"publicKey\":\"yPNRx8rTdkUp89A-J76KxmGFeexuyVG4BiVl1PJ1kCk\",\"shortId\":\"ab\"},\"xhttpSettings\":{\"path\":\"/down\",\"mode\":\"auto\"}}}}", "node"));
	CONTAINS(r.yaml, "support-x25519mlkem768: true"); CONTAINS(r.yaml, "client-fingerprint: chrome");
	CHECK(notes_have(&r.notes, "X25519MLKEM768"));
	r = convert(vless_config("{\"network\":\"xhttp\",\"xhttpSettings\":{\"mode\":\"stream-up\",\"uplinkHTTPMethod\":\"GET\"}}", "node"));
	CHECK(r.status == MH_UNSUPPORTED && notes_have(&r.notes, "only valid in packet-up"));
	r = convert(vless_config("{\"network\":\"xhttp\",\"xhttpSettings\":{\"xPaddingPlacement\":\"nowhere\"}}", "node"));
	CHECK(r.status == MH_UNSUPPORTED && notes_have(&r.notes, "unsupported xPaddingPlacement"));
	{
		static const char *const fields[] = {"xPaddingPlacement", "xPaddingMethod", "sessionPlacement", "seqPlacement", "uplinkDataPlacement"};
		static const char *const good[] = {"header", "tokenish", "cookie", "query", "body"};
		static const char *const keys[] = {"x-padding-placement", "x-padding-method", "session-placement", "seq-placement", "uplink-data-placement"};
		size_t i;
		for (i = 0; i < 5; i++) {
			const char *stream = fmt("{\"network\":\"xhttp\",\"security\":\"tls\",\"tlsSettings\":{\"serverName\":\"example.com\"},\"xhttpSettings\":{\"path\":\"/p\",\"mode\":\"packet-up\",\"%s\":\"%s\"}}", fields[i], good[i]);
			r = converted(vless_config(stream, "node")); CONTAINS(r.yaml, fmt("%s: %s", keys[i], good[i]));
			stream = fmt("{\"network\":\"xhttp\",\"security\":\"tls\",\"tlsSettings\":{\"serverName\":\"example.com\"},\"xhttpSettings\":{\"path\":\"/p\",\"mode\":\"packet-up\",\"%s\":\"bogus\"}}", fields[i]);
			r = convert(vless_config(stream, "node")); CHECK(r.status == MH_UNSUPPORTED);
		}
	}
	r = converted("{\"outbounds\":[{\"protocol\":\"vmess\",\"settings\":{\"vnext\":[{\"address\":\"v.example.com\",\"port\":443,\"users\":[{\"id\":\"u\"}]}]},\"streamSettings\":{\"network\":\"kcp\",\"kcpSettings\":{\"mtu\":1350,\"tti\":50,\"uplinkCapacity\":5,\"downlinkCapacity\":20,\"congestion\":true,\"readBufferSize\":2,\"writeBufferSize\":1,\"seed\":\"seed\",\"header\":{\"type\":\"srtp\"}}}}]}");
	CONTAINS(r.yaml, "network: mkcp"); CONTAINS(r.yaml, "mtu: 1350"); CONTAINS(r.yaml, "tti: 50");
	CONTAINS(r.yaml, "read-buffer: 2097152"); CONTAINS(r.yaml, "write-buffer: 1048576"); CONTAINS(r.yaml, "header: srtp");
}

static void test_hysteria(void)
{
	struct MhResult r;
	GROUP("Hysteria");
	r = converted("{\"remarks\":\"hy2\",\"outbounds\":[{\"protocol\":\"hysteria\",\"tag\":\"proxy\",\"settings\":{\"address\":\"hy2.example.com\",\"port\":30443,\"version\":2},\"streamSettings\":{\"network\":\"hysteria\",\"hysteriaSettings\":{\"version\":2,\"auth\":\"the-password\"},\"security\":\"tls\",\"tlsSettings\":{\"serverName\":\"hy2.example.com\",\"alpn\":[\"h3\"]},\"finalmask\":{\"udp\":[{\"type\":\"salamander\",\"settings\":{\"password\":\"obfs-secret\"}}],\"quicParams\":{\"brutalUp\":\"50 mbps\",\"brutalDown\":\"200 mbps\",\"udpHop\":{\"ports\":\"20000-30000\",\"interval\":30}}}}}]}");
	CONTAINS(r.yaml, "type: hysteria2"); CONTAINS(r.yaml, "password: the-password");
	CONTAINS(r.yaml, "obfs: salamander"); CONTAINS(r.yaml, "obfs-password: obfs-secret");
	CONTAINS(r.yaml, "up: 52428800 bps"); CONTAINS(r.yaml, "ports: 20000-30000"); CONTAINS(r.yaml, "hop-interval: 30");
	r = converted("{\"outbounds\":[{\"protocol\":\"hysteria\",\"tag\":\"proxy\",\"settings\":{\"address\":\"gk.example.com\",\"port\":443,\"version\":2},\"streamSettings\":{\"network\":\"hysteria\",\"hysteriaSettings\":{\"version\":2,\"auth\":\"pw\"},\"finalmask\":{\"udp\":[{\"type\":\"salamander\",\"settings\":{\"password\":\"o\",\"packetSize\":\"100-1200\"}}]}}}]}");
	CONTAINS(r.yaml, "obfs: gecko"); CONTAINS(r.yaml, "obfs-min-packet-size: 100"); CONTAINS(r.yaml, "obfs-max-packet-size: 1200");
	r = converted("{\"outbounds\":[{\"protocol\":\"hysteria2\",\"tag\":\"proxy\",\"settings\":{\"server\":\"hy.example.com:8443\",\"auth_str\":\"pw\",\"bandwidth\":{\"up\":\"100 mbps\",\"down\":\"500 mbps\"},\"obfs\":{\"type\":\"salamander\",\"salamander\":{\"password\":\"os\"}},\"hopInterval\":\"45s\",\"tls\":{\"sni\":\"sni.example.com\",\"insecure\":true,\"alpn\":[\"h3\"]}}}]}");
	CONTAINS(r.yaml, "server: hy.example.com"); CONTAINS(r.yaml, "port: 8443"); CONTAINS(r.yaml, "password: pw");
	CONTAINS(r.yaml, "obfs-password: os"); CONTAINS(r.yaml, "up: 100 Mbps"); CONTAINS(r.yaml, "down: 500 Mbps");
	CONTAINS(r.yaml, "sni: sni.example.com"); CONTAINS(r.yaml, "skip-cert-verify: true"); CONTAINS(r.yaml, "hop-interval: 45");
	{
		static const char *const rates[] = {"1g", "512 KBPS", "100 Mbps", "640 KBps"};
		static const char *const expected[] = {"up: 1 Gbps", "up: 512 Kbps", "up: 100 Mbps", "up: 640 Kbps"};
		size_t i;
		for (i = 0; i < 4; i++) {
			r = converted(fmt("{\"outbounds\":[{\"protocol\":\"hysteria2\",\"tag\":\"proxy\",\"settings\":{\"address\":\"h.example.com\",\"port\":443,\"password\":\"pw\",\"up\":\"%s\"}}]}", rates[i]));
			CONTAINS(r.yaml, expected[i]);
		}
	}
	r = converted("{\"outbounds\":[{\"protocol\":\"hysteria2\",\"settings\":{\"address\":\"h.example.com\",\"port\":443,\"password\":\"pw\",\"up\":\"fast\"}}]}");
	NOT_CONTAINS(r.yaml, "up:"); CHECK(notes_have(&r.notes, "\"fast\" is not one Hysteria reads"));
	r = converted("{\"outbounds\":[{\"protocol\":\"hysteria2\",\"settings\":{\"address\":\"h.example.com\",\"port\":443,\"password\":\"pw\",\"up\":\"50\",\"down\":\"200\"}}]}");
	CONTAINS(r.yaml, "up: 50 Mbps"); CONTAINS(r.yaml, "down: 200 Mbps");
	r = converted("{\"outbounds\":[{\"protocol\":\"hysteria\",\"settings\":{\"servers\":[{\"address\":\"h.example.com\",\"port\":443,\"auth_str\":\"pw\",\"up\":\"640 KBps\",\"down\":\"1 MBps\"}]},\"streamSettings\":{\"security\":\"tls\",\"tlsSettings\":{\"serverName\":\"h.example.com\"}}}]}");
	CONTAINS(r.yaml, "type: hysteria"); CONTAINS(r.yaml, "up: 640 KBps"); CONTAINS(r.yaml, "down: 1 MBps");
	r = convert("{\"outbounds\":[{\"protocol\":\"hysteria\",\"settings\":{\"servers\":[{\"address\":\"h.example.com\",\"port\":443,\"auth_str\":\"pw\",\"up\":\"fast\",\"down\":\"fast\"}]}}]}");
	CHECK(r.status == MH_UNSUPPORTED && notes_have(&r.notes, "\"fast\" is not a rate Hysteria reads"));
	r = convert("{\"outbounds\":[{\"protocol\":\"hysteria2\",\"settings\":{\"address\":\"h.example.com\",\"port\":443}}]}");
	CHECK(r.status == MH_UNSUPPORTED && notes_have(&r.notes, "password"));
}

static void test_routing_forms(void)
{
	struct MhResult r;
	GROUP("routing forms");
	r = converted(routing_config("{\"rules\":[{\"type\":\"field\",\"domain\":[\"full:a.test\",\"domain:b.test\",\"regexp:^c.*$\",\"geosite:google\",\"keyword\"],\"outboundTag\":\"direct\"}]}", "", ""));
	CONTAINS(r.yaml, "DOMAIN,a.test"); CONTAINS(r.yaml, "DOMAIN-SUFFIX,b.test"); CONTAINS(r.yaml, "DOMAIN-REGEX,^c.*$");
	CONTAINS(r.yaml, "GEOSITE,google"); CONTAINS(r.yaml, "DOMAIN-KEYWORD,keyword"); CONTAINS(r.yaml, "OR,((");
	r = converted(routing_config("{\"rules\":[{\"type\":\"field\",\"domain\":[\"full:a.test\"],\"port\":\"443\",\"outboundTag\":\"direct\"}]}", "", ""));
	CONTAINS(r.yaml, "AND,((DOMAIN,a.test),(DST-PORT,443)),DIRECT");
	r = converted(routing_config("{\"domainStrategy\":\"AsIs\",\"rules\":[{\"type\":\"field\",\"ip\":[\"127.0.0.0/8\"],\"outboundTag\":\"direct\"}]}", "", ""));
	CONTAINS(r.yaml, "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve");
	r = converted(routing_config("{\"domainStrategy\":\"IPIfNonMatch\",\"rules\":[{\"type\":\"field\",\"ip\":[\"127.0.0.0/8\"],\"outboundTag\":\"direct\"}]}", "", ""));
	CONTAINS(r.yaml, "IP-CIDR,127.0.0.0/8,DIRECT"); NOT_CONTAINS(r.yaml, "127.0.0.0/8,DIRECT,no-resolve");
	r = converted(routing_config("{\"rules\":[{\"type\":\"field\",\"ip\":[\"geoip:!cn\"],\"outboundTag\":\"direct\"}]}", "", ""));
	CONTAINS(r.yaml, "AND,((OR,((IP-CIDR,0.0.0.0/0,no-resolve),(IP-CIDR6,::/0,no-resolve)))");
	CONTAINS(r.yaml, "(NOT,((GEOIP,cn,no-resolve)))");
	r = converted(routing_config("{\"rules\":[{\"type\":\"field\",\"ip\":[\"geoip:!private\"],\"outboundTag\":\"direct\"}]}", "", ""));
	CONTAINS(r.yaml, "(NOT,((GEOIP,private,no-resolve)))");
	r = converted(routing_config("{\"rules\":[{\"type\":\"field\",\"source\":[\"geoip:!cn\",\"1.2.3.4\",\"ext:geoip.dat:x\"],\"outboundTag\":\"proxy\"}]}", "", ""));
	CONTAINS(r.yaml, "NOT,((SRC-GEOIP,cn))"); CONTAINS(r.yaml, "SRC-IP-CIDR,1.2.3.4/32"); NOT_CONTAINS(r.yaml, "ext:");
	r = converted(routing_config("{\"rules\":[{\"type\":\"field\",\"domain\":[\"full:a.test\"],\"outboundTag\":\"block\"},{\"type\":\"field\",\"domain\":[\"full:b.test\"],\"outboundTag\":\"direct\"}]}", "", ""));
	CONTAINS(r.yaml, "DOMAIN,a.test,REJECT"); CONTAINS(r.yaml, "DOMAIN,b.test,DIRECT");
	CHECK(strstr(r.yaml, "DOMAIN,a.test") < strstr(r.yaml, "MATCH,PROXY"));
	r = converted(routing_config("{\"rules\":[{\"domain\":[\"regexp:^.*\\\\.example\\\\.com$\"],\"outboundTag\":\"direct\"},{\"domain\":[\"regexp:(?P<host>ab)+\"],\"outboundTag\":\"direct\"}]}", "", ""));
	CONTAINS(r.yaml, "DOMAIN-REGEX,^.*\\.example\\.com$"); CONTAINS(r.yaml, "DOMAIN-REGEX,(?<host>ab)+");
	r = converted(routing_config("{\"rules\":[{\"domain\":[\"regexp:\\\\C\"],\"outboundTag\":\"direct\"}]}", "", ""));
	NOT_CONTAINS(r.yaml, "DOMAIN-REGEX"); CHECK(notes_have(&r.notes, "narrows by domain"));
	r = converted(routing_config("{\"rules\":[{\"domain\":[\"ext:x.dat:cn\",\"full:ok.com\"],\"ip\":[\"203.0.113.0/24\"],\"outboundTag\":\"direct\"}]}", "", ""));
	CONTAINS(r.yaml, "AND,((DOMAIN,ok.com),(IP-CIDR,203.0.113.0/24");
	r = converted(routing_config("{\"rules\":[{\"domain\":[\"ext:x.dat:cn\"],\"ip\":[\"203.0.113.0/24\"],\"outboundTag\":\"direct\"}]}", "", ""));
	NOT_CONTAINS(r.yaml, "203.0.113.0/24,DIRECT"); CHECK(notes_have(&r.notes, "narrows by domain"));
	r = converted(routing_config("{\"rules\":[{\"protocol\":[\"bittorrent\"],\"outboundTag\":\"block\"}]}", "", ""));
	CHECK(occurrences(r.yaml, "MATCH,") == 1); CONTAINS(r.yaml, "MATCH,PROXY"); NOT_CONTAINS(r.yaml, "MATCH,REJECT");
	r = converted(routing_config("{\"rules\":[{\"domain\":[\"ads.example.com\"],\"protocol\":[\"bittorrent\"],\"outboundTag\":\"block\"}]}", "", ""));
	NOT_CONTAINS(r.yaml, "DOMAIN,ads.example.com,REJECT");
	r = converted(routing_config("{\"rules\":[{\"domain\":[\"ext:geoip.dat:cn\",\"full:ok.example.com\"],\"outboundTag\":\"block\"}]}", "", ""));
	CONTAINS(r.yaml, "DOMAIN,ok.example.com,REJECT");
	r = converted(routing_config("{\"rules\":[{\"network\":\"tcp,udp\",\"outboundTag\":\"proxy\"}]}", "", ""));
	CHECK(occurrences(r.yaml, "MATCH,") == 1); CONTAINS(r.yaml, "MATCH,vless-a.example.com:443");
	r = converted(routing_config("{\"rules\":[{\"port\":\"80,443,1000-2000,bad\",\"sourcePort\":\"53\",\"user\":[\"alice\"],\"inboundTag\":[\"in\"],\"network\":\"tcp\",\"outboundTag\":\"proxy\"}]}", "", ""));
	CONTAINS(r.yaml, "DST-PORT,80/443/1000-2000"); CONTAINS(r.yaml, "SRC-PORT,53"); CONTAINS(r.yaml, "IN-USER,alice");
	CONTAINS(r.yaml, "IN-NAME,in"); CONTAINS(r.yaml, "NETWORK,tcp"); CHECK(notes_have(&r.notes, "port \"bad\""));
}

static void test_sniffer_dns(void)
{
	struct MhResult r;
	GROUP("sniffer and DNS");
	r = converted("{\"remarks\":\"N\",\"inbounds\":[{\"tag\":\"in\",\"port\":10808,\"protocol\":\"socks\",\"settings\":{},\"sniffing\":{\"enabled\":true,\"destOverride\":[\"http\",\"tls\",\"quic\"],\"domainsExcluded\":[\"courier.push.apple.com\",\"domain:example.com\"]}}],\"outbounds\":[{\"protocol\":\"vless\",\"tag\":\"proxy\",\"settings\":{\"vnext\":[{\"address\":\"a.example.com\",\"port\":443,\"users\":[{\"id\":\"u\"}]}]},\"streamSettings\":{\"network\":\"tcp\"}}]}");
	CONTAINS(r.yaml, "override-destination: true"); CONTAINS(r.yaml, "HTTP:"); CONTAINS(r.yaml, "TLS:"); CONTAINS(r.yaml, "QUIC:");
	CONTAINS(r.yaml, "ports: [1-65535]"); CONTAINS(r.yaml, "skip-domain: [courier.push.apple.com, +.example.com]");
	r = converted("{\"inbounds\":[{\"sniffing\":{\"enabled\":true,\"destOverride\":[\"tls\"],\"routeOnly\":true}}],\"outbounds\":[{\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"a.example.com\",\"port\":443,\"users\":[{\"id\":\"u\"}]}]}}]}");
	CONTAINS(r.yaml, "override-destination: false"); NOT_CONTAINS(r.yaml, "HTTP:");
	r = converted("{\"inbounds\":[{\"sniffing\":{\"enabled\":false,\"destOverride\":[\"tls\"]}}],\"outbounds\":[{\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"a.example.com\",\"port\":443,\"users\":[{\"id\":\"u\"}]}]}}]}");
	NOT_CONTAINS(r.yaml, "sniffer:");
	r = converted(routing_config("{\"rules\":[]}", "{\"servers\":[\"8.8.8.8\",{\"address\":\"https://1.1.1.1/dns-query\",\"domains\":[\"domain:a.test\",\"full:b.test\",\"geosite:google\"]}],\"queryStrategy\":\"UseIPv4\",\"hosts\":{\"pinned.test\":\"9.9.9.9\"}}", ""));
	CONTAINS(r.yaml, "nameserver: [8.8.8.8]"); CONTAINS(r.yaml, "nameserver-policy:");
	CONTAINS(r.yaml, "+.a.test:"); CONTAINS(r.yaml, "b.test:"); CONTAINS(r.yaml, "geosite:google:");
	CONTAINS(r.yaml, "ipv6: false"); CONTAINS(r.yaml, "pinned.test: 9.9.9.9");
	r = converted(routing_config("{\"rules\":[]}", "{\"servers\":[{\"address\":\"77.88.8.8\",\"domains\":[\"domain:.download\",\"domain:download\"]}]}", ""));
	CONTAINS(r.yaml, "  .download: [77.88.8.8]");
	CONTAINS(r.yaml, "  +.download: [77.88.8.8]");
	NOT_CONTAINS(r.yaml, "+..download");
	r = converted(routing_config("{\"rules\":[]}", "{\"servers\":[\"fakedns\",\"8.8.8.8\"]}", ""));
	CONTAINS(r.yaml, "enhanced-mode: fake-ip");
	r = converted(routing_config("{\"rules\":[]}", "{\"servers\":[\"8.8.8.8\"],\"hosts\":{\"a.example\":[\"1.2.3.4\",\"n.example\",\"5.6.7.8\"],\"b.example\":[\"n1.example\",\"n2.example\"],\"c.example\":[\"9.9.9.9\",\"n.example\"]}}", ""));
	CONTAINS(r.yaml, "a.example: [1.2.3.4, 5.6.7.8]"); CONTAINS(r.yaml, "c.example: 9.9.9.9"); NOT_CONTAINS(r.yaml, "b.example:");
	r = converted(routing_config("{\"rules\":[]}", "{\"servers\":[\"8.8.8.8\"],\"hosts\":{\"a.example\":\"\",\"b.example\":\"LOCALHOST\",\"c.example\":\"::zz\",\"d.example\":\"fe80::1%\",\"e.example\":\"n.example.com\",\"f.example\":\"fd00::1\",\"g.example\":[\"01.2.3.4\"]}}", ""));
	NOT_CONTAINS(r.yaml, "  a.example:"); NOT_CONTAINS(r.yaml, "  b.example:"); NOT_CONTAINS(r.yaml, "  c.example:"); NOT_CONTAINS(r.yaml, "  d.example:");
	CONTAINS(r.yaml, "e.example: n.example.com"); CONTAINS(r.yaml, "f.example: "); CONTAINS(r.yaml, "g.example: 01.2.3.4");
	r = converted(routing_config("{\"rules\":[]}", "{\"servers\":[\"fakedns\",\"8.8.8.8\"]}", "[{\"ipPool\":\"fc00::/18\"},{\"ipPool\":\"198.18.0.0/15\"}]"));
	CONTAINS(r.yaml, "fake-ip-range: 198.18.0.0/15"); CONTAINS(r.yaml, "fake-ip-range6: fc00::/18");
	r = converted(routing_config("{\"rules\":[]}", "{\"servers\":[\"fakedns\",\"8.8.8.8\"]}", "[{\"ipPool\":\"198.18.0.0/08\"},{\"ipPool\":\"198.18.0.0/29\"},{\"ipPool\":\"fc00::/125\"}]"));
	CONTAINS(r.yaml, "fake-ip-range: 198.18.0.0/29"); CONTAINS(r.yaml, "fake-ip-range6: fc00::/125"); NOT_CONTAINS(r.yaml, "/08");
	r = converted(routing_config("{\"rules\":[]}", "{\"servers\":[{\"address\":\"4.2.2.2\",\"skipFallback\":true},\"8.8.8.8\"]}", ""));
	CONTAINS(r.yaml, "nameserver: [8.8.8.8]"); NOT_CONTAINS(r.yaml, "nameserver: [4.2.2.2");
	r = converted(routing_config("{\"rules\":[]}", "{\"servers\":[{\"address\":\"1.1.1.1\",\"domains\":[\"domain:a.example\"],\"skipFallback\":true},{\"address\":\"9.9.9.9\",\"domains\":[\"domain:b.example\"]}]}", ""));
	CONTAINS(r.yaml, "nameserver: [9.9.9.9]"); NOT_CONTAINS(r.yaml, "nameserver: [system]");
	r = converted(routing_config("{\"rules\":[]}", "{\"servers\":[\"localhost\"]}", "")); CONTAINS(r.yaml, "nameserver: [system]");
	r = converted(routing_config("{\"rules\":[]}", "{\"servers\":[{\"address\":\"2001:4860:4860::8888\",\"port\":5353}]}", ""));
	CONTAINS(r.yaml, "[2001:4860:4860::8888]:5353");
	r = converted(routing_config("{\"rules\":[]}", "{\"servers\":[\"tcp://[2001:4860:4860::8888]:5353\"]}", ""));
	CONTAINS(r.yaml, "tcp://[2001:4860:4860::8888]:5353");
	r = converted(routing_config("{\"rules\":[]}", "{\"servers\":[\"2001:4860:4860::8888\"]}", ""));
	CONTAINS(r.yaml, "nameserver: [2001:4860:4860::8888]");
	r = converted(routing_config("{\"rules\":[]}", "{\"servers\":[{\"address\":\"8.8.8.8\",\"domains\":[\"keyword:goog\"]}]}", ""));
	NOT_CONTAINS(r.yaml, "keyword"); CHECK(notes_have(&r.notes, "no nameserver-policy form"));
	r = converted(routing_config("{\"rules\":[]}", "{\"servers\":[\"8.8.8.8\"],\"disableCache\":true,\"disableFallback\":true}", ""));
	CHECK(notes_have(&r.notes, "disableCache")); CHECK(!notes_have(&r.notes, "disableFallback")); CONTAINS(r.yaml, "nameserver: [8.8.8.8]");
}

static void test_balancers_chains_merge(void)
{
	struct MhResult r;
	GROUP("balancers, chains and merge");
	r = converted(fmt("{\"remarks\":\"Germany\",\"outbounds\":[%s,%s,%s],\"routing\":{\"balancers\":[{\"tag\":\"b\",\"selector\":[\"proxy\"],\"strategy\":{\"type\":\"leastPing\"}}],\"rules\":[{\"balancerTag\":\"b\"}]}}",
		node("proxy-de-1"), node("proxy-de-2"), node("other")));
	CONTAINS(r.yaml, "# Xray balancer \"b\", strategy leastPing"); CONTAINS(r.yaml, "- name: Germany\n    type: url-test");
	CONTAINS(r.yaml, "proxy-de-1"); CONTAINS(r.yaml, "proxy-de-2"); CONTAINS(r.yaml, "Germany #other");
	CHECK(occurrences(r.yaml, "- Germany\n") >= 2);
	r = converted(fmt("{\"remarks\":\"NL\",\"outbounds\":[%s,%s],\"routing\":{\"balancers\":[{\"tag\":\"b\",\"selector\":[\"nl-\"],\"fallbackTag\":\"spare\"}]}}", node("nl-1"), node("spare")));
	CONTAINS(r.yaml, "- name: NL pool"); CONTAINS(r.yaml, "- name: NL\n    type: fallback");
	r = converted(fmt("{\"outbounds\":[%s,%s],\"routing\":{\"balancers\":[{\"tag\":\"bal\",\"selector\":[\"a\",\"b\"],\"strategy\":{\"type\":\"roundRobin\"}}],\"rules\":[{\"type\":\"field\",\"network\":\"tcp,udp\",\"balancerTag\":\"bal\"}]}}", node("a"), node("b")));
	CONTAINS(r.yaml, "type: load-balance"); CONTAINS(r.yaml, "strategy: round-robin");
	r = converted(fmt("{\"outbounds\":[%s,%s],\"routing\":{\"balancers\":[{\"tag\":\"bal\",\"selector\":[\"a\",\"b\"]}],\"rules\":[{\"type\":\"field\",\"network\":\"tcp,udp\",\"balancerTag\":\"bal\"}]}}", node("a"), node("b")));
	CHECK(notes_have(&r.notes, "names no strategy, so it ran Xray's default, random")); CONTAINS(r.yaml, "type: load-balance");
	r = converted(fmt("{\"outbounds\":[%s,%s],\"routing\":{\"balancers\":[{\"tag\":\"bal\",\"selector\":[\"a\",\"b\"],\"strategy\":{\"type\":\"random\"}}],\"rules\":[{\"type\":\"field\",\"network\":\"tcp,udp\",\"balancerTag\":\"bal\"}]}}", node("a"), node("b")));
	CHECK(notes_have(&r.notes, "takes the nodes in turn"));
	r = converted(fmt("{\"outbounds\":[%s,%s],\"routing\":{\"balancers\":[{\"tag\":\"bal\",\"selector\":[\"a\",\"b\"],\"fallbackTag\":\"b\",\"strategy\":{\"type\":\"leastPing\"}}],\"rules\":[{\"type\":\"field\",\"network\":\"tcp,udp\",\"balancerTag\":\"bal\"}]}}", node("a"), node("b")));
	CONTAINS(r.yaml, "- bal\n");
	r = converted(fmt("{\"outbounds\":[%s,%s,{\"tag\":\"z\",\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"z.example.com\",\"port\":443,\"users\":[{\"id\":\"u\",\"encryption\":\"none\"}]}]},\"streamSettings\":{\"network\":\"tcp\",\"security\":\"tls\",\"tlsSettings\":{\"serverName\":\"z.example.com\"},\"sockopt\":{\"dialerProxy\":\"x\"}},\"proxySettings\":{\"tag\":\"y\"}}]}", node("x"), node("y")));
	CONTAINS(r.yaml, "- name: z"); CONTAINS(r.yaml, "dialer-proxy: 'y'"); CHECK(notes_have(&r.notes, "proxySettings.tag \"y\" was followed"));
	r = converted(fmt("{\"outbounds\":[%s,{\"tag\":\"z\",\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"z.example.com\",\"port\":443,\"users\":[{\"id\":\"u\"}]}]},\"proxySettings\":{\"tag\":\"missing\"}}]}", node("x")));
	CHECK(r.converted == 1 && r.skipped == 1); NOT_CONTAINS(r.yaml, "z.example.com"); CHECK(notes_have(&r.notes, "produced no proxy here"));
	r = convert("{\"outbounds\":[{\"tag\":\"x\",\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"x.example.com\",\"port\":443,\"users\":[{\"id\":\"u\"}]}]},\"proxySettings\":{\"tag\":\"y\"}},{\"tag\":\"y\",\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"y.example.com\",\"port\":443,\"users\":[{\"id\":\"u\"}]}]},\"proxySettings\":{\"tag\":\"x\"}}]}");
	CHECK(r.status == MH_UNSUPPORTED && r.converted == 0 && r.skipped == 2); CHECK(notes_have(&r.notes, "leads back to it in a circle"));
	r = convert("{\"outbounds\":[{\"protocol\":\"freedom\",\"tag\":\"f1\",\"proxySettings\":{\"tag\":\"f2\"}},{\"protocol\":\"freedom\",\"tag\":\"f2\",\"proxySettings\":{\"tag\":\"f1\"}},{\"tag\":\"x\",\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"x.example.com\",\"port\":443,\"users\":[{\"id\":\"u\"}]}]},\"proxySettings\":{\"tag\":\"f1\"}}]}");
	CHECK(r.status == MH_UNSUPPORTED && notes_have(&r.notes, "circle of freedom outbounds"));
	{
		const char *a = fmt("{\"remarks\":\"A\",\"outbounds\":[{%s},{\"protocol\":\"freedom\",\"tag\":\"DIRECT\"}],\"routing\":{\"rules\":[{\"domain\":[\"only-a.com\"],\"outboundTag\":\"DIRECT\"},{\"domain\":[\"shared.example.com\"],\"outboundTag\":\"DIRECT\"},{\"network\":\"tcp,udp\",\"outboundTag\":\"proxy\"}]}}",
			"\"protocol\":\"vless\",\"tag\":\"proxy\",\"settings\":{\"vnext\":[{\"address\":\"a.example.com\",\"port\":443,\"users\":[{\"id\":\"u\"}]}]},\"streamSettings\":{\"network\":\"tcp\"}");
		const char *b = fmt("{\"remarks\":\"B\",\"outbounds\":[{%s},{\"protocol\":\"freedom\",\"tag\":\"DIRECT\"}],\"routing\":{\"rules\":[{\"domain\":[\"only-b.com\"],\"outboundTag\":\"DIRECT\"},{\"domain\":[\"shared.example.com\"],\"outboundTag\":\"DIRECT\"},{\"network\":\"tcp,udp\",\"outboundTag\":\"proxy\"}]}}",
			"\"protocol\":\"vless\",\"tag\":\"proxy\",\"settings\":{\"vnext\":[{\"address\":\"b.example.com\",\"port\":443,\"users\":[{\"id\":\"u\"}]}]},\"streamSettings\":{\"network\":\"tcp\"}");
		r = converted(fmt("[%s,%s]", a, b));
		CONTAINS(r.yaml, "only-a.com"); CONTAINS(r.yaml, "only-b.com"); CHECK(occurrences(r.yaml, "shared.example.com") == 1);
		CHECK(occurrences(r.yaml, "MATCH,") == 1); CONTAINS(r.yaml, "MATCH,PROXY"); CHECK(notes_have(&r.notes, "rule for everything else was dropped"));
	}
	{
		const char *direct = "{\"remarks\":\"Bypass\",\"outbounds\":[{\"protocol\":\"vless\",\"tag\":\"proxy\",\"settings\":{\"vnext\":[{\"address\":\"a.example.com\",\"port\":443,\"users\":[{\"id\":\"u\"}]}]},\"streamSettings\":{\"network\":\"tcp\"}},{\"protocol\":\"freedom\",\"tag\":\"DIRECT\"}],\"routing\":{\"rules\":[{\"domain\":[\"vk.com\"],\"outboundTag\":\"DIRECT\"}]}}";
		const char *plain = "{\"remarks\":\"Plain\",\"outbounds\":[{\"protocol\":\"vless\",\"tag\":\"proxy\",\"settings\":{\"vnext\":[{\"address\":\"b.example.com\",\"port\":443,\"users\":[{\"id\":\"u\"}]}]},\"streamSettings\":{\"network\":\"tcp\"}}],\"routing\":{\"rules\":[{\"domain\":[\"vk.com\"],\"outboundTag\":\"proxy\"}]}}";
		r = converted(fmt("[%s,%s]", direct, plain));
		CHECK(occurrences(r.yaml, "vk.com") == 1); CONTAINS(r.yaml, "DOMAIN-KEYWORD,vk.com,DIRECT"); CHECK(notes_have(&r.notes, "same traffic to different places"));
	}
}

static const char *test_pem =
	"-----BEGIN CERTIFICATE-----\n"
	"MIIBhTCCASugAwIBAgIUMB/k82WRxi+BSNoWANL9eplJB7YwCgYIKoZIzj0EAwIw\n"
	"FzEVMBMGA1UEAwwMdGVzdC5leGFtcGxlMCAXDTI2MDkyNDAyMzE1M1oYDzIxMjYw\n"
	"ODMxMDIzMTUzWjAXMRUwEwYDVQQDDAx0ZXN0LmV4YW1wbGUwWTATBgcqhkjOPQIB\n"
	"BggqhkjOPQMBBwNCAAQMJfyJelOeNmwTMspeAEB3FzUSVjlXjMYRunui7zOUnSQI\n"
	"hQXmwz6CPUGrJu0FQyq7pkM970rfwlqCl1s4Y4gvo1MwUTAdBgNVHQ4EFgQUS+iZ\n"
	"xrDVaAa4Fr+C5s51y1CGLiMwHwYDVR0jBBgwFoAUS+iZxrDVaAa4Fr+C5s51y1CG\n"
	"LiMwDwYDVR0TAQH/BAUwAwEB/zAKBggqhkjOPQQDAgNIADBFAiEA0FOntslprby/\n"
	"ZKbXVQGerVa2yEUmRRL+qhRvmjQ469kCIH1SWUNg9xQmh4wj40a6go1BolFGnECR\n"
	"0RNnHF1Chkli\n-----END CERTIFICATE-----";

static const char *tls_case(const char *tls)
{
	return fmt("{\"outbounds\":[{\"protocol\":\"vless\",\"tag\":\"proxy\",\"settings\":{\"vnext\":[{\"address\":\"a.example.com\",\"port\":443,\"users\":[{\"id\":\"u\",\"encryption\":\"none\"}]}]},\"streamSettings\":{\"network\":\"tcp\",\"security\":\"tls\",\"tlsSettings\":%s}}]}", tls);
}

static void test_tls_diagnostics(void)
{
	struct MhResult r;
	GROUP("TLS and diagnostics");
	r = converted(tls_case("{\"serverName\":\"a.example.com\",\"fingerprint\":\"hello_chrome_120\",\"pinnedPeerCertSha256\":[\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\",\"bad\"],\"echConfigList\":\"AA==\",\"verifyPeerCertByName\":[\"one.example.com\",\"two.example.com\"]}"));
	CONTAINS(r.yaml, "client-fingerprint: chrome120"); CONTAINS(r.yaml, "fingerprint: '0000000000000000000000000000000000000000000000000000000000000000'");
	CONTAINS(r.yaml, "ech-opts:"); CONTAINS(r.yaml, "config: AA=="); CONTAINS(r.yaml, "name-cert-verify: one.example.com");
	CHECK(notes_have(&r.notes, "lists 2 pins")); CHECK(notes_have(&r.notes, "verifies against one"));
	r = converted(tls_case("{\"serverName\":\"a.example.com\",\"fingerprint\":\"randomizedNoALPN\"}"));
	CONTAINS(r.yaml, "client-fingerprint: randomized"); CHECK(notes_have(&r.notes, "used \"randomized\""));
	r = converted(tls_case("{\"serverName\":\"a.example.com\",\"pinnedPeerCertSha256\":[\"bad\"],\"echConfigList\":\"%%%\"}"));
	CHECK(notes_have(&r.notes, "could not decode tlsSettings.pinnedPeerCertSha256"));
	CHECK(notes_have(&r.notes, "could not decode tlsSettings.echConfigList")); CONTAINS(r.yaml, "enable: true");
	r = converted(tls_case("{\"serverName\":\"a.example.com\",\"pinnedPeerCertificatePublicKeySha256\":[\"bad\"],\"pinnedPeerCertificateChainSha256\":[\"bad\"]}"));
	CHECK(notes_have(&r.notes, "pins the public key")); CHECK(notes_have(&r.notes, "whole certificate chain")); NOT_CONTAINS(r.yaml, "fingerprint:");
	r = converted(tls_case("{\"serverName\":\"a.example.com\",\"minVersion\":\"1.2\",\"maxVersion\":\"1.3\",\"curvePreferences\":[\"X25519\"],\"cipherSuites\":\"x\",\"disableSystemRoot\":true,\"masterKeyLog\":\"/tmp/key\",\"enableSessionResumption\":false}"));
	CHECK(notes_have(&r.notes, "minVersion")); CHECK(notes_have(&r.notes, "maxVersion")); CHECK(notes_have(&r.notes, "curvePreferences"));
	CHECK(notes_have(&r.notes, "cipherSuites")); CHECK(notes_have(&r.notes, "disableSystemRoot")); CHECK(notes_have(&r.notes, "masterKeyLog")); CHECK(notes_have(&r.notes, "enableSessionResumption"));
	r = converted(tls_case(fmt("{\"serverName\":\"a.example.com\",\"certificates\":[{\"usage\":\"verify\",\"certificate\":[\"%s\"]}]}", test_pem)));
	CONTAINS(r.yaml, "custom-certifactes:"); CONTAINS(r.yaml, "BEGIN CERTIFICATE");
	r = convert("{\"outbounds\":[{\"protocol\":\"http\",\"settings\":{\"servers\":[{\"address\":\"a.example.com\",\"port\":443}]},\"streamSettings\":{\"security\":\"tls\",\"tlsSettings\":{\"serverName\":\"a.example.com\",\"certificates\":[{\"usage\":\"verify\",\"certificate\":[\"-----BEGIN CERTIFICATE-----\\nMIIBhTCCASugAwIBAgIUMB/k82WRxi+BSNoWANL9eplJB7YwCgYIKoZIzj0EAwIw\\nFzEVMBMGA1UEAwwMdGVzdC5leGFtcGxlMCAXDTI2MDkyNDAyMzE1M1oYDzIxMjYw\\nODMxMDIzMTUzWjAXMRUwEwYDVQQDDAx0ZXN0LmV4YW1wbGUwWTATBgcqhkjOPQIB\\nBggqhkjOPQMBBwNCAAQMJfyJelOeNmwTMspeAEB3FzUSVjlXjMYRunui7zOUnSQI\\nhQXmwz6CPUGrJu0FQyq7pkM970rfwlqCl1s4Y4gvo1MwUTAdBgNVHQ4EFgQUS+iZ\\nxrDVaAa4Fr+C5s51y1CGLiMwHwYDVR0jBBgwFoAUS+iZxrDVaAa4Fr+C5s51y1CG\\nLiMwDwYDVR0TAQH/BAUwAwEB/zAKBggqhkjOPQQDAgNIADBFAiEA0FOntslprby/\\nZKbXVQGerVa2yEUmRRL+qhRvmjQ469kCIH1SWUNg9xQmh4wj40a6go1BolFGnECR\\n0RNnHF1Chkli\\n-----END CERTIFICATE-----\"]}]}}}]}");
	CHECK(r.status == MH_UNSUPPORTED && notes_have(&r.notes, "HTTP proxy cannot be given"));
	r = convert("{\"remarks\":\"N\",\"outbounds\":[{\"protocol\":\"vless\",\"tag\":\"bad\",\"settings\":{\"vnext\":[{\"address\":\"bad.example.com\",\"port\":0,\"users\":[{\"id\":\"u\"}]}]}}]}");
	CHECK(r.status == MH_UNSUPPORTED); CHECK(r.notes.n && !strncmp(r.notes.v[0], "skipped:", 8));
	r = converted("{\"remarks\":\"N\",\"outbounds\":[{\"protocol\":\"vless\",\"tag\":\"bad\",\"settings\":{\"vnext\":[{\"address\":\"bad.example.com\",\"port\":0,\"users\":[{\"id\":\"u\"}]}]}},{\"protocol\":\"vless\",\"tag\":\"good\",\"settings\":{\"vnext\":[{\"address\":\"a.example.com\",\"port\":443,\"users\":[{\"id\":\"u\"}]}]},\"streamSettings\":{\"network\":\"ws\",\"wsSettings\":{\"heartbeatPeriod\":10}}}]}");
	CHECK(r.converted == 1 && r.skipped == 1); CHECK(r.notes.n && !strncmp(r.notes.v[0], "skipped:", 8));
	CONTAINS(r.yaml, "a.example.com"); NOT_CONTAINS(r.yaml, "bad.example.com"); CHECK(notes_have(&r.notes, "heartbeatPeriod"));
}

static void test_dns_answer_filters(void)
{
	struct MhResult r;
	GROUP("DNS answer filters and client subnets");
	r = converted(routing_config("{\"rules\":[]}", "{\"servers\":[{\"address\":\"94.140.14.14\",\"expectIPs\":[\"geoip:cn\"]},\"8.8.8.8\"]}", ""));
	CONTAINS(r.yaml, "nameserver: [94.140.14.14]"); CONTAINS(r.yaml, "fallback: [8.8.8.8]"); CONTAINS(r.yaml, "geoip-code: CN");
	r = converted(routing_config("{\"rules\":[]}", "{\"servers\":[{\"address\":\"94.140.14.14\",\"expectIPs\":[\"geoip:cn\"]},{\"address\":\"9.9.9.9\",\"expectIPs\":[\"geoip:us\"]},\"8.8.8.8\"]}", ""));
	CONTAINS(r.yaml, "geoip-code: CN"); CHECK(notes_have(&r.notes, "takes only the country leading Xray's order"));
	CHECK(notes_have(&r.notes, "9.9.9.9") && !notes_have(&r.notes, "answers every name"));
	r = converted(routing_config("{\"rules\":[]}", "{\"disableFallback\":true,\"servers\":[{\"address\":\"94.140.14.14\",\"expectIPs\":[\"geoip:cn\"]},\"8.8.8.8\"]}", ""));
	NOT_CONTAINS(r.yaml, "fallback-filter"); CHECK(notes_have(&r.notes, "returns nothing for an answer that fails it"));
	r = converted(routing_config("{\"rules\":[]}", "{\"servers\":[{\"address\":\"94.140.14.14\",\"expectedIPs\":\"geoip:cn\"},\"8.8.8.8\"]}", ""));
	CONTAINS(r.yaml, "geoip-code: CN");
	r = converted(routing_config("{\"rules\":[]}", "{\"servers\":[{\"address\":\"94.140.14.14\",\"expectIPs\":[\"geoip:cn\"]},{\"address\":\"1.1.1.1\",\"finalQuery\":true},\"8.8.8.8\"]}", ""));
	CONTAINS(r.yaml, "fallback: [1.1.1.1]");
	r = converted(routing_config("{\"rules\":[]}", "{\"disableFallback\":true,\"servers\":[{\"address\":\"https://dns.adguard.com/dns-query\",\"domains\":[\"domain:example.cn\"]},\"8.8.8.8\"]}", ""));
	CONTAINS(r.yaml, "nameserver: [https://dns.adguard.com/dns-query]");
	r = converted(routing_config("{\"rules\":[]}", "{\"servers\":[{\"address\":\"1.1.1.1\",\"skipFallback\":true,\"domains\":[\"domain:a.test\"]},{\"address\":\"8.8.8.8\",\"skipFallback\":true}]}", ""));
	CONTAINS(r.yaml, "nameserver: [1.1.1.1]");
	r = converted(routing_config("{\"rules\":[]}", "{\"disableFallback\":true,\"servers\":[\"fakedns\",\"8.8.8.8\"]}", ""));
	CHECK(notes_have(&r.notes, "is the only one Xray asks about a name no domains match"));
	r = converted(routing_config("{\"rules\":[]}", "{\"clientIp\":\"9.9.9.9\",\"servers\":[\"8.8.8.8\",{\"address\":\"1.1.1.1\",\"clientIP\":\"1.2.3.4\"},\"localhost\"]}", ""));
	CONTAINS(r.yaml, "8.8.8.8#ecs=9.9.9.0/24&ecs-override=true");
	CONTAINS(r.yaml, "1.1.1.1#ecs=1.2.3.0/24&ecs-override=true"); NOT_CONTAINS(r.yaml, "system#");
}

static const char *vmess_stream_config(const char *stream)
{
	return fmt("{\"outbounds\":[{\"protocol\":\"vmess\",\"tag\":\"k\",\"settings\":{\"vnext\":[{"
		"\"address\":\"k.example.com\",\"port\":443,\"users\":[{\"id\":\"b831381d-6324-4d53-ad4f-8cda48b30811\"}]}]},"
		"\"streamSettings\":%s}]}", stream);
}

static void test_mkcp_masks(void)
{
	static const char *const refused[][2] = {
		{"{\"network\":\"kcp\",\"finalmask\":{\"udp\":[{\"type\":\"header-srtp\"}]}}", "with no seed or original mask under it"},
		{"{\"network\":\"kcp\",\"finalmask\":{\"udp\":[{\"type\":\"mkcp-original\"},{\"type\":\"mkcp-original\"}]}}", "more than one"},
		{"{\"network\":\"kcp\",\"kcpSettings\":{\"header\":{\"type\":\"dns\"}}}", "\"dns\" is not one mihomo"},
		{"{\"network\":\"kcp\",\"kcpSettings\":{\"seed\":\"\"}}", "keyed by an empty seed, which mihomo takes for none"},
		{"{\"network\":\"kcp\",\"finalmask\":{\"udp\":[{\"type\":\"mkcp-aes128gcm\"}]}}", "keyed by an empty seed, which mihomo takes for none"},
		{"{\"network\":\"kcp\",\"finalmask\":{\"udp\":[{\"type\":\"header-foo\"},{\"type\":\"mkcp-original\"}]}}", "the mKCP header \"foo\", which no Xray has"}
	};
	struct MhResult r;
	size_t i;
	GROUP("mKCP mask generations");
	r = converted(vmess_stream_config("{\"network\":\"kcp\",\"finalmask\":{\"udp\":[{\"type\":\"header-wechat\"},{\"type\":\"mkcp-aes128gcm\",\"settings\":{\"password\":\"s3cret\"}}]}}"));
	CONTAINS(r.yaml, "seed: s3cret"); CONTAINS(r.yaml, "header: wechat-video");
	r = convert(vmess_stream_config("{\"network\":\"kcp\",\"finalmask\":{\"udp\":[{\"type\":\"mkcp-aes128gcm\",\"settings\":{\"password\":\"s3cret\"}},{\"type\":\"header-wechat\"}]}}"));
	CHECK(r.status == MH_UNSUPPORTED && notes_have(&r.notes, "puts the mKCP header under the seed or original mask"));
	r = converted(vmess_stream_config("{\"network\":\"kcp\",\"finalmask\":{\"udp\":[{\"type\":\"mkcp-legacy\",\"settings\":{\"value\":\"s3cret\"}},{\"type\":\"mkcp-legacy\",\"settings\":{\"header\":\"wechat\"}}]}}"));
	CONTAINS(r.yaml, "seed: s3cret"); CONTAINS(r.yaml, "header: wechat-video"); CHECK(notes_have(&r.notes, MIHOMO_KCP_LEGACY_ORDER_NOTE));
	r = convert(vmess_stream_config("{\"network\":\"kcp\",\"finalmask\":{\"udp\":[{\"type\":\"mkcp-legacy\",\"settings\":{\"header\":\"wechat\"}},{\"type\":\"mkcp-legacy\",\"settings\":{\"value\":\"s3cret\"}}]}}"));
	CHECK(r.status == MH_UNSUPPORTED && notes_have(&r.notes, "a 26.6.1 server wraps them the other way"));
	r = converted(vmess_stream_config("{\"network\":\"kcp\",\"finalmask\":{\"udp\":[{\"type\":\"mkcp-legacy\",\"settings\":{\"value\":\"s3cret\"}}]}}"));
	CHECK(!notes_have(&r.notes, "26.6.1"));
	for (i = 0; i < sizeof refused / sizeof *refused; i++) {
		r = convert(vmess_stream_config(refused[i][0]));
		CHECK(r.status == MH_UNSUPPORTED && notes_have(&r.notes, refused[i][1]));
	}
	r = converted(vmess_stream_config("{\"network\":\"kcp\",\"kcpSettings\":{\"seed\":\"ks\",\"header\":{\"type\":\"srtp\"}},\"finalmask\":{\"udp\":[{\"type\":\"header-wechat\"},{\"type\":\"mkcp-aes128gcm\",\"settings\":{\"password\":\"fm\"}}]}}"));
	CONTAINS(r.yaml, "seed: ks"); CONTAINS(r.yaml, "header: srtp"); CHECK(notes_have(&r.notes, "only one before 26.1.13 loads the node"));
	r = converted(vmess_stream_config("{\"network\":\"kcp\",\"kcpSettings\":{\"seed\":\"ks\"},\"finalmask\":{\"udp\":[{\"type\":\"mkcp-legacy\",\"settings\":{\"value\":\"fm\"}}]}}"));
	CONTAINS(r.yaml, "seed: fm"); CHECK(notes_have(&r.notes, "which was read instead"));
	r = converted(vmess_stream_config("{\"network\":\"kcp\",\"kcpSettings\":{\"header\":null},\"finalmask\":{\"udp\":[{\"type\":\"mkcp-legacy\",\"settings\":{\"value\":\"fm\"}}]}}"));
	CONTAINS(r.yaml, "seed: fm"); CHECK(notes_have(&r.notes, "which was read instead"));
	r = converted(vmess_stream_config("{\"network\":\"kcp\",\"kcpSettings\":{\"seed\":\"ks\"}}"));
	CHECK(notes_have(&r.notes, "they were kept as written"));
	r = converted(vmess_stream_config("{\"network\":\"kcp\",\"kcpSettings\":{\"mtu\":1350}}"));
	CHECK(notes_have(&r.notes, MIHOMO_KCP_UNSTATED_NOTE));
	{
		static const char *const named[] = {
			"{\"network\":\"kcp\",\"kcpSettings\":{\"header\":{\"type\":\"none\"}}}",
			"{\"network\":\"kcp\",\"finalmask\":{\"udp\":[{\"type\":\"mkcp-original\"}]}}",
			"{\"network\":\"kcp\",\"finalmask\":{\"udp\":[{\"type\":\"mkcp-legacy\"}]}}"
		};
		for (i = 0; i < sizeof named / sizeof *named; i++) {
			r = converted(vmess_stream_config(named[i]));
			CHECK(!notes_have(&r.notes, MIHOMO_KCP_UNSTATED_NOTE));
			NOT_CONTAINS(r.yaml, "seed:"); NOT_CONTAINS(r.yaml, "header:");
		}
	}
	r = converted(vmess_stream_config("{\"network\":\"kcp\",\"finalmask\":{\"udp\":[{\"type\":\"MKCP-Legacy\",\"settings\":{\"value\":\"s3cret\"}}]}}"));
	CONTAINS(r.yaml, "seed: s3cret");
	r = converted(vmess_stream_config("{\"network\":\"kcp\",\"finalmask\":{\"udp\":[{\"type\":\"Header-SRTP\"},{\"type\":\"MKCP-Original\"}]}}"));
	CONTAINS(r.yaml, "header: srtp");
	r = converted(vmess_stream_config("{\"network\":\"kcp\",\"finalmask\":{\"udp\":[{\"type\":\"mkcp-legacy\"},{\"type\":\"mkcp-legacy\",\"settings\":{\"header\":\"SRTP\"}}]}}"));
	CONTAINS(r.yaml, "header: srtp");
}

static const char *dialer_config(const char *outbound_extra, const char *stream)
{
	return fmt("{\"remarks\":\"P\",\"outbounds\":[{\"tag\":\"t\",\"protocol\":\"vless\","
		"\"settings\":{\"vnext\":[{\"address\":\"a.com\",\"port\":443,\"users\":[{\"id\":\"u\",\"encryption\":\"none\"}]}]},"
		"%s\"streamSettings\":{%s}}]}", outbound_extra, stream);
}

static void test_dialer_diagnostics(void)
{
	static const char *const disabled[] = {"tcpNoDelay", "V6Only", "penetrate", "tcpUserTimeout", "tcpWindowClamp", "tcpMaxSeg", "customSockopt"};
	static const char *const enabled[] = {"tcpNoDelay", "tcpUserTimeout", "tcpWindowClamp", "tcpMaxSeg", "V6Only", "penetrate", "happyEyeballs", "customSockopt"};
	static const char *const any[] = {"\"0.0.0.0\"", "\"::\"", "\"  0.0.0.0  \"", "null"};
	static const char *const unset[] = {"null", "0"};
	struct MhResult r;
	size_t i;
	GROUP("dialer diagnostics");
	r = converted(dialer_config("", "\"network\":\"tcp\",\"security\":\"none\",\"sockopt\":{\"tcpNoDelay\":false,\"V6Only\":false,\"penetrate\":false,\"tcpUserTimeout\":0,\"tcpWindowClamp\":0,\"tcpMaxSeg\":0,\"customSockopt\":[]}"));
	for (i = 0; i < sizeof disabled / sizeof *disabled; i++) CHECK(!notes_have(&r.notes, disabled[i]));
	r = converted(dialer_config("", "\"network\":\"tcp\",\"security\":\"none\",\"sockopt\":{\"tcpNoDelay\":true,\"tcpUserTimeout\":10000,\"tcpWindowClamp\":600,\"tcpMaxSeg\":1440,\"V6Only\":true,\"penetrate\":true,\"happyEyeballs\":{\"tryDelayMs\":250},\"customSockopt\":[{\"level\":\"6\"}]}"));
	for (i = 0; i < sizeof enabled / sizeof *enabled; i++) CHECK(notes_have(&r.notes, enabled[i]));
	for (i = 0; i < sizeof any / sizeof *any; i++) {
		r = converted(dialer_config(fmt("\"sendThrough\":%s,", any[i]), "\"network\":\"tcp\",\"security\":\"none\""));
		CHECK(!notes_have(&r.notes, "sendThrough"));
	}
	r = converted(dialer_config("\"sendThrough\":\"192.168.1.5\",", "\"network\":\"tcp\",\"security\":\"none\""));
	CHECK(notes_have(&r.notes, "sendThrough"));
	for (i = 0; i < sizeof unset / sizeof *unset; i++) {
		r = converted(dialer_config("", fmt("\"network\":\"tcp\",\"security\":\"none\",\"sockopt\":{\"tcpKeepAliveIdle\":%s}", unset[i])));
		CHECK(!notes_have(&r.notes, "tcpKeepAlive"));
	}
	r = converted(dialer_config("", "\"network\":\"tcp\",\"security\":\"none\",\"sockopt\":{\"tcpKeepAliveIdle\":30}"));
	CHECK(notes_have(&r.notes, "tcpKeepAlive"));
	r = converted(dialer_config("", "\"network\":\"tcp\",\"security\":\"none\",\"sockopt\":{\"tcpKeepAliveIdle\":-1}"));
	CHECK(notes_have(&r.notes, "tcpKeepAlive"));
}

static const char *proxy_pin_case(const char *protocol)
{
	static const char *pin = "EKTm3rlnLYRy2D+cpr6qzhbR2Wx4UOigx0/s9s+db8o=";
	static const char *tls = "{\"pinnedPeerCertSha256\":\"%s\",\"verifyPeerCertByName\":\"v.example.com\"}";
	if (!strcmp(protocol, "hysteria2"))
		return fmt("{\"outbounds\":[{\"protocol\":\"hysteria\",\"tag\":\"n\",\"settings\":{\"version\":2,\"address\":\"h.example.com\",\"port\":443},\"streamSettings\":{\"network\":\"hysteria\",\"hysteriaSettings\":{\"version\":2,\"auth\":\"pw\"},\"security\":\"tls\",\"tlsSettings\":%s}}]}", fmt(tls, pin));
	if (!strcmp(protocol, "tuic"))
		return fmt("{\"outbounds\":[{\"protocol\":\"tuic\",\"tag\":\"n\",\"server\":\"h.example.com\",\"server_port\":443,\"uuid\":\"9b4b0b7e-5a1e-4a2b-9f2f-3a3f0a1c2d3e\",\"password\":\"pw\",\"streamSettings\":{\"security\":\"tls\",\"tlsSettings\":%s}}]}", fmt(tls, pin));
	return fmt("{\"outbounds\":[{\"protocol\":\"%s\",\"tag\":\"n\",\"settings\":{\"address\":\"h.example.com\",\"port\":443,\"user\":\"u\",\"pass\":\"p\"},\"streamSettings\":{\"security\":\"tls\",\"tlsSettings\":%s}}]}", protocol, fmt(tls, pin));
}

static void test_proxy_tls_pins(void)
{
	static const char *const protocols[] = {"socks", "http", "tuic", "hysteria2"};
	static const char *pin = "10a4e6deb9672d8472d83f9ca6beaace16d1d96c7850e8a0c74fecf6cf9d6fca";
	struct MhResult r;
	size_t i;
	GROUP("TLS pins on proxy protocols");
	for (i = 0; i < sizeof protocols / sizeof *protocols; i++) {
		r = converted(proxy_pin_case(protocols[i]));
		CONTAINS(r.yaml, fmt("fingerprint: %s", pin)); CONTAINS(r.yaml, "name-cert-verify: v.example.com");
	}
}

static void test_multiple_configs(void)
{
	struct MhResult r;
	GROUP("multiple JSON configurations");
	r = converted(fmt("[%s,%s]", vless_config("", "first"), vless_config("", "second")));
	CHECK(r.converted == 2 && r.skipped == 0); CONTAINS(r.yaml, "- name: first"); CONTAINS(r.yaml, "- name: second");
}

int main(void)
{
	threads_init();
	test_classification_document();
	test_result_lifecycle();
	test_vless_encryption();
	test_protocols();
	test_transport_matrix();
	test_xhttp_mkcp();
	test_mkcp_masks();
	test_hysteria();
	test_routing_forms();
	test_sniffer_dns();
	test_dns_answer_filters();
	test_balancers_chains_merge();
	test_tls_diagnostics();
	test_proxy_tls_pins();
	test_dialer_diagnostics();
	test_multiple_configs();
	printf("mhtest: %d checks, %d failures\n", checks, failures);
	return failures ? 1 : 0;
}
