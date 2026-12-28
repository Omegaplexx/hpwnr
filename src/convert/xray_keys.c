#include "hpwnr.h"
#ifndef HPWNR_CFG_NO_CONVERT
#include <string.h>
#include <strings.h>
#include "xray.h"

/* XrayKeys.kt. Go's encoding/json matches fields case-blindly, while map keys stay as written. */
static const char *const READ[] = {
	"Host", "accounts", "action", "address", "allowInsecure", "allowedIPs", "alpn",
	"alterId", "alter_id", "attrs", "auth", "authStr", "auth_str", "authenticatedLength",
	"authenticated_length", "authority", "balancerTag", "balancers", "bandwidth", "bbrProfile",
	"brutalDown", "brutalUp", "burstObservatory", "cache_file", "certificate", "certificateFile",
	"certificate_path", "certificate_public_key_sha256", "certificate_sha256", "certificates",
	"cipherSuites", "clientIp", "client_subnet", "congestion", "congestion_control", "curvePreferences",
	"customSockopt", "cwnd", "delay", "delays", "destOverride", "destination",
	"detour", "dialerProxy", "disableCache", "disableFallback", "disableSystemRoot", "dns", "domain",
	"domainStrategy", "domain_resolver", "domains", "domainsExcluded", "down", "downMbps", "down_mbps",
	"downlinkCapacity", "downloadSettings", "download_detour", "earlyDataHeaderName", "ech",
	"echConfigList", "enableSessionResumption", "enabled", "encryption", "endpoint", "endpoints",
	"experimental", "experiments", "extra", "fakedns", "fallbackTag", "final", "finalQuery",
	"finalmask", "fingerprint", "flow", "fragment", "globalPadding", "global_padding", "grpcSettings",
	"gunSettings", "hKeepAlivePeriod", "header", "headers", "health_check_timeout", "heartbeatPeriod",
	"hopInterval", "hop_interval", "hop_interval_max", "host", "hosts", "httpSettings",
	"httpupgradeSettings", "hysteriaSettings", "id", "idle_timeout", "inbound", "inboundTag", "inbounds",
	"initConnectionReceiveWindow", "initStreamReceiveWindow", "initial_windows_size", "insecure",
	"interface", "interval", "ip", "ipPool", "ip_cidr", "ip_is_private", "ipsExcluded", "ipv6",
	"kcpSettings", "keepAlive", "key", "keyFile", "listen", "localIP",
	"localPort", "log", "loglevel", "mark", "masterKeyLog",
	"maxConnectionReceiveWindow", "maxEarlyData", "maxStreamReceiveWindow", "maxVersion",
	"metadataOnly", "method", "minVersion", "mldsa65Verify", "mode", "mtu", "multiMode", "mux", "name",
	"network", "noGRPCHeader", "noSSEHeader", "noises", "obfs", "obfs-password", "obfsPassword",
	"observatory", "outbound", "outboundTag", "outbounds", "packetEncoding", "packets",
	"pass", "password", "path", "peers", "permit_without_stream", "pinSHA256", "pingConfig",
	"pinnedPeerCertSha256", "pinnedPeerCertificateChainSha256", "pinnedPeerCertificatePublicKeySha256",
	"plugin", "pluginOpts", "plugin_opts", "policy", "port", "ports", "preSharedKey", "probeInterval",
	"probeURL", "process", "protocol", "proxySettings", "ps", "publicKey", "queryStrategy", "query_type",
	"quicParams", "quicSettings", "rawSettings", "read_idle_timeout", "reality", "realitySettings",
	"redirect", "remark", "remarks", "remoteIPs", "remotePorts", "request", "reserved", "response",
	"reuse-settings", "reverse", "route", "routeOnly", "routing", "rule_set", "rules", "salamander",
	"scMaxBufferedPosts", "secretKey", "security", "seed", "selector", "sendThrough", "seqKey",
	"seqPlacement", "server", "serverName", "serverNames", "server_name", "server_port", "server_ports",
	"servers", "serviceName", "sessionIDKey", "sessionIDPlacement", "sessionIDTable", "sessionKey",
	"sessionPlacement", "settings", "shortId", "shortIds", "skip-cert-verify", "skipFallback", "sni",
	"sniffing", "sockopt", "source", "sourceIP", "sourcePort", "spiderX", "splithttpSettings", "strategy",
	"streamSettings", "tag", "targetStrategy", "tcpFastOpen", "tcpKeepAliveIdle", "tcpKeepAliveInterval",
	"tcpMptcp", "tcpSettings", "tcpcongestion", "tls", "tlsSettings", "token", "tproxy", "transport",
	"tti", "type", "udp", "udpHop", "udpIdleTimeout", "udpMTU", "udp_relay_mode", "unexpectedIPs",
	"uot", "up", "upMbps", "up_mbps", "uplinkCapacity", "uplinkDataKey", "uplinkDataPlacement",
	"uplinkHTTPMethod", "url", "usage", "useBrowserForwarding", "user", "user_agent", "username",
	"users", "uuid", "value", "verifyPeerCertByName", "verifyPeerCertInNames", "version", "vlessRoute",
	"vnext", "webhook", "websocketSettings", "workers", "wsSettings", "xPaddingHeader", "xPaddingKey",
	"xPaddingMethod", "xPaddingObfsMode", "xPaddingPlacement", "xhttpSettings", "xmux", "xtlsSettings",
	"xudpConcurrency", NULL
};

static const char *canonical_key(const char *key)
{
	size_t i, found = 0; const char *one = NULL;
	if (!strcasecmp(key, "host")) return "host";
	for (i = 0; READ[i]; i++) if (!strcasecmp(READ[i], key)) { one = READ[i]; found++; }
	return found == 1 ? one : NULL;
}
static int map_object(const char *name)
{
	return !strcasecmp(name, "headers") || !strcasecmp(name, "hosts") ||
		!strcasecmp(name, "attrs") || !strcasecmp(name, "levels");
}
void xk_canonicalize(Json *root)
{
	struct JVec pending = {0,0,0};
	if (!root) return;
	VPUSH(&pending, root);
	while (pending.n) {
		Json *node = pending.v[--pending.n];
		size_t i, n;
		char **keys;
		if (!node) continue;
		if (node->t == J_ARR) {
			for (i = 0; i < node->len; i++) VPUSH(&pending, node->v[i]);
			continue;
		}
		if (node->t != J_OBJ) continue;
		n = node->len; keys = xmalloc((n ? n : 1) * sizeof *keys);
		for (i = 0; i < n; i++) keys[i] = xdup(node->k[i]);
		for (i = 0; i < n; i++) {
			const char *canon = canonical_key(keys[i]), *name = keys[i];
			Json *value = j_get(node, keys[i]);
			if (!value) continue;
			if (canon && strcmp(canon, keys[i]) && !j_has(node, canon)) {
				j_remove(node, keys[i]); j_set(node, canon, value); name = canon;
			}
			if (!map_object(name)) VPUSH(&pending, value);
		}
	}
}
#endif
