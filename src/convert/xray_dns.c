#include "hpwnr.h"
#ifndef HPWNR_CFG_NO_CONVERT
#include <string.h>
#include <strings.h>
#include "xray.h"

/* XrayDnsAddress.kt: the one DNS address reader shared by every output pass. */
static struct XDnsAddr dns_none(void)
{
	struct XDnsAddr d;
	memset(&d, 0, sizeof d);
	d.kind = XD_NONE;
	d.host = xdup(""); d.path = xdup(""); d.iface = xdup(""); d.scheme = xdup("");
	return d;
}

char *xd_dropped_reason(const char *raw)
{
	char *text = trim(raw ? raw : "");
	const char *mark = strstr(text, "://"), *why = "names no resolver Xray can use";
	if (mark && (size_t)(mark - text) == 3 && !strncasecmp(text, "h2c", 3))
		why = "is DNS over cleartext HTTP/2, which this core has no resolver for";
	return fmt("dns server \"%s\" %s, so it was dropped", text, why);
}

struct XDnsAddr xd_parse(const char *raw)
{
	struct XDnsAddr d = dns_none();
	char *text, *rest, *scheme, *slash, *host_port;
	struct CvHostPort hp;
	int direct;
	static const char *const h3s = "h3|https+h3|https3|http3";
	static const char *const plains = "tls|quic|tcp|udp";
	if (!raw || !*raw) return d;
	text = trim(raw);
	if (!*text || !strncmp(text, "rcode://", 8)) return d;
	if (!strcmp(text, "fakedns")) { d.kind = XD_FAKEDNS; return d; }
	if (!strcmp(text, "localhost")) { d.kind = XD_LOCAL; return d; }
	if (!strstr(text, "://")) {
		if (strpbrk(text, "#/?")) return d;
		hp = cv_split_host_port(text);
		d.kind = XD_REMOTE; d.scheme = xdup("udp"); d.host = hp.host;
		d.has_port = hp.has_port; d.port = hp.port;
		return d;
	}
	rest = xdup(strstr(text, "://") + 3);
	{ char *hash = strchr(rest, '#'); if (hash) *hash = 0; }
	scheme = lower(xdupn(text, (size_t)(strstr(text, "://") - text)));
	direct = strlen(scheme) >= 6 && !strcmp(scheme + strlen(scheme) - 6, "+local");
	/* String.replace, not just suffix removal: this is intentionally literal and global. */
	{
		struct Buf b = {0,0,0}; char *p = scheme, *m;
		while ((m = strstr(p, "+local")) != NULL) { bput(&b, p, (size_t)(m-p)); p = m + 6; }
		bputs(&b, p); scheme = b.p;
		memset(&b, 0, sizeof b); p = scheme;
		while ((m = strstr(p, "+udp")) != NULL) { bput(&b, p, (size_t)(m-p)); p = m + 4; }
		bputs(&b, p); scheme = b.p ? b.p : xdup("");
	}
	d.direct = direct;
	if (!strcmp(scheme, "https") || in_list(scheme, h3s)) {
		slash = strchr(rest, '/');
		host_port = slash ? xdupn(rest, (size_t)(slash-rest)) : rest;
		hp = cv_split_host_port(host_port);
		d.kind = XD_REMOTE; d.scheme = xdup(!strcmp(scheme, "https") ? "https" : "h3");
		d.host = hp.host; d.has_port = hp.has_port; d.port = hp.port;
		d.path = xdup(slash ? slash + 1 : "");
		return d;
	}
	if (in_list(scheme, plains)) {
		host_port = rest;
		slash = strpbrk(host_port, "/?"); if (slash) *slash = 0;
		hp = cv_split_host_port(host_port);
		d.kind = XD_REMOTE; d.scheme = scheme; d.host = hp.host;
		d.has_port = hp.has_port; d.port = hp.port;
		return d;
	}
	if (!strcmp(scheme, "dhcp")) {
		d.kind = XD_DHCP; d.iface = xdup(!strcmp(rest, "auto") ? "" : rest);
		return d;
	}
	return d;
}
#endif
