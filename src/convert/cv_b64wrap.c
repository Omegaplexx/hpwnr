#include "hpwnr.h"
#ifndef HPWNR_CFG_NO_CONVERT
#include <string.h>
#include <strings.h>
#include "xray.h"

/* SubscriptionConverter.Base64Result: the wrapper is decoded leniently, but accepted only when
	the decoded body is recognisably a subscription. */

static int utf8_valid(const unsigned char *s, size_t n)
{
	size_t i = 0;
	if (!n) return 0;
	while (i < n) {
		unsigned c = s[i++], need, min, cp;
		if (c < 0x80) continue;
		if (c >= 0xc2 && c <= 0xdf) { need = 1; min = 0x80; cp = c & 0x1f; }
		else if (c >= 0xe0 && c <= 0xef) { need = 2; min = 0x800; cp = c & 0x0f; }
		else if (c >= 0xf0 && c <= 0xf4) { need = 3; min = 0x10000; cp = c & 7; }
		else return 0;
		if (i + need > n) return 0;
		while (need--) {
			unsigned d = s[i++];
			if ((d & 0xc0) != 0x80) return 0;
			cp = (cp << 6) | (d & 0x3f);
		}
		if (cp < min || cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff)) return 0;
	}
	return 1;
}

static unsigned char *decode_lenient(const char *text, int url_safe, size_t *outn)
{
	struct Buf b = {0, 0, 0};
	const char *p;
	unsigned char *out;
	for (p = text; *p; p++) {
		unsigned char c = (unsigned char)*p;
		if (c == ' ' || c == '\t' || c == '\r' || c == '\n') continue;
		if (url_safe && c == '-') c = '+';
		if (url_safe && c == '_') c = '/';
		if (isalnum_(c) || c == '+' || c == '/' || c == '=') bputc(&b, (char)c);
		/* android.util.Base64 skips anything outside its alphabet. */
	}
	while (b.n % 4) bputc(&b, '=');
	out = cv_b64_decode(b.p ? b.p : "", 0, 1, outn);
	return out;
}

static const char *const schemes[] = {
	"vless://", "vmess://", "trojan://", "ss://", "ssr://", "hysteria://", "hysteria2://",
	"hy2://", "tuic://", "socks://", "http://", "https://", "happ://", NULL
};

static int first_line_accepted(const char *decoded)
{
	const char *p = decoded;
	size_t i;
	while (*p) {
		const char *e = strchr(p, '\n'), *line = p;
		size_t n = e ? (size_t)(e - p) : strlen(p);
		while (n && (*line == ' ' || *line == '\t' || *line == '\r' || *line == '\f')) { line++; n--; }
		if (n && *line != '#') {
			if (*line == '{' || *line == '[') return 1;
			for (i = 0; schemes[i]; i++) {
				size_t sn = strlen(schemes[i]);
				if (n >= sn && !strncasecmp(line, schemes[i], sn)) return 1;
			}
			return 0;
		}
		if (!e) break;
		p = e + 1;
	}
	return 0;
}

int cv_b64_unwrap(const char *input, struct CvB64 *out)
{
	char *cleaned, *rstripped, *decoded;
	unsigned char *bytes;
	size_t n, i, start = 0;
	int flag;
	memset(out, 0, sizeof *out);
	if (strlen(input) < 10) return 0;
	cleaned = trim(input);
	flag = cv_b64_flag(cleaned);
	if (flag == CV_B64_NONE) return 0;
	out->url_safe = flag == CV_B64_URL;
	for (i = 0; cleaned[i]; i++) {
		if (cleaned[i] == '\r' || cleaned[i] == '\n') out->had_newlines = 1;
		if (cleaned[i] == '=') out->had_padding = 1;
	}
	rstripped = xdup(input);
	n = strlen(rstripped);
	while (n && (rstripped[n - 1] == ' ' || rstripped[n - 1] == '\t')) rstripped[--n] = 0;
	out->had_trailing_crlf = n >= 2 && !strcmp(rstripped + n - 2, "\r\n");
	out->had_trailing_newline = out->had_trailing_crlf ||
		(n && (rstripped[n - 1] == '\n' || rstripped[n - 1] == '\r'));
	out->had_crlf = (out->had_newlines && strstr(cleaned, "\r\n") != NULL) || out->had_trailing_crlf;
	bytes = decode_lenient(cleaned, out->url_safe, &n);
	if (!bytes || !utf8_valid(bytes, n)) return 0;
	for (i = 0; i < n; i++) {
		unsigned char c = bytes[i];
		if (c == 0x7f || (c < 0x20 && c != 9 && c != 10 && c != 13)) return 0;
	}
	if (n >= 3 && bytes[0] == 0xef && bytes[1] == 0xbb && bytes[2] == 0xbf) start = 3;
	while (start < n && (bytes[start] == ' ' || bytes[start] == '\t' || bytes[start] == '\r' ||
			bytes[start] == '\n' || bytes[start] == '\f')) start++;
	decoded = xdupn((const char *)bytes + start, n - start);
	if (!first_line_accepted(decoded)) return 0;
	out->decoded = decoded;
	return 1;
}

static char *encode_alphabet(const char *text, int url_safe)
{
	char *raw = cv_b64_encode_std((const unsigned char *)text, strlen(text)), *p;
	if (url_safe) for (p = raw; *p; p++) {
		if (*p == '+') *p = '-';
		else if (*p == '/') *p = '_';
	}
	return raw;
}

char *cv_b64_encode_plain(const char *text) { return encode_alphabet(text, 0); }

char *cv_b64_encode_like(const char *text, const struct CvB64 *wrap)
{
	char *raw = encode_alphabet(text, wrap->url_safe), *p;
	struct Buf lines = {0, 0, 0};
	size_t n, i;
	if (!wrap->had_padding) {
		n = strlen(raw);
		while (n && raw[n - 1] == '=') raw[--n] = 0;
	}
	n = strlen(raw);
	if (wrap->had_newlines) {
		const char *eol = wrap->had_crlf ? "\r\n" : "\n";
		for (i = 0; i < n; i += 76) {
			size_t take = n - i < 76 ? n - i : 76;
			bputs(&lines, xdupn(raw + i, take));
			bputs(&lines, eol);
		}
		if (!n) bputs(&lines, eol);
		raw = lines.p;
		n = strlen(raw);
		while (n && (raw[n - 1] == '\n' || raw[n - 1] == '\r')) raw[--n] = 0;
	}
	p = raw;
	if (wrap->had_trailing_crlf) p = fmt("%s\r\n", raw);
	else if (wrap->had_trailing_newline) p = fmt("%s\n", raw);
	return p;
}
#endif
