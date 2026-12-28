#define MBEDTLS_ALLOW_PRIVATE_ACCESS
#include "hpwnr.h"
#ifndef HPWNR_CFG_NO_CONVERT
#include <string.h>
#include "xray.h"
struct StrList;
#ifdef HPWNR_CFG_USE_CERT
#include <string.h>
#include <strings.h>
#include <ctype.h>
#include "mbedtls/x509_crt.h"
#include "mbedtls/pk.h"
#include "mbedtls/private/sha256.h"

/* XrayConditions.kt: X.509 checks and certificate pins. Only parsing and public-key
	operations live here; no TLS or network code is linked into converter builds. */
static int parse_certificates(const char *pem, mbedtls_x509_crt *crt)
{
	size_t n = strlen(pem);
	mbedtls_x509_crt_init(crt);
	return psa_crypto_init() == PSA_SUCCESS && mbedtls_x509_crt_parse(crt, (const unsigned char *)pem, n + 1) == 0;
}
int xc_readable_certificate(const Json *value)
{
	char *pem = xc_pem_text(value), *text;
	mbedtls_x509_crt crt;
	int ok;
	if (!pem) return 0;
	text = trim(pem);
	if (!*text) return 0;
	ok = parse_certificates(text, &crt);
	mbedtls_x509_crt_free(&crt);
	return ok;
}
static int covers_dns(const unsigned char *value, size_t n, const char *host)
{
	char *pattern = lower(xdupn((const char *)value, n));
	char *wanted = lower(xdup(host)), *dot;
	size_t len = strlen(wanted);
	if (len && wanted[len-1] == '.') wanted[--len] = 0;
	if (!strcmp(pattern, wanted)) return 1;
	if (strncmp(pattern, "*.", 2)) return 0;
	dot = strchr(wanted, '.');
	return dot && dot != wanted && !strcmp(dot + 1, pattern + 2);
}
static int san_covers(const mbedtls_x509_sequence *names, const char *host)
{
	const mbedtls_x509_sequence *cur;
	char *bare = cv_strip_brackets(host), *ip = cv_canonical_ip(bare);
	for (cur = names; cur; cur = cur->next) {
		const mbedtls_x509_buf *b = &cur->buf;
		int san_type = b->tag & MBEDTLS_ASN1_TAG_VALUE_MASK;
		if (ip) {
			char *text;
			char *canonical;
			if (san_type != MBEDTLS_X509_SAN_IP_ADDRESS) continue;
			text = xdupn((const char *)b->p, b->len);
			/* An IP SAN is four or sixteen raw octets, not printable address text. */
			if (b->len == 4) text = fmt("%u.%u.%u.%u", b->p[0], b->p[1], b->p[2], b->p[3]);
			else if (b->len == 16) {
				struct Buf a = {0,0,0}; size_t i;
				for (i=0;i<16;i+=2) { if (i) bputc(&a,':'); bputs(&a,fmt("%x", ((unsigned)b->p[i]<<8)|b->p[i+1])); }
				text = a.p;
			} else continue;
			canonical = cv_canonical_ip(text);
			if (canonical && !strcmp(canonical, ip)) return 1;
		} else if (san_type == MBEDTLS_X509_SAN_DNS_NAME && covers_dns(b->p,b->len,host)) return 1;
	}
	return 0;
}
char *xc_own_certificate_pin(const char *pem, const struct StrList *hosts)
{
	mbedtls_x509_crt crt;
	unsigned char hash[32];
	size_t i;
	char *out = NULL;
	if (!parse_certificates(pem, &crt)) return NULL;
	if (crt.next || (crt.key_usage & MBEDTLS_X509_KU_KEY_CERT_SIGN)) goto done;
	for (i=0; hosts && i<hosts->n; i++) if (san_covers(&crt.subject_alt_names,hosts->v[i])) break;
	if (!hosts || i == hosts->n) goto done;
	if (mbedtls_sha256(crt.raw.p,crt.raw.len,hash,0)) goto done;
	out = cv_to_hex(hash,sizeof hash);
done:
	mbedtls_x509_crt_free(&crt);
	return out;
}
int xc_client_key_pair(const char *certificate_pem, const char *key_pem)
{
	static const unsigned char probe[] = "client key pair";
	unsigned char hash[32], sig[MBEDTLS_PK_SIGNATURE_MAX_SIZE];
	size_t siglen = 0;
	mbedtls_x509_crt crt;
	mbedtls_pk_context key;
	int ok = 0;
	if (!parse_certificates(certificate_pem,&crt)) return 0;
	mbedtls_pk_init(&key);
	if (mbedtls_pk_parse_key(&key,(const unsigned char *)key_pem,strlen(key_pem)+1,NULL,0)) goto done;
	if (!PSA_KEY_TYPE_IS_RSA(mbedtls_pk_get_key_type(&crt.pk)) && !PSA_KEY_TYPE_IS_ECC(mbedtls_pk_get_key_type(&crt.pk))) goto done;
	if (PSA_KEY_TYPE_PUBLIC_KEY_OF_KEY_PAIR(mbedtls_pk_get_key_type(&crt.pk)) !=
		PSA_KEY_TYPE_PUBLIC_KEY_OF_KEY_PAIR(mbedtls_pk_get_key_type(&key))) goto done;
	if (mbedtls_sha256(probe,sizeof(probe)-1,hash,0)) goto done;
	if (mbedtls_pk_sign(&key,MBEDTLS_MD_SHA256,hash,sizeof hash,sig,sizeof sig,&siglen)) goto done;
	ok = mbedtls_pk_verify(&crt.pk,MBEDTLS_MD_SHA256,hash,sizeof hash,sig,siglen) == 0;
done:
	mbedtls_pk_free(&key);
	mbedtls_x509_crt_free(&crt);
	return ok;
}
#else
/* The minimal converter preset deliberately has no Mbed TLS dependency.  Keep
	the converter API available.  A PEM shape check is enough to carry an
	inline certificate through a config; cryptographic validation and pins
	remain unavailable in this preset. */
static int pem_certificate_shape(const char *pem)
{
	const char *begin, *body, *end, *p;
	int have = 0;
	if (!pem) return 0;
	begin = strstr(pem, "-----BEGIN CERTIFICATE-----");
	if (!begin) return 0;
	body = begin + strlen("-----BEGIN CERTIFICATE-----");
	end = strstr(body, "-----END CERTIFICATE-----");
	if (!end) return 0;
	for (p = body; p < end; p++) {
		unsigned char c = (unsigned char)*p;
		if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
			(c >= '0' && c <= '9') || c == '+' || c == '/' ||
			c == '=' || c == '\r' || c == '\n' || c == ' ' || c == '\t') {
			if (c != '\r' && c != '\n' && c != ' ' && c != '\t') have = 1;
		} else return 0;
	}
	return have && !strstr(end + strlen("-----END CERTIFICATE-----"),
							"-----BEGIN CERTIFICATE-----");
}
int xc_readable_certificate(const Json *value)
{
	char *pem = xc_pem_text(value);
	int ok = pem_certificate_shape(pem);
	return ok;
}
char *xc_own_certificate_pin(const char *pem, const struct StrList *hosts)
{ (void)pem; (void)hosts; return NULL; }
int xc_client_key_pair(const char *certificate_pem, const char *key_pem)
{ (void)certificate_pem; (void)key_pem; return 0; }
#endif
#endif
