#ifdef HPWNR_JNI
#include <dirent.h>
/* the certificates of Android's system store, one PEM file each */
static void system_roots(mbedtls_x509_crt *ca)
{
	static const char *const dirs[] = {"/apex/com.android.conscrypt/cacerts", "/system/etc/security/cacerts"};
	size_t i;
	int found = 0;
	for (i = 0; i < sizeof dirs / sizeof *dirs && !found; i++) {
		DIR *d = opendir(dirs[i]);
		struct dirent *f;
		while (d && (f = readdir(d)) != NULL) {
			char *path, *p, *e;
			unsigned char *buf;
			size_t len, n = 0;
			unsigned char *der;
			if (f->d_name[0] == '.') continue;
			path = fmt("%s/%s", dirs[i], f->d_name);
			buf = read_file(path, &len);
			xfree(path);
			if (!buf) continue;
			if ((p = strstr((char *)buf, "-----BEGIN CERTIFICATE-----")) != NULL && (e = strstr(p, "-----END CERTIFICATE-----")) != NULL) {
				p += 27;
				der = b64_dec((const unsigned char *)p, (size_t)(e - p), &n);
				if (der && !mbedtls_x509_crt_parse_der(ca, der, n)) found = 1;
				xfree(der);
			}
			xfree(buf);
		}
		if (d) closedir(d);
	}
}
#endif

#ifdef _WIN32
/* the roots Windows trusts, the list the browsers use; link with crypt32 */
static void system_roots(mbedtls_x509_crt *ca)
{
	HCERTSTORE st = CertOpenSystemStoreA(0, "ROOT");
	const CERT_CONTEXT *c = NULL;
	if (!st) return;
	while ((c = CertEnumCertificatesInStore(st, c)) != NULL) mbedtls_x509_crt_parse_der(ca, c->pbCertEncoded, c->cbCertEncoded);
	CertCloseStore(st, 0);
}
#endif

/* SSL_CERT_FILE: its PEM certificates are trusted too; -1 with the error set */
static int extra_roots(mbedtls_x509_crt *ca)
{
	static const char begin[] = "-----BEGIN CERTIFICATE-----", end[] = "-----END CERTIFICATE-----";
	char *path = get_env("SSL_CERT_FILE"), *p, *e;
	unsigned char *buf;
	size_t len;
	int found = 0;
	if (!path) return 0;
	buf = read_file(path, &len);
	if (!buf) {
		fail(MSG_CERT_FILE_READ, path);
		xfree(path);
		return -1;
	}
	for (p = (char *)buf; (p = strstr(p, begin)) != NULL; p = e + sizeof end - 1) {
		size_t n = 0;
		unsigned char *der;
		p += sizeof begin - 1;
		if (!(e = strstr(p, end))) break;
		der = b64_dec((const unsigned char *)p, (size_t)(e - p), &n);
		if (der && !mbedtls_x509_crt_parse_der(ca, der, n)) found++;
		xfree(der);
	}
	xfree(buf);
	if (!found) fail(MSG_CERT_FILE_EMPTY, path);
	xfree(path);
	return found ? 0 : -1;
}

static const char *verify_text(uint32_t f)
{
	if (f & (MBEDTLS_X509_BADCERT_EXPIRED | MBEDTLS_X509_BADCERT_FUTURE)) return MSG_CERT_EXPIRED;
	if (f & MBEDTLS_X509_BADCERT_NOT_TRUSTED) return MSG_CERT_UNTRUSTED;
	if (f & MBEDTLS_X509_BADCERT_CN_MISMATCH) return MSG_CERT_NAME;
	if (f & MBEDTLS_X509_BADCERT_REVOKED) return MSG_CERT_REVOKED;
	return MSG_CERT_REFUSED;
}

