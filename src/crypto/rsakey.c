#include "hpwnr.h"

#ifdef HPWNR_CFG_USE_RSA
#include <stdlib.h>
#include <string.h>

int rsa_load_key(const char *b64, hpwnr_rsa_key *key)
{
	mbedtls_pk_context pk;
	psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
	size_t n = 0;
	unsigned char *der = b64_dec((const unsigned char *)b64, strlen(b64), &n);
	int bad = !der;
	memset(key, 0, sizeof *key);
	mbedtls_pk_init(&pk);
	if (!bad) bad = psa_crypto_init() != PSA_SUCCESS || mbedtls_pk_parse_key(&pk, der, n, NULL, 0) != 0 ||
		mbedtls_pk_get_key_type(&pk) != PSA_KEY_TYPE_RSA_KEY_PAIR;
	if (!bad) {
		key->len = (mbedtls_pk_get_bitlen(&pk) + 7) / 8;
		psa_set_key_type(&attr, PSA_KEY_TYPE_RSA_KEY_PAIR);
		psa_set_key_bits(&attr, mbedtls_pk_get_bitlen(&pk));
		psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_ENCRYPT | PSA_KEY_USAGE_DECRYPT);
		psa_set_key_algorithm(&attr, PSA_ALG_RSA_PKCS1V15_CRYPT);
		bad = mbedtls_pk_import_into_psa(&pk, &attr, &key->id) != 0;
	}
	psa_reset_key_attributes(&attr);
	mbedtls_pk_free(&pk);
	xfree(der);
	return bad ? -1 : 0;
}

void rsa_free_key(hpwnr_rsa_key *key) { psa_destroy_key(key->id); memset(key, 0, sizeof *key); }
int rsa_encrypt(hpwnr_rsa_key *key, size_t n, const unsigned char *in, unsigned char *out)
{
	size_t written;
	return psa_asymmetric_encrypt(key->id, PSA_ALG_RSA_PKCS1V15_CRYPT, in, n, NULL, 0, out, key->len, &written);
}
int rsa_decrypt(hpwnr_rsa_key *key, size_t *n, const unsigned char *in, unsigned char *out, size_t cap)
{
	return psa_asymmetric_decrypt(key->id, PSA_ALG_RSA_PKCS1V15_CRYPT, in, key->len, NULL, 0, out, cap, n);
}

unsigned char *rsa_dec_blocks(hpwnr_rsa_key *rsa, const unsigned char *ct, size_t n, size_t *outn)
{
	size_t ks = rsa->len, i, o = 0, olen;
	unsigned char tmp[512], *out;
	if (!n || n % ks) return NULL;
	out = xmalloc(n + 1);
	for (i = 0; i < n; i += ks) {
		olen = 0;
		if (rsa_decrypt(rsa, &olen, ct + i, tmp, sizeof tmp)) { xfree(out); return NULL; }
		memcpy(out + o, tmp, olen);
		o += olen;
	}
	out[o] = 0;
	*outn = o;
	return out;
}

#endif
