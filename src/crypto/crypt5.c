#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "hpwnr.h"
#include "msgs.h"

#ifndef HPWNR_NO_CRYPT5
#include "mbedtls/pk.h"
#include "mbedtls/private/chachapoly.h"

static const char ALNUM[] = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
static const char LETTERS[] = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";

static void swap_pairs(unsigned char *b, size_t n)
{
	size_t i;
	for (i = 0; i + 1 < n; i += 2) { unsigned char t = b[i]; b[i] = b[i + 1]; b[i + 1] = t; }
}

static void block_pair_swap(unsigned char *b, size_t n)
{
	size_t i, full = n - n % 4;
	for (i = 0; i < full; i += 4) {
		unsigned char t = b[i]; b[i] = b[i + 2]; b[i + 2] = t;
		t = b[i + 1]; b[i + 1] = b[i + 3]; b[i + 3] = t;
	}
}

#define NKEYS5 (sizeof keys5 / sizeof keys5[0])

/* body layout: nonce, [tag, salt], url length, url, RSA part */
struct c5 { const unsigned char *salt, *url, *rsa; size_t urllen, rsalen; };

static int c5_split(const unsigned char *body, size_t bl, int salted, struct c5 *c)
{
	size_t ls = salted ? 22 : 12, dc = 0, seg = 0, pl, i;
	const unsigned char *rest;
	if (bl < ls) return 0;
	rest = body + ls;
	while (dc < bl - ls && isdig(rest[dc])) dc++;
	if (!dc) return 0;
	for (i = 0; i < dc; i++) {
		if (seg > (SIZE_MAX - 9) / 10) return 0;
		seg = seg * 10 + (size_t)(rest[i] - '0');
	}
	pl = bl - ls - dc;
	if (!pl || seg > pl - 1) return 0;
	c->salt = salted ? body + 14 : NULL;
	c->url = rest + dc + 1;
	c->urllen = seg;
	c->rsa = c->url + seg;
	c->rsalen = pl - 1 - seg;
	return 1;
}

/* ChaCha20 key: RSA-unwrapped, mixed with the salt if any */
static int c5_key(hpwnr_rsa_key *rsa, const struct c5 *c, unsigned char *key)
{
	unsigned char rp[512], *ct, *rv = NULL;
	size_t ctl, ml = 0, olen = 0, i;
	int ok;
	ct = b64_dec(c->rsa, c->rsalen, &ctl);
	if (ct && ctl == rsa->len && !rsa_decrypt(rsa, &olen, ct, rp, sizeof rp)) {
		swap_pairs(rp, olen);
		rv = b64_dec(rp, olen, &ml);
	}
	xfree(ct);
	ok = rv && ml == 32;
	if (ok) for (i = 0; i < 32; i++) key[i] = rv[i] ^ (c->salt ? c->salt[i % 8] : 0);
	xfree(rv);
	return ok;
}

/* data is ciphertext then a 16 byte tag; the pairs are swapped back after opening */
static unsigned char *c5_unseal(const unsigned char *nonce, const unsigned char *key, const unsigned char *data, size_t n)
{
	mbedtls_chachapoly_context cp;
	unsigned char *out;
	int bad;
	if (n < 16) return NULL;
	out = xmalloc(n);
	mbedtls_chachapoly_init(&cp);
	mbedtls_chachapoly_setkey(&cp, key);
	bad = mbedtls_chachapoly_auth_decrypt(&cp, n - 16, nonce, NULL, 0, data + n - 16, data, out);
	mbedtls_chachapoly_free(&cp);
	if (bad) { xfree(out); return NULL; }
	swap_pairs(out, n - 16);
	return out;
}

static char *c5_body(const unsigned char *body, size_t bl, hpwnr_rsa_key *rsa, int salted)
{
	struct c5 c;
	unsigned char key[32], *cipher, *inter, *plain;
	size_t cl = 0, pn = 0;
	char *res;
	if (!c5_split(body, bl, salted, &c) || !c5_key(rsa, &c, key)) return bad_link();
	cipher = b64_dec(c.url, c.urllen, &cl);
	inter = cipher ? c5_unseal(body, key, cipher, cl) : NULL;
	xfree(cipher);
	plain = inter ? b64_dec(inter, cl - 16, &pn) : NULL;
	xfree(inter);
	if (!plain) return bad_link();
	res = utf8_lossy(plain, pn, &cl);
	xfree(plain);
	return res;
}

char *crypt5_dec(const char *payload)
{
	size_t n = strlen(payload), k = 0;
	unsigned char *sh, marker[8];
	hpwnr_rsa_key pk;
	char *plain = NULL;
	int salted, pass;
	if (n < 21) return bad_link();
	sh = xmalloc(n + 1);
	memcpy(sh, payload, n);
	block_pair_swap(sh, n);
	memcpy(marker, sh, 4);
	memcpy(marker + 4, sh + n - 4, 4);
	while (k < NKEYS5 && memcmp(keys5[k].m, marker, 8)) k++;
	if (k == NKEYS5 || rsa_load_key(keys5[k].b64, &pk)) { xfree(sh); return bad_link(); }
	salted = !isdig(sh[4 + 12]);
	for (pass = 0; pass < 2 && !plain; pass++, salted = !salted)
		plain = c5_body(sh + 4, n - 8, &pk, salted);
	rsa_free_key(&pk);
	xfree(sh);
	return plain;
}

/* unbiased random characters of set; -1 without randomness */
static int rand_chars(unsigned char *out, size_t n, const char *set, size_t setlen)
{
	unsigned char pool[32];
	size_t i = 0, have = 0, lim = 256 - 256 % setlen;
	while (i < n) {
		unsigned char c;
		if (!have) {
			if (rng(NULL, pool, sizeof pool)) return -1;
			have = sizeof pool;
		}
		c = pool[--have];
		if (c < lim) out[i++] = (unsigned char)set[c % setlen];
	}
	return 0;
}

/* random crypt5 key without the marker qzmtapkx; -1 without randomness */
static int pick_key5(size_t *out)
{
	size_t cand[NKEYS5], n = 0, k;
	unsigned char idx;
	for (k = 0; k < NKEYS5; k++) if (strcmp(keys5[k].m, "qzmtapkx")) cand[n++] = k;
	do {
		if (rng(NULL, &idx, 1)) return -1;
	} while (idx >= 256 - 256 % n);
	*out = cand[idx % n];
	return 0;
}

static char *c5_wrap(hpwnr_rsa_key *rsa, const unsigned char *rv)
{
	size_t ks = rsa->len;
	unsigned char *ct = xmalloc(ks);
	char *b64 = b64_enc(rv, 32), *res = NULL;
	swap_pairs((unsigned char *)b64, strlen(b64));
	if (!rsa_encrypt(rsa, strlen(b64), (unsigned char *)b64, ct)) res = b64_enc(ct, ks);
	xfree(b64);
	xfree(ct);
	return res;
}

static char *c5_seal(const unsigned char *key, const unsigned char *nonce, const char *text)
{
	mbedtls_chachapoly_context cp;
	char *pt = b64_enc((const unsigned char *)text, strlen(text)), *res;
	size_t tl = strlen(pt);
	unsigned char *ct = xmalloc(tl + 16);
	swap_pairs((unsigned char *)pt, tl);
	mbedtls_chachapoly_init(&cp);
	mbedtls_chachapoly_setkey(&cp, key);
	mbedtls_chachapoly_encrypt_and_tag(&cp, tl, nonce, NULL, 0, (unsigned char *)pt, ct, ct + tl);
	mbedtls_chachapoly_free(&cp);
	res = b64_enc(ct, tl + 16);
	xfree(pt);
	xfree(ct);
	return res;
}

char *crypt5_enc(const char *text, int salted)
{
	size_t k, i;
	unsigned char key[32], salt[8], tag[2], rv[32], nonce[12];
	char *rsa_b64, *url_b64, *res, len[24];
	hpwnr_rsa_key pk;
	struct Buf b = {0, 0, 0};
	if (pick_key5(&k) || rng(NULL, key, 32) || rand_chars(salt, 8, ALNUM, 62) || rand_chars(tag, 2, LETTERS, 52) ||
		rand_chars(nonce, 12, ALNUM, 62))
		return fail(MSG_NO_RANDOM);
	if (rsa_load_key(keys5[k].b64, &pk)) return fail(MSG_ENCRYPTION_FAILED);
	for (i = 0; i < 32; i++) rv[i] = salted ? key[i] ^ salt[i % 8] : key[i];
	rsa_b64 = c5_wrap(&pk, rv);
	rsa_free_key(&pk);
	if (!rsa_b64) return fail(MSG_ENCRYPTION_FAILED);
	url_b64 = c5_seal(key, nonce, text);
	bput(&b, keys5[k].m, 4);
	bput(&b, (char *)nonce, 12);
	if (salted) { bput(&b, (char *)tag, 2); bput(&b, (char *)salt, 8); }
	snprintf(len, sizeof len, "%lu:", (unsigned long)strlen(url_b64));
	bputs(&b, len);
	bputs(&b, url_b64);
	bputs(&b, rsa_b64);
	bput(&b, keys5[k].m + 4, 4);
	block_pair_swap((unsigned char *)b.p, b.n);
	res = fmt("happ://crypt5/%s", b.p);
	xfree(rsa_b64);
	xfree(url_b64);
	xfree(b.p);
	return res;
}

#endif
