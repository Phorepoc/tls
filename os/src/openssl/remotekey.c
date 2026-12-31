/* Copyright The Phorepoc Authors
 * SPDX-License-Identifier: AGPL-3.0-only WITH LicenseRef-Phorepoc-Build-Output-Exception-1.0 */

/* remotekey.c -- an RSA key whose private half stays elsewhere (see remotekey.h).
 *
 * A built-in provider "phorepoc-key" with two algorithms: the key management of "RSA" (it holds the public numbers and the caller's signer, and gives
 * neither to another provider) and the signature "RSA" (sign only). OpenSSL takes the signature from the provider that holds the key, so a TLS client
 * certificate is used like any other. The hash and the padding are made here with the default provider; only the private operation leaves.
 *
 * The default provider's "RSA" is fetched before this provider is loaded: without a property query OpenSSL takes the implementation it has known longest, and
 * verifying a server's signature must stay with the default provider.
 * Public API only. The file is valid C and C++.
 */
#include <stdlib.h>
#include <string.h>

#include <openssl/bn.h>
#include <openssl/core.h>
#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/provider.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>

#include "remotekey.h"

#define PH_PROVIDER		"phorepoc-key"
#define PH_PARAM_SIGNER	"phorepoc-signer"	/* octets: struct signer */
#define PH_MAX_MODULUS	1024				/* bytes: RSA-8192 */

typedef void (*fn)(void);

struct signer
{
	ph_remotekey_sign sign;
	void *arg;
};

/* ---- the key */

struct rkey
{
	BIGNUM *n, *e;
	struct signer signer;	/* sign == NULL: a public key (the certificate's, brought here to be compared) */
};

static void *key_new(void *provctx)
{
	(void)provctx;
	return calloc(1, sizeof(struct rkey));
}

static void key_free(void *data)
{
	struct rkey *k = (struct rkey *)data;
	if (!k)
		return;
	BN_free(k->n);
	BN_free(k->e);
	free(k);
}

static int key_has(const void *data, int selection)
{
	const struct rkey *k = (const struct rkey *)data;
	if (!k)
		return 0;
	if ((selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) && (!k->n || !k->e))
		return 0;
	if ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) && !k->signer.sign)
		return 0;
	return 1;		/* an RSA key has no parameters that could be missing */
}

static int key_match(const void *data1, const void *data2, int selection)
{
	const struct rkey *a = (const struct rkey *)data1, *b = (const struct rkey *)data2;
	if (!a || !b)
		return 0;
	if (selection & OSSL_KEYMGMT_SELECT_KEYPAIR)
		return a->n && b->n && a->e && b->e && BN_cmp(a->n, b->n) == 0 && BN_cmp(a->e, b->e) == 0;
	return 1;
}

static int key_import(void *data, int selection, const OSSL_PARAM params[])
{
	struct rkey *k = (struct rkey *)data;
	const OSSL_PARAM *n, *e, *s;
	if (!k || !(selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY))
		return 0;
	n = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_RSA_N);
	e = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_RSA_E);
	if (!n || !e || !OSSL_PARAM_get_BN(n, &k->n) || !OSSL_PARAM_get_BN(e, &k->e))
		return 0;
	if (BN_num_bytes(k->n) > PH_MAX_MODULUS)
		return 0;
	s = OSSL_PARAM_locate_const(params, PH_PARAM_SIGNER);
	if (s)
	{
		if (s->data_type != OSSL_PARAM_OCTET_STRING || s->data_size != sizeof k->signer)
			return 0;
		memcpy(&k->signer, s->data, sizeof k->signer);
	}
	return 1;
}

static const OSSL_PARAM *key_import_types(int selection)
{
	static const OSSL_PARAM types[] = {
		OSSL_PARAM_BN(OSSL_PKEY_PARAM_RSA_N, NULL, 0),
		OSSL_PARAM_BN(OSSL_PKEY_PARAM_RSA_E, NULL, 0),
		OSSL_PARAM_octet_string(PH_PARAM_SIGNER, NULL, 0),
		OSSL_PARAM_END
	};
	return (selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) ? types : NULL;
}

static int key_get_params(void *data, OSSL_PARAM params[])
{
	const struct rkey *k = (const struct rkey *)data;
	OSSL_PARAM *p;
	int bits;
	if (!k || !k->n)
		return 0;
	bits = BN_num_bits(k->n);
	if ((p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_BITS)) != NULL && !OSSL_PARAM_set_int(p, bits))
		return 0;
	if ((p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_SECURITY_BITS)) != NULL && !OSSL_PARAM_set_int(p, BN_security_bits(bits, -1)))
		return 0;
	if ((p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_MAX_SIZE)) != NULL && !OSSL_PARAM_set_int(p, (bits + 7) / 8))
		return 0;
	return 1;
}

static const OSSL_PARAM *key_gettable_params(void *provctx)
{
	static const OSSL_PARAM known[] = {
		OSSL_PARAM_int(OSSL_PKEY_PARAM_BITS, NULL),
		OSSL_PARAM_int(OSSL_PKEY_PARAM_SECURITY_BITS, NULL),
		OSSL_PARAM_int(OSSL_PKEY_PARAM_MAX_SIZE, NULL),
		OSSL_PARAM_END
	};
	(void)provctx;
	return known;
}

static const char *key_operation_name(int operation)
{
	(void)operation;
	return "RSA";
}

static const OSSL_DISPATCH key_functions[] = {
	{ OSSL_FUNC_KEYMGMT_NEW, (fn)key_new },
	{ OSSL_FUNC_KEYMGMT_FREE, (fn)key_free },
	{ OSSL_FUNC_KEYMGMT_HAS, (fn)key_has },
	{ OSSL_FUNC_KEYMGMT_MATCH, (fn)key_match },
	{ OSSL_FUNC_KEYMGMT_IMPORT, (fn)key_import },
	{ OSSL_FUNC_KEYMGMT_IMPORT_TYPES, (fn)key_import_types },
	{ OSSL_FUNC_KEYMGMT_GET_PARAMS, (fn)key_get_params },
	{ OSSL_FUNC_KEYMGMT_GETTABLE_PARAMS, (fn)key_gettable_params },
	{ OSSL_FUNC_KEYMGMT_QUERY_OPERATION_NAME, (fn)key_operation_name },
	{ 0, NULL }
};

/* ---- the signature */

#define SALT_DIGEST	(-1)	/* as long as the hash (TLS) */

struct rsig
{
	const struct rkey *key;	/* OpenSSL keeps the key as long as this context */
	EVP_MD *md;
	EVP_MD_CTX *hash;
	int pss, salt;
};

static void *sig_new(void *provctx, const char *propq)
{
	(void)provctx;
	(void)propq;
	return calloc(1, sizeof(struct rsig));
}

static void sig_free(void *ctx)
{
	struct rsig *s = (struct rsig *)ctx;
	if (!s)
		return;
	EVP_MD_CTX_free(s->hash);
	EVP_MD_free(s->md);
	free(s);
}

/* OpenSSL may finish a copy, so that the caller can go on with the original */
static void *sig_dup(void *ctx)
{
	const struct rsig *s = (const struct rsig *)ctx;
	struct rsig *d;
	if (!s)
		return NULL;
	d = (struct rsig *)calloc(1, sizeof *d);
	if (!d)
		return NULL;
	d->key = s->key;
	d->pss = s->pss;
	d->salt = s->salt;
	if (s->md && EVP_MD_up_ref(s->md))
		d->md = s->md;
	if (s->hash)
	{
		d->hash = EVP_MD_CTX_new();
		if (d->hash && !EVP_MD_CTX_copy_ex(d->hash, s->hash))
		{
			EVP_MD_CTX_free(d->hash);
			d->hash = NULL;
		}
	}
	if (!d->md != !s->md || !d->hash != !s->hash)
	{
		sig_free(d);
		return NULL;
	}
	return d;
}

static int sig_set_md(struct rsig *s, const char *name)
{
	EVP_MD *md = EVP_MD_fetch(NULL, name, NULL);
	if (!md)
		return 0;
	EVP_MD_free(s->md);
	s->md = md;
	return 1;
}

/* text or number, as OpenSSL likes to send it */
static int number_of(const OSSL_PARAM *p, int *out)
{
	if (p->data_type == OSSL_PARAM_UTF8_STRING)
	{
		const char *text = (const char *)p->data;
		char *end;
		const long value = strtol(text, &end, 10);
		if (end == text || *end || value < -100 || value > PH_MAX_MODULUS)	/* a word ("max", "auto") is no number */
			return 0;
		*out = (int)value;
		return 1;
	}
	return OSSL_PARAM_get_int(p, out);
}

static int sig_set_params(void *ctx, const OSSL_PARAM params[])
{
	struct rsig *s = (struct rsig *)ctx;
	const OSSL_PARAM *p;
	if (!s)
		return 0;
	if (!params)
		return 1;
	if ((p = OSSL_PARAM_locate_const(params, OSSL_SIGNATURE_PARAM_DIGEST)) != NULL
		&& (p->data_type != OSSL_PARAM_UTF8_STRING || !sig_set_md(s, (const char *)p->data)))
		return 0;
	if ((p = OSSL_PARAM_locate_const(params, OSSL_SIGNATURE_PARAM_PAD_MODE)) != NULL)
	{
		int mode = 0;
		if (p->data_type == OSSL_PARAM_UTF8_STRING)
			mode = strcmp((const char *)p->data, OSSL_PKEY_RSA_PAD_MODE_PSS) == 0 ? RSA_PKCS1_PSS_PADDING
				: strcmp((const char *)p->data, OSSL_PKEY_RSA_PAD_MODE_PKCSV15) == 0 ? RSA_PKCS1_PADDING : 0;
		else if (!OSSL_PARAM_get_int(p, &mode))
			return 0;
		if (mode != RSA_PKCS1_PSS_PADDING && mode != RSA_PKCS1_PADDING)
			return 0;
		s->pss = mode == RSA_PKCS1_PSS_PADDING;
	}
	if ((p = OSSL_PARAM_locate_const(params, OSSL_SIGNATURE_PARAM_PSS_SALTLEN)) != NULL)
	{
		if (p->data_type == OSSL_PARAM_UTF8_STRING && strcmp((const char *)p->data, OSSL_PKEY_RSA_PSS_SALT_LEN_DIGEST) == 0)
			s->salt = SALT_DIGEST;
		else if (!number_of(p, &s->salt) || (s->salt < 0 && s->salt != RSA_PSS_SALTLEN_DIGEST))
			return 0;
	}
	/* the mask's hash is the message's here: another one is refused */
	if ((p = OSSL_PARAM_locate_const(params, OSSL_SIGNATURE_PARAM_MGF1_DIGEST)) != NULL
		&& (p->data_type != OSSL_PARAM_UTF8_STRING || !s->md || !EVP_MD_is_a(s->md, (const char *)p->data)))
		return 0;
	return 1;
}

static const OSSL_PARAM *sig_settable_params(void *ctx, void *provctx)
{
	static const OSSL_PARAM known[] = {
		OSSL_PARAM_utf8_string(OSSL_SIGNATURE_PARAM_DIGEST, NULL, 0),
		OSSL_PARAM_utf8_string(OSSL_SIGNATURE_PARAM_PAD_MODE, NULL, 0),
		OSSL_PARAM_utf8_string(OSSL_SIGNATURE_PARAM_PSS_SALTLEN, NULL, 0),
		OSSL_PARAM_utf8_string(OSSL_SIGNATURE_PARAM_MGF1_DIGEST, NULL, 0),
		OSSL_PARAM_END
	};
	(void)ctx;
	(void)provctx;
	return known;
}

static int sig_digest_init(void *ctx, const char *mdname, void *key, const OSSL_PARAM params[])
{
	struct rsig *s = (struct rsig *)ctx;
	if (!s)
		return 0;
	if (key)
		s->key = (const struct rkey *)key;
	if (!s->key || !s->key->signer.sign)
		return 0;
	s->pss = 0;
	s->salt = SALT_DIGEST;
	if (!sig_set_md(s, mdname && *mdname ? mdname : "SHA256") || !sig_set_params(s, params))
		return 0;
	if (!s->hash)
		s->hash = EVP_MD_CTX_new();
	return s->hash && EVP_DigestInit_ex2(s->hash, s->md, NULL);
}

static int sig_digest_update(void *ctx, const unsigned char *data, size_t len)
{
	struct rsig *s = (struct rsig *)ctx;
	return s && s->hash && EVP_DigestUpdate(s->hash, data, len);
}

/* RFC 8017 section 9.2, note 1 */
static size_t digest_info(const EVP_MD *md, const unsigned char *hash, size_t hashlen, unsigned char *out)
{
	static const struct { const char *name; unsigned char last, len; } known[] = {
		{ "SHA256", 0x01, 32 }, { "SHA384", 0x02, 48 }, { "SHA512", 0x03, 64 }
	};
	static const unsigned char oid[] = { 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02 };
	size_t i;
	for (i = 0; i < sizeof known / sizeof known[0]; i++)
		if (EVP_MD_is_a(md, known[i].name) && hashlen == known[i].len)
		{
			unsigned char *p = out;
			*p++ = 0x30;
			*p++ = (unsigned char)(sizeof oid + 1 + 2 + 2 + hashlen);
			memcpy(p, oid, sizeof oid);
			p += sizeof oid;
			*p++ = known[i].last;
			*p++ = 0x05;
			*p++ = 0x00;
			*p++ = 0x04;
			*p++ = (unsigned char)hashlen;
			memcpy(p, hash, hashlen);
			return (size_t)(p - out) + hashlen;
		}
	return 0;
}

/* RFC 8017 section 9.1.1 (EMSA-PSS), MGF1 with the same hash. The block gets exactly `size` octets, the modulus' length */
static int pss_block(const struct rsig *s, const unsigned char *hash, size_t hashlen, unsigned char *block, size_t size)
{
	static const unsigned char zero[8] = { 0 };
	const int embits = BN_num_bits(s->key->n) - 1;
	const size_t emlen = (size_t)(embits + 7) / 8;
	const size_t saltlen = s->salt == SALT_DIGEST ? hashlen : (size_t)s->salt;
	unsigned char salt[EVP_MAX_MD_SIZE], *em = block + (size - emlen), *h, mask[EVP_MAX_MD_SIZE];
	EVP_MD_CTX *c;
	size_t dblen, at, i;
	unsigned count;
	int ok;
	if (saltlen > sizeof salt || emlen < hashlen + saltlen + 2 || RAND_bytes(salt, (int)saltlen) != 1)
		return 0;
	c = EVP_MD_CTX_new();
	if (!c)
		return 0;
	dblen = emlen - hashlen - 1;
	h = em + dblen;
	memset(block, 0, size);
	ok = EVP_DigestInit_ex2(c, s->md, NULL) && EVP_DigestUpdate(c, zero, sizeof zero) && EVP_DigestUpdate(c, hash, hashlen)
		&& EVP_DigestUpdate(c, salt, saltlen) && EVP_DigestFinal_ex(c, h, NULL);
	em[dblen - saltlen - 1] = 0x01;
	memcpy(em + dblen - saltlen, salt, saltlen);
	for (at = 0, count = 0; ok && at < dblen; at += hashlen, count++)
	{
		unsigned char n[4];
		n[0] = (unsigned char)(count >> 24);
		n[1] = (unsigned char)(count >> 16);
		n[2] = (unsigned char)(count >> 8);
		n[3] = (unsigned char)count;
		ok = EVP_DigestInit_ex2(c, s->md, NULL) && EVP_DigestUpdate(c, h, hashlen) && EVP_DigestUpdate(c, n, sizeof n)
			&& EVP_DigestFinal_ex(c, mask, NULL);
		for (i = 0; ok && i < hashlen && at + i < dblen; i++)
			em[at + i] ^= mask[i];
	}
	EVP_MD_CTX_free(c);
	em[0] &= (unsigned char)(0xFF >> (8 * emlen - (size_t)embits));
	em[emlen - 1] = 0xBC;
	return ok;
}

static int sig_digest_final(void *ctx, unsigned char *sig, size_t *siglen, size_t sigsize)
{
	struct rsig *s = (struct rsig *)ctx;
	unsigned char hash[EVP_MAX_MD_SIZE], block[PH_MAX_MODULUS];
	unsigned hashlen = 0;
	size_t size, len;
	if (!s || !s->key || !s->key->n || !s->hash)
		return 0;
	size = (size_t)BN_num_bytes(s->key->n);
	if (!sig)
	{
		*siglen = size;
		return 1;
	}
	if (sigsize < size || !EVP_DigestFinal_ex(s->hash, hash, &hashlen))
		return 0;
	if (s->pss)
		len = pss_block(s, hash, hashlen, block, size) ? size : 0;
	else
		len = digest_info(s->md, hash, hashlen, block);
	if (!len || !s->key->signer.sign(s->key->signer.arg, s->pss ? PH_REMOTEKEY_BLOCK : PH_REMOTEKEY_DIGESTINFO, block, len, sig, size))
		return 0;
	*siglen = size;
	return 1;
}

static const OSSL_DISPATCH sig_functions[] = {
	{ OSSL_FUNC_SIGNATURE_NEWCTX, (fn)sig_new },
	{ OSSL_FUNC_SIGNATURE_FREECTX, (fn)sig_free },
	{ OSSL_FUNC_SIGNATURE_DUPCTX, (fn)sig_dup },
	{ OSSL_FUNC_SIGNATURE_DIGEST_SIGN_INIT, (fn)sig_digest_init },
	{ OSSL_FUNC_SIGNATURE_DIGEST_SIGN_UPDATE, (fn)sig_digest_update },
	{ OSSL_FUNC_SIGNATURE_DIGEST_SIGN_FINAL, (fn)sig_digest_final },
	{ OSSL_FUNC_SIGNATURE_SET_CTX_PARAMS, (fn)sig_set_params },
	{ OSSL_FUNC_SIGNATURE_SETTABLE_CTX_PARAMS, (fn)sig_settable_params },
	{ 0, NULL }
};

/* ---- the provider */

static const OSSL_ALGORITHM key_algorithms[] = {
	{ "RSA:rsaEncryption", "provider=" PH_PROVIDER, key_functions, "RSA key held elsewhere" },
	{ NULL, NULL, NULL, NULL }
};
static const OSSL_ALGORITHM sig_algorithms[] = {
	{ "RSA:rsaEncryption", "provider=" PH_PROVIDER, sig_functions, "RSA signature made elsewhere" },
	{ NULL, NULL, NULL, NULL }
};

static const OSSL_ALGORITHM *prov_query(void *provctx, int operation, int *no_cache)
{
	(void)provctx;
	*no_cache = 0;
	return operation == OSSL_OP_KEYMGMT ? key_algorithms : operation == OSSL_OP_SIGNATURE ? sig_algorithms : NULL;
}

static const OSSL_DISPATCH prov_functions[] = {
	{ OSSL_FUNC_PROVIDER_QUERY_OPERATION, (fn)prov_query },
	{ 0, NULL }
};

static int prov_init(const OSSL_CORE_HANDLE *handle, const OSSL_DISPATCH *in, const OSSL_DISPATCH **out, void **provctx)
{
	(void)handle;
	(void)in;
	*provctx = NULL;
	*out = prov_functions;
	return 1;
}

static int provider_ready(void)
{
	static int ready;	/* per process; the callers hold the engine's lock */
	static EVP_KEYMGMT *keymgmt;
	static EVP_SIGNATURE *signature;
	if (ready)
		return 1;
	/* (kept: the default provider's implementations stay the first ones known) */
	if (!OSSL_PROVIDER_load(NULL, "default"))
		return 0;
	if (!keymgmt)
		keymgmt = EVP_KEYMGMT_fetch(NULL, "RSA", "provider=default");
	if (!signature)
		signature = EVP_SIGNATURE_fetch(NULL, "RSA", "provider=default");
	if (!keymgmt || !signature)
		return 0;
	if (!OSSL_PROVIDER_add_builtin(NULL, PH_PROVIDER, prov_init) || !OSSL_PROVIDER_load(NULL, PH_PROVIDER))
		return 0;
	ready = 1;
	return 1;
}

EVP_PKEY *ph_remotekey_new(const EVP_PKEY *pub, ph_remotekey_sign sign, void *arg)
{
	BIGNUM *n = NULL, *e = NULL;
	unsigned char nb[PH_MAX_MODULUS], eb[PH_MAX_MODULUS];
	struct signer signer;
	OSSL_PARAM params[4];
	EVP_PKEY_CTX *ctx = NULL;
	EVP_PKEY *key = NULL;
	int nl, el;
	signer.sign = sign;
	signer.arg = arg;
	if (!pub || !sign || !EVP_PKEY_is_a(pub, "RSA") || !provider_ready())
		return NULL;
	if (EVP_PKEY_get_bn_param(pub, OSSL_PKEY_PARAM_RSA_N, &n) && EVP_PKEY_get_bn_param(pub, OSSL_PKEY_PARAM_RSA_E, &e)
		&& (nl = BN_num_bytes(n)) <= PH_MAX_MODULUS && (el = BN_num_bytes(e)) <= PH_MAX_MODULUS
		&& BN_bn2nativepad(n, nb, nl) == nl && BN_bn2nativepad(e, eb, el) == el)
	{
		params[0] = OSSL_PARAM_construct_BN(OSSL_PKEY_PARAM_RSA_N, nb, (size_t)nl);
		params[1] = OSSL_PARAM_construct_BN(OSSL_PKEY_PARAM_RSA_E, eb, (size_t)el);
		params[2] = OSSL_PARAM_construct_octet_string(PH_PARAM_SIGNER, &signer, sizeof signer);
		params[3] = OSSL_PARAM_construct_end();
		ctx = EVP_PKEY_CTX_new_from_name(NULL, "RSA", "provider=" PH_PROVIDER);
		if (!ctx || EVP_PKEY_fromdata_init(ctx) != 1 || EVP_PKEY_fromdata(ctx, &key, EVP_PKEY_KEYPAIR, params) != 1)
			key = NULL;
	}
	EVP_PKEY_CTX_free(ctx);
	BN_free(n);
	BN_free(e);
	return key;
}
