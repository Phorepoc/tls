/* Copyright The Phorepoc Authors
 * SPDX-License-Identifier: AGPL-3.0-only WITH LicenseRef-Phorepoc-Build-Output-Exception-1.0 */

/* pe_engine_openssl.c -- the OpenSSL 3 engine under the libssl.dll drop-in (see pe_engine.h); the mbedTLS one is
 * pe_engine.c. Same contract, same behaviour:
 *   - one pe_conn = one SSL_CTX + one SSL, so each SSL's SNI, trust anchors and client credentials stay independent;
 *   - verification never stops the handshake: the verify callback records every certificate's problems per chain
 *     depth as PE_BAD_* flags and lets it finish; the OpenSSL 0.9.8 side (ossl_ssl.c) decides from verify_mode and
 *     the application's callback, as 0.9.8 did;
 *   - the transport is the caller's pair of callbacks, through a BIO of our own.
 * libssl.dll exports the 0.9.8 names (SSL_new ...) itself and links Open C's 0.9.8 libcrypto, so this file is built
 * with ph3_rename.h force-included (recipes/rename_openssl.sh): every OpenSSL 3 name here is really ph3_<name>, and
 * the DLL links the renamed archives. Randomness: the seed source on the kernel RNG (../openssl/seed_symbian.cpp).
 */
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <dirent.h>

#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <openssl/x509_vfy.h>
#include <openssl/pem.h>
#include <openssl/err.h>
#include <openssl/bio.h>

#include "pe_engine.h"

/* ../openssl/seed_symbian.cpp: 1 = the seed source is registered (a C name: the ARM build compiles this file as C++) */
#ifdef __cplusplus
extern "C"
#endif
int phorepoc_openssl_seed_init(void);

#include "trust_symbian.h"

#define PE_ERR_SETUP	(-1)	/* a setup step failed without an OpenSSL error queued */
#define PE_ERR_SERVER	(-2)	/* server mode without a certificate and key */

struct pe_trust
	{
	STACK_OF(X509) *certs;
	};

struct pe_cred
	{
	X509 *cert;
	STACK_OF(X509) *chain;
	EVP_PKEY *key;
	};

struct pe_conn
	{
	SSL_CTX *ctx;
	SSL *ssl;
	STACK_OF(X509) *ca;		/* per-connection anchors (the 0.9.8 X509_STORE's certificates) */
	int started;
	pe_io_fn send;
	pe_io_fn recv;
	void *io_arg;
	int io_failed;
	int last_err;
	unsigned vflags[PE_MAX_DEPTH];
	int vdepths;
	unsigned char *peer_der[PE_MAX_DEPTH];	/* the peer chain in DER, made on demand, freed with the connection */
	int peer_len[PE_MAX_DEPTH];
	};

static int g_ready;
static int g_conn_idx = -1;	/* SSL ex_data slot: the pe_conn behind an SSL (the verify callback) */
static BIO_METHOD *g_bio_method;

/* ---- the transport BIO ---- */

static int pe_bio_write(BIO *b, const char *buf, int len)
	{
	pe_conn *p = (pe_conn *)BIO_get_data(b);
	int n;
	BIO_clear_retry_flags(b);
	if (len <= 0)
		return 0;
	n = p->send(p->io_arg, (unsigned char *)buf, len);
	if (n > 0)
		return n;
	if (n == PE_IO_WANT)
		{
		BIO_set_retry_write(b);
		return -1;
		}
	p->io_failed = 1;
	return -1;
	}

static int pe_bio_read(BIO *b, char *buf, int len)
	{
	pe_conn *p = (pe_conn *)BIO_get_data(b);
	int n;
	BIO_clear_retry_flags(b);
	if (len <= 0)
		return 0;
	n = p->recv(p->io_arg, (unsigned char *)buf, len);
	if (n >= 0)
		return n;						/* 0 = EOF */
	if (n == PE_IO_WANT)
		{
		BIO_set_retry_read(b);
		return -1;
		}
	p->io_failed = 1;
	return -1;
	}

static long pe_bio_ctrl(BIO *b, int cmd, long num, void *ptr)
	{
	(void)b;
	(void)num;
	(void)ptr;
	return cmd == BIO_CTRL_FLUSH ? 1 : 0;
	}

static int pe_bio_create(BIO *b)
	{
	BIO_set_init(b, 1);
	return 1;
	}

int pe_global_init(void)
	{
	if (g_ready)
		return 0;
	if (!phorepoc_openssl_seed_init())
		return -1;
	if (!OPENSSL_init_ssl(OPENSSL_INIT_LOAD_SSL_STRINGS | OPENSSL_INIT_LOAD_CRYPTO_STRINGS, NULL))
		return -1;
	g_conn_idx = SSL_get_ex_new_index(0, NULL, NULL, NULL, NULL);
	g_bio_method = BIO_meth_new(BIO_get_new_index() | BIO_TYPE_SOURCE_SINK, "phorepoc transport");
	if (g_conn_idx < 0 || !g_bio_method)
		return -1;
	BIO_meth_set_write(g_bio_method, pe_bio_write);
	BIO_meth_set_read(g_bio_method, pe_bio_read);
	BIO_meth_set_ctrl(g_bio_method, pe_bio_ctrl);
	BIO_meth_set_create(g_bio_method, pe_bio_create);
	g_ready = 1;
	return 0;
	}

/* ---- certificate files: PEM (any number) or one DER certificate ---- */

static unsigned char *read_file(const char *path, long *len)
	{
	FILE *f = fopen(path, "rb");
	unsigned char *buf = NULL;
	long n;
	if (!f)
		return NULL;
	if (fseek(f, 0, SEEK_END) == 0 && (n = ftell(f)) > 0 && fseek(f, 0, SEEK_SET) == 0
	    && (buf = (unsigned char *)malloc((size_t)n)) != NULL)
		{
		if (fread(buf, 1, (size_t)n, f) != (size_t)n)
			{
			free(buf);
			buf = NULL;
			}
		else
			*len = n;
		}
	fclose(f);
	return buf;
	}

/* every certificate in the file, appended to `out`; returns how many, or -1 if the file could not be read */
static int load_certs(const char *path, STACK_OF(X509) *out)
	{
	long len = 0;
	unsigned char *buf = read_file(path, &len);
	int n = 0;
	BIO *in;
	X509 *x;
	if (!buf)
		return -1;
	in = BIO_new_mem_buf(buf, (int)len);
	while (in && (x = PEM_read_bio_X509(in, NULL, NULL, NULL)) != NULL)
		{
		if (sk_X509_push(out, x))
			n++;
		else
			X509_free(x);
		}
	BIO_free(in);
	ERR_clear_error();					/* the PEM loop ends on "no start line" */
	if (n == 0)
		{
		const unsigned char *q = buf;
		x = d2i_X509(NULL, &q, len);
		if (x)
			{
			if (sk_X509_push(out, x))
				n++;
			else
				X509_free(x);
			}
		ERR_clear_error();
		}
	free(buf);
	return n;
	}

/* ---- trust anchors from files ---- */

pe_trust *pe_trust_new(void)
	{
	pe_trust *t;
	if (pe_global_init())
		return NULL;
	t = (pe_trust *)calloc(1, sizeof(*t));
	if (t && (t->certs = sk_X509_new_null()) == NULL)
		{
		free(t);
		t = NULL;
		}
	return t;
	}

void pe_trust_free(pe_trust *t)
	{
	if (!t)
		return;
	sk_X509_pop_free(t->certs, X509_free);
	free(t);
	}

int pe_trust_add_file(pe_trust *t, const char *path)
	{
	if (!t || !path)
		return -1;
	return load_certs(path, t->certs);
	}

int pe_trust_add_system(pe_trust *t, const char *path)
	{
	unsigned char *changes = NULL;
	const unsigned char *der;
	int len = 0, pos = 0, derlen = 0, n = 0, i, serial;
	STACK_OF(X509) *all;
	if (!t || !path)
		return -1;
	serial = phorepoc_trust_serial();
	if ((serial & 1) == 0)
		return load_certs(path, t->certs);
	if (phorepoc_trust_changes(&changes, &len, &serial) != 0)
		return -1;
	all = sk_X509_new_null();
	if (!all || load_certs(path, all) < 0)
		n = -1;
	for (i = 0; n >= 0 && i < sk_X509_num(all); i++)
		{
		X509 *x = sk_X509_value(all, i);
		unsigned char hash[EVP_MAX_MD_SIZE];
		/* (one whose hash cannot be taken may be switched off: left out) */
		if (!X509_digest(x, EVP_sha1(), hash, NULL) || phorepoc_trust_is_off(changes, len, hash) || !sk_X509_push(t->certs, x))
			continue;
		X509_up_ref(x);
		n++;
		}
	while (n >= 0 && (der = phorepoc_trust_next(changes, len, &pos, &derlen)) != NULL)
		{
		X509 *x = d2i_X509(NULL, &der, derlen);
		if (x && sk_X509_push(t->certs, x))
			n++;
		else
			X509_free(x);
		}
	ERR_clear_error();
	sk_X509_pop_free(all, X509_free);
	free(changes);
	return n;
	}

int pe_trust_add_path(pe_trust *t, const char *dir)
	{
	DIR *d;
	struct dirent *e;
	int added = 0, any = 0;		/* (any: a file was readable) */
	char name[512];
	if (!t || !dir || (d = opendir(dir)) == NULL)
		return -1;
	while ((e = readdir(d)) != NULL)
		{
		int n;
		if (e->d_name[0] == '.')
			continue;
		if (snprintf(name, sizeof(name), "%s/%s", dir, e->d_name) >= (int)sizeof(name))
			continue;
		n = load_certs(name, t->certs);
		if (n >= 0)
			{
			any = 1;
			added += n;
			}
		}
	closedir(d);
	(void)any;
	return added;
	}

int pe_trust_count(const pe_trust *t)
	{
	return t ? sk_X509_num(t->certs) : 0;
	}

/* ---- own credentials ---- */

pe_cred *pe_cred_new(void)
	{
	pe_cred *c;
	if (pe_global_init())
		return NULL;
	c = (pe_cred *)calloc(1, sizeof(*c));
	if (c && (c->chain = sk_X509_new_null()) == NULL)
		{
		free(c);
		c = NULL;
		}
	return c;
	}

void pe_cred_free(pe_cred *c)
	{
	if (!c)
		return;
	X509_free(c->cert);
	sk_X509_pop_free(c->chain, X509_free);
	EVP_PKEY_free(c->key);
	free(c);
	}

static void cred_clear_certs(pe_cred *c)
	{
	X509_free(c->cert);
	c->cert = NULL;
	sk_X509_pop_free(c->chain, X509_free);
	c->chain = sk_X509_new_null();
	}

int pe_cred_set_cert_der(pe_cred *c, const unsigned char *der, int len)
	{
	const unsigned char *q = der;
	X509 *x;
	if (!c || !der || len <= 0)
		return -1;
	cred_clear_certs(c);
	if ((x = d2i_X509(NULL, &q, len)) == NULL)
		return -1;
	c->cert = x;
	return 0;
	}

int pe_cred_add_chain_der(pe_cred *c, const unsigned char *der, int len)
	{
	const unsigned char *q = der;
	X509 *x;
	if (!c || !der || len <= 0 || (x = d2i_X509(NULL, &q, len)) == NULL)
		return -1;
	if (!c->cert)
		{
		c->cert = x;					/* as mbedTLS: the first certificate of the list is the leaf */
		return 0;
		}
	if (!sk_X509_push(c->chain, x))
		{
		X509_free(x);
		return -1;
		}
	return 0;
	}

int pe_cred_set_cert_file(pe_cred *c, const char *path)
	{
	STACK_OF(X509) *all;
	int n;
	if (!c || !path || (all = sk_X509_new_null()) == NULL)
		return -1;
	cred_clear_certs(c);
	n = load_certs(path, all);
	if (n <= 0)
		{
		sk_X509_pop_free(all, X509_free);
		return -1;
		}
	c->cert = sk_X509_shift(all);			/* the leaf, then its chain */
	sk_X509_pop_free(c->chain, X509_free);
	c->chain = all;
	return 0;
	}

int pe_cred_set_key_der(pe_cred *c, const unsigned char *der, int len)
	{
	const unsigned char *q = der;
	if (!c || !der || len <= 0)
		return -1;
	EVP_PKEY_free(c->key);
	c->key = d2i_AutoPrivateKey(NULL, &q, len);
	ERR_clear_error();
	return c->key ? 0 : -1;
	}

int pe_cred_set_key_file(pe_cred *c, const char *path)
	{
	long len = 0;
	unsigned char *buf;
	BIO *in;
	if (!c || !path || (buf = read_file(path, &len)) == NULL)
		return -1;
	EVP_PKEY_free(c->key);
	in = BIO_new_mem_buf(buf, (int)len);
	c->key = in ? PEM_read_bio_PrivateKey(in, NULL, NULL, NULL) : NULL;
	BIO_free(in);
	if (!c->key)
		{
		const unsigned char *q = buf;
		c->key = d2i_AutoPrivateKey(NULL, &q, len);
		}
	ERR_clear_error();
	free(buf);
	return c->key ? 0 : -1;
	}

int pe_cred_has_cert(const pe_cred *c)
	{
	return c && c->cert;
	}

int pe_cred_has_key(const pe_cred *c)
	{
	return c && c->key;
	}

int pe_cred_check(pe_cred *c)
	{
	int ok;
	if (!pe_cred_has_cert(c) || !pe_cred_has_key(c))
		return 0;
	ok = X509_check_private_key(c->cert, c->key) == 1;
	ERR_clear_error();
	return ok;
	}

/* ---- connections ---- */

pe_conn *pe_conn_new(void)
	{
	pe_conn *p;
	if (pe_global_init())
		return NULL;
	p = (pe_conn *)calloc(1, sizeof(*p));
	if (p && (p->ca = sk_X509_new_null()) == NULL)
		{
		free(p);
		p = NULL;
		}
	return p;
	}

static void peer_der_free(pe_conn *p)
	{
	int i;
	for (i = 0; i < PE_MAX_DEPTH; i++)
		{
		OPENSSL_free(p->peer_der[i]);
		p->peer_der[i] = NULL;
		p->peer_len[i] = 0;
		}
	}

void pe_conn_free(pe_conn *p)
	{
	if (!p)
		return;
	SSL_free(p->ssl);					/* frees the BIO with it */
	SSL_CTX_free(p->ctx);
	sk_X509_pop_free(p->ca, X509_free);
	peer_der_free(p);
	free(p);
	}

int pe_conn_add_ca_der(pe_conn *p, const unsigned char *der, int len)
	{
	const unsigned char *q = der;
	X509 *x;
	if (!p || p->started || !der || len <= 0)
		return -1;
	if ((x = d2i_X509(NULL, &q, len)) == NULL)
		{
		ERR_clear_error();
		return -1;
		}
	if (!sk_X509_push(p->ca, x))
		{
		X509_free(x);
		return -1;
		}
	return 0;
	}

/* an OpenSSL verify error -> the PE_BAD_* flag ossl_ssl.c maps back to 0.9.8's X509_V_ERR_* */
static unsigned pe_flag(int err)
	{
	switch (err)
		{
	case X509_V_OK:
		return 0;
	case X509_V_ERR_CERT_HAS_EXPIRED:
	case X509_V_ERR_CRL_HAS_EXPIRED:
		return PE_BAD_EXPIRED;
	case X509_V_ERR_CERT_NOT_YET_VALID:
	case X509_V_ERR_CRL_NOT_YET_VALID:
		return PE_BAD_FUTURE;
	case X509_V_ERR_CERT_REVOKED:
		return PE_BAD_REVOKED;
	case X509_V_ERR_HOSTNAME_MISMATCH:
	case X509_V_ERR_IP_ADDRESS_MISMATCH:
	case X509_V_ERR_EMAIL_MISMATCH:
		return PE_BAD_CN_MISMATCH;
	case X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT:
	case X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY:
	case X509_V_ERR_UNABLE_TO_VERIFY_LEAF_SIGNATURE:
	case X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT:
	case X509_V_ERR_SELF_SIGNED_CERT_IN_CHAIN:
	case X509_V_ERR_CERT_UNTRUSTED:
	case X509_V_ERR_CERT_REJECTED:
	case X509_V_ERR_CERT_SIGNATURE_FAILURE:
	case X509_V_ERR_INVALID_CA:
	case X509_V_ERR_PATH_LENGTH_EXCEEDED:
		return PE_BAD_NOT_TRUSTED;
	case X509_V_ERR_KEYUSAGE_NO_CERTSIGN:
	case X509_V_ERR_KEYUSAGE_NO_DIGITAL_SIGNATURE:
		return PE_BAD_KEY_USAGE;
	case X509_V_ERR_INVALID_PURPOSE:
		return PE_BAD_EXT_KEY_USAGE;
	case X509_V_ERR_CA_MD_TOO_WEAK:
		return PE_BAD_MD;
	case X509_V_ERR_CA_KEY_TOO_SMALL:
	case X509_V_ERR_EE_KEY_TOO_SMALL:
		return PE_BAD_KEY;
	default:
		return PE_BAD_OTHER;
		}
	}

/* every certificate of the chain: record its problem by depth and keep going (the 0.9.8 side decides) */
static int pe_vrfy(int ok, X509_STORE_CTX *xs)
	{
	SSL *ssl = (SSL *)X509_STORE_CTX_get_ex_data(xs, SSL_get_ex_data_X509_STORE_CTX_idx());
	pe_conn *p = ssl ? (pe_conn *)SSL_get_ex_data(ssl, g_conn_idx) : NULL;
	int depth = X509_STORE_CTX_get_error_depth(xs);
	if (p && depth >= 0 && depth < PE_MAX_DEPTH)
		{
		if (!ok)
			p->vflags[depth] |= pe_flag(X509_STORE_CTX_get_error(xs));
		if (depth + 1 > p->vdepths)
			p->vdepths = depth + 1;
		}
	return 1;
	}

static int fail_setup(pe_conn *p)
	{
	unsigned long e = ERR_peek_last_error();
	p->last_err = e ? -(int)(e & 0x7fffffffUL) : PE_ERR_SETUP;
	return -1;
	}

int pe_conn_start(pe_conn *p, int server, const char *hostname, pe_trust *shared, pe_cred *cred,
                  pe_io_fn send, pe_io_fn recv, void *io_arg)
	{
	X509_STORE *store;
	BIO *bio;
	int i;
	if (!p || p->started || !send || !recv)
		return -1;
	if (pe_global_init())
		return fail_setup(p);
	if (server && !(pe_cred_has_cert(cred) && pe_cred_has_key(cred)))
		{
		p->last_err = PE_ERR_SERVER;
		return -1;
		}
	ERR_clear_error();
	p->send = send;
	p->recv = recv;
	p->io_arg = io_arg;
	if ((p->ctx = SSL_CTX_new(server ? TLS_server_method() : TLS_client_method())) == NULL)
		return fail_setup(p);
	SSL_CTX_set_min_proto_version(p->ctx, TLS1_2_VERSION);
	SSL_CTX_set_max_proto_version(p->ctx, TLS1_3_VERSION);
	SSL_CTX_set_mode(p->ctx, SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
	if (!server)
		SSL_CTX_set_verify(p->ctx, SSL_VERIFY_PEER, pe_vrfy);

	/* anchors: the X509_STORE's certificates, then the SSL_CTX's files */
	store = SSL_CTX_get_cert_store(p->ctx);
	for (i = 0; i < sk_X509_num(p->ca); i++)
		X509_STORE_add_cert(store, sk_X509_value(p->ca, i));
	if (shared)
		for (i = 0; i < sk_X509_num(shared->certs); i++)
			X509_STORE_add_cert(store, sk_X509_value(shared->certs, i));
	ERR_clear_error();					/* (a duplicate anchor is not an error) */

	if (pe_cred_has_cert(cred) && pe_cred_has_key(cred))
		{
		if (SSL_CTX_use_certificate(p->ctx, cred->cert) != 1 || SSL_CTX_use_PrivateKey(p->ctx, cred->key) != 1)
			return fail_setup(p);
		for (i = 0; i < sk_X509_num(cred->chain); i++)
			if (SSL_CTX_add1_chain_cert(p->ctx, sk_X509_value(cred->chain, i)) != 1)
				return fail_setup(p);
		}
	if ((p->ssl = SSL_new(p->ctx)) == NULL)
		return fail_setup(p);
	SSL_set_ex_data(p->ssl, g_conn_idx, p);
	/* NULL = no SNI and no name check -- OpenSSL 0.9.8 never checked the name; its callers (Qt) do it themselves */
	if (!server && hostname && *hostname)
		{
		if (SSL_set_tlsext_host_name(p->ssl, hostname) != 1 || SSL_set1_host(p->ssl, hostname) != 1)
			return fail_setup(p);
		}
	if ((bio = BIO_new(g_bio_method)) == NULL)
		return fail_setup(p);
	BIO_set_data(bio, p);
	SSL_set_bio(p->ssl, bio, bio);
	if (server)
		SSL_set_accept_state(p->ssl);
	else
		SSL_set_connect_state(p->ssl);
	p->started = 1;
	return 0;
	}

static int pe_map(pe_conn *p, int rc)
	{
	unsigned long e;
	switch (SSL_get_error(p->ssl, rc))
		{
	case SSL_ERROR_WANT_READ:
		return PE_WANT_READ;
	case SSL_ERROR_WANT_WRITE:
		return PE_WANT_WRITE;
	case SSL_ERROR_ZERO_RETURN:
		return PE_CLOSED;
	case SSL_ERROR_SYSCALL:
		e = ERR_peek_last_error();
		if (!e)
			{
			if (p->io_failed)
				return PE_IOERR;
			return PE_EOF;
			}
		break;
	default:
		e = ERR_peek_last_error();
		break;
		}
	if (e && ERR_GET_LIB(e) == ERR_LIB_SSL && ERR_GET_REASON(e) == SSL_R_UNEXPECTED_EOF_WHILE_READING)
		{
		ERR_clear_error();
		return PE_EOF;					/* the transport ended without close_notify */
		}
	p->last_err = e ? -(int)(e & 0x7fffffffUL) : PE_ERR_SETUP;
	ERR_clear_error();
	if (p->io_failed)
		return PE_IOERR;
	return PE_FAIL;
	}

int pe_conn_handshake(pe_conn *p)
	{
	int rc;
	if (!p || !p->started)
		return PE_FAIL;
	p->io_failed = 0;
	ERR_clear_error();
	rc = SSL_do_handshake(p->ssl);
	if (rc == 1)
		return PE_OK;
	return pe_map(p, rc);
	}

int pe_conn_read(pe_conn *p, unsigned char *buf, int len)
	{
	int rc;
	if (!p || !p->started || len < 0)
		return PE_FAIL;
	if (len == 0)
		return 0;
	p->io_failed = 0;
	ERR_clear_error();
	rc = SSL_read(p->ssl, buf, len);	/* (TLS 1.3 session tickets are consumed inside: never data) */
	if (rc > 0)
		return rc;
	return pe_map(p, rc);
	}

int pe_conn_write(pe_conn *p, const unsigned char *buf, int len)
	{
	int done = 0;
	if (!p || !p->started || len < 0)
		return PE_FAIL;
	p->io_failed = 0;
	while (done < len)
		{
		int rc, m;
		ERR_clear_error();
		rc = SSL_write(p->ssl, buf + done, len - done);
		if (rc > 0)
			{
			done += rc;
			continue;
			}
		m = pe_map(p, rc);
		if (done > 0 && (m == PE_WANT_WRITE || m == PE_WANT_READ))
			break;						/* partial: report what went */
		return m;
		}
	return done;
	}

int pe_conn_close_notify(pe_conn *p)
	{
	int rc;
	if (!p || !p->started)
		return PE_OK;
	ERR_clear_error();
	rc = SSL_shutdown(p->ssl);			/* 0 = ours sent, the peer's not read yet: done for us */
	return rc >= 0 ? PE_OK : pe_map(p, rc);
	}

int pe_conn_pending(pe_conn *p)
	{
	return (p && p->started) ? SSL_pending(p->ssl) : 0;
	}

int pe_conn_version(pe_conn *p)
	{
	if (!p || !p->started || !SSL_is_init_finished(p->ssl))
		return 0;
	return SSL_version(p->ssl);			/* TLS1_2_VERSION 0x0303, TLS1_3_VERSION 0x0304 */
	}

const char *pe_conn_version_str(pe_conn *p)
	{
	switch (pe_conn_version(p))
		{
	case 0x0303:
		return "TLSv1.2";
	case 0x0304:
		return "TLSv1.3";
	default:
		return "unknown";
		}
	}

int pe_conn_suite(pe_conn *p)
	{
	const SSL_CIPHER *c;
	if (!pe_conn_version(p) || (c = SSL_get_current_cipher(p->ssl)) == NULL)
		return 0;
	return (int)SSL_CIPHER_get_protocol_id(c);
	}

const char *pe_conn_suite_name(pe_conn *p)
	{
	const SSL_CIPHER *c = pe_conn_version(p) ? SSL_get_current_cipher(p->ssl) : NULL;
	const char *n = c ? SSL_CIPHER_get_name(c) : NULL;
	return n ? n : "(NONE)";
	}

/* the peer's chain as sent, leaf first (a client's SSL_get_peer_cert_chain includes the leaf) */
static STACK_OF(X509) *peer_chain(pe_conn *p)
	{
	return (p && p->started) ? SSL_get_peer_cert_chain(p->ssl) : NULL;
	}

int pe_conn_peer_count(pe_conn *p)
	{
	STACK_OF(X509) *s = peer_chain(p);
	int n = s ? sk_X509_num(s) : 0;
	return n > PE_MAX_DEPTH ? PE_MAX_DEPTH : n;
	}

int pe_conn_peer_der(pe_conn *p, int idx, const unsigned char **der)
	{
	STACK_OF(X509) *s = peer_chain(p);
	if (!s || !der || idx < 0 || idx >= PE_MAX_DEPTH || idx >= sk_X509_num(s))
		return 0;
	if (!p->peer_der[idx])
		{
		unsigned char *out = NULL;
		int n = i2d_X509(sk_X509_value(s, idx), &out);
		if (n <= 0)
			return 0;
		p->peer_der[idx] = out;
		p->peer_len[idx] = n;
		}
	*der = p->peer_der[idx];
	return p->peer_len[idx];
	}

int pe_conn_verify_depths(pe_conn *p)
	{
	return p ? p->vdepths : 0;
	}

unsigned pe_conn_verify_flags_at(pe_conn *p, int depth)
	{
	if (!p || depth < 0 || depth >= PE_MAX_DEPTH)
		return 0;
	return p->vflags[depth];
	}

unsigned pe_conn_verify_flags(pe_conn *p)
	{
	unsigned f = 0;
	int i;
	long r;
	if (!p || !p->started)
		return 0;
	for (i = 0; i < PE_MAX_DEPTH; i++)
		f |= p->vflags[i];
	r = SSL_get_verify_result(p->ssl);
	if (!f && r != X509_V_OK && SSL_get0_peer_certificate(p->ssl))
		f = pe_flag((int)r);
	return f;
	}

int pe_conn_last_error(pe_conn *p)
	{
	return p ? p->last_err : 0;
	}

void pe_error_string(int err, char *buf, int len)
	{
	if (!buf || len <= 0)
		return;
	switch (err)
		{
	case 0:
		snprintf(buf, (size_t)len, "no error");
		return;
	case PE_ERR_SETUP:
		snprintf(buf, (size_t)len, "TLS setup failed");
		return;
	case PE_ERR_SERVER:
		snprintf(buf, (size_t)len, "server mode needs a certificate and a key");
		return;
	default:
		ERR_error_string_n((unsigned long)(err < 0 ? -err : err), buf, (size_t)len);
		return;
		}
	}
