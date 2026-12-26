/* Copyright The Phorepoc Authors
 * SPDX-License-Identifier: AGPL-3.0-only WITH LicenseRef-Phorepoc-Build-Output-Exception-1.0 */

/* hostlibssl.c -- host test of libssl.dll's OpenSSL 3 engine (os/src/libssl/pe_engine_openssl.c), the file itself,
 * unmodified, linked against a native OpenSSL 3 built with the device options (run.sh). Two engine connections, a client and a server,
 * talk over an in-memory pipe; the certificates come from run.sh (a CA, and server certificates that are good,
 * expired, for another name, and from an unknown CA). Checks what ossl_ssl.c relies on: the handshake result, the
 * per-depth PE_BAD_* flags, the version and suite, the peer chain, data both ways, close_notify, EOF, would-block.
 * Prints "hostlibssl: PASS" or the first failure. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "pe_engine.h"
#include "trust_parse.h"			/* the code that reads the certificate store's answer, as ssl.dll and libssl.dll build it */
#include <openssl/pem.h>
#include <openssl/evp.h>

/* ---- the certificate store of the device, played by the test ---- */
static unsigned char g_answer[8192];
static int g_answer_len, g_serial, g_store_err;

int phorepoc_trust_serial(void)
	{
	return g_serial;
	}

int phorepoc_trust_changes(unsigned char **data, int *len, int *serial)
	{
	*data = NULL;
	*len = 0;
	if (g_store_err)
		return g_store_err;
	if (!ph_trust_well_formed(g_answer, g_answer_len) || (*data = (unsigned char *)malloc((size_t)g_answer_len)) == NULL)
		return -20;
	memcpy(*data, g_answer, (size_t)g_answer_len);
	*len = g_answer_len;
	*serial = g_serial;
	return 0;
	}

static void put32(unsigned v)
	{
	int i;
	for (i = 0; i < 4; i++)
		g_answer[g_answer_len++] = (unsigned char)(v >> (8 * i));
	}

/* ---- an in-memory pipe: two byte queues ---- */
typedef struct { unsigned char b[1 << 16]; int n; int closed; } q_t;
typedef struct { q_t *in, *out; int fail_send; } end_t;

static int q_send(void *arg, unsigned char *buf, int len)
	{
	end_t *e = (end_t *)arg;
	if (e->fail_send)
		return PE_IO_ERR;
	if (e->out->n + len > (int)sizeof(e->out->b))
		len = (int)sizeof(e->out->b) - e->out->n;
	if (len <= 0)
		return PE_IO_WANT;
	memcpy(e->out->b + e->out->n, buf, (size_t)len);
	e->out->n += len;
	return len;
	}

static int q_recv(void *arg, unsigned char *buf, int len)
	{
	end_t *e = (end_t *)arg;
	if (e->in->n == 0)
		return e->in->closed ? 0 : PE_IO_WANT;
	if (len > e->in->n)
		len = e->in->n;
	memcpy(buf, e->in->b, (size_t)len);
	memmove(e->in->b, e->in->b + len, (size_t)(e->in->n - len));
	e->in->n -= len;
	return len;
	}

static int failures;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL %s:%d: ", __FILE__, __LINE__); printf(__VA_ARGS__); printf("\n"); failures++; } } while (0)

static const char *dir;
static char path_buf[512];
static const char *P(const char *name)
	{
	snprintf(path_buf, sizeof(path_buf), "%s/%s", dir, name);
	return path_buf;
	}

typedef struct
	{
	q_t c2s, s2c;
	end_t ce, se;
	pe_conn *c, *s;
	pe_trust *trust;
	pe_cred *cred;
	} pair_t;

/* a client trusting `ca` (NULL = nothing) against a server with cert/key, `host` = SNI + name check */
static void pair_start(pair_t *t, const char *ca, const char *cert, const char *key, const char *host)
	{
	memset(t, 0, sizeof(*t));
	t->ce.in = &t->s2c; t->ce.out = &t->c2s;
	t->se.in = &t->c2s; t->se.out = &t->s2c;
	t->trust = pe_trust_new();
	if (ca)
		CHECK(pe_trust_add_file(t->trust, P(ca)) == 1, "trust_add_file %s", ca);
	t->cred = pe_cred_new();
	CHECK(pe_cred_set_cert_file(t->cred, P(cert)) == 0, "cred cert %s", cert);
	CHECK(pe_cred_set_key_file(t->cred, P(key)) == 0, "cred key %s", key);
	CHECK(pe_cred_check(t->cred) == 1, "key matches %s", cert);
	t->c = pe_conn_new();
	t->s = pe_conn_new();
	CHECK(pe_conn_start(t->c, 0, host, t->trust, NULL, q_send, q_recv, &t->ce) == 0, "client start");
	CHECK(pe_conn_start(t->s, 1, NULL, NULL, t->cred, q_send, q_recv, &t->se) == 0, "server start");
	}

/* run both handshakes to the end: returns the client's result */
static int pair_handshake(pair_t *t)
	{
	int rc = PE_WANT_READ, rs = PE_WANT_READ, i;
	for (i = 0; i < 50 && (rc != PE_OK || rs != PE_OK); i++)
		{
		if (rc != PE_OK)
			rc = pe_conn_handshake(t->c);
		if (rs != PE_OK)
			rs = pe_conn_handshake(t->s);
		if (rc != PE_OK && rc != PE_WANT_READ && rc != PE_WANT_WRITE)
			break;
		}
	return rc;
	}

static void pair_free(pair_t *t)
	{
	pe_conn_free(t->c);
	pe_conn_free(t->s);
	pe_trust_free(t->trust);
	pe_cred_free(t->cred);
	}

static unsigned leaf_flags(pair_t *t)
	{
	return pe_conn_verify_flags_at(t->c, 0);
	}

static X509 *cert_file(const char *name)
	{
	FILE *f = fopen(P(name), "rb");
	X509 *x = f ? PEM_read_X509(f, NULL, NULL, NULL) : NULL;
	if (f)
		fclose(f);
	return x;
	}

/* the answer: `off` = the authority switched off, `add` = the one the user added (NULL = none) */
static void answer(const char *off, const char *add)
	{
	X509 *x;
	g_answer_len = 0;
	g_serial = (g_serial | 1) + 2;
	put32(1);
	put32((unsigned)g_serial);
	put32(off ? 1 : 0);
	if (off && (x = cert_file(off)) != NULL)
		{
		X509_digest(x, EVP_sha1(), g_answer + g_answer_len, NULL);
		g_answer_len += 20;
		X509_free(x);
		}
	put32(add ? 1 : 0);
	if (add && (x = cert_file(add)) != NULL)
		{
		unsigned char *p;
		int n = i2d_X509(x, NULL);
		put32((unsigned)n);
		p = g_answer + g_answer_len;
		i2d_X509(x, &p);
		g_answer_len += n;
		X509_free(x);
		}
	}

static int system_count(void)
	{
	pe_trust *t = pe_trust_new();
	int n = pe_trust_add_system(t, P("bundle.pem"));
	CHECK(n < 0 || n == pe_trust_count(t), "system: %d added, %d there", n, pe_trust_count(t));
	pe_trust_free(t);
	return n;
	}

/* the image's authorities with the user's changes (bundle.pem = ca + rogueca) */
static void test_system(void)
	{
	int i, len;
	CHECK(system_count() == 2, "system: no store, the bundle alone");
	g_serial = 2;
	CHECK(system_count() == 2, "system: a store without changes");
	answer("ca.pem", NULL);
	CHECK(system_count() == 1, "system: one switched off");
	answer("good.pem", NULL);
	CHECK(system_count() == 2, "system: one switched off that is not in the bundle");
	answer(NULL, "good.pem");
	CHECK(system_count() == 3, "system: one added");
	answer("rogueca.pem", "good.pem");
	CHECK(system_count() == 2, "system: one switched off, one added");
	g_store_err = -4;
	CHECK(system_count() == -1, "system: changes that cannot be read: nothing is trusted");
	g_store_err = 0;
	/* an answer cut off anywhere, or with a byte too many, is refused */
	len = g_answer_len;
	for (i = 0; i < len; i++)
		CHECK(!ph_trust_well_formed(g_answer, i), "system: %d of %d bytes taken", i, len);
	CHECK(!ph_trust_well_formed(g_answer, len + 1), "system: a byte too many taken");
	CHECK(ph_trust_well_formed(g_answer, len), "system: the whole answer refused");
	/* sizes that would lead past the end */
	g_answer[11] = 0x7f;
	CHECK(!ph_trust_well_formed(g_answer, len), "system: 0x7f000001 hashes taken");
	CHECK(system_count() == -1, "system: a damaged answer: nothing is trusted");
	g_answer[11] = 0;
	g_answer[12 + 20 + 4 + 3] = 0xff;
	CHECK(!ph_trust_well_formed(g_answer, len), "system: a certificate of 4 GB taken");
	g_serial = 0;
	}

int main(int argc, char **argv)
	{
	pair_t t;
	unsigned char buf[256];
	const unsigned char *der;
	char err[160];
	int n;
	dir = argc > 1 ? argv[1] : ".";
	CHECK(pe_global_init() == 0, "global init");
	test_system();

	/* 1. a good chain, the right name: handshake, no flags, TLS 1.3, data both ways, close_notify */
	pair_start(&t, "ca.pem", "good.pem", "good.key", "test.phorepoc.invalid");
	CHECK(pair_handshake(&t) == PE_OK, "good: handshake (last error %d)", pe_conn_last_error(t.c));
	CHECK(pe_conn_verify_flags(t.c) == 0, "good: flags 0x%x", pe_conn_verify_flags(t.c));
	CHECK(pe_conn_verify_depths(t.c) == 2, "good: depths %d (leaf + CA)", pe_conn_verify_depths(t.c));
	CHECK(pe_conn_version(t.c) == 0x0304, "good: version 0x%x", pe_conn_version(t.c));
	CHECK(strcmp(pe_conn_version_str(t.c), "TLSv1.3") == 0, "good: version string %s", pe_conn_version_str(t.c));
	CHECK((pe_conn_suite(t.c) & 0xff00) == 0x1300, "good: TLS 1.3 suite 0x%x", pe_conn_suite(t.c));
	CHECK(pe_conn_peer_count(t.c) >= 1, "good: peer chain %d", pe_conn_peer_count(t.c));
	n = pe_conn_peer_der(t.c, 0, &der);
	CHECK(n > 100 && der && der[0] == 0x30, "good: leaf DER %d", n);
	CHECK(pe_conn_write(t.c, (const unsigned char *)"ping", 4) == 4, "good: client write");
	n = pe_conn_read(t.s, buf, sizeof(buf));
	CHECK(n == 4 && memcmp(buf, "ping", 4) == 0, "good: server read %d", n);
	CHECK(pe_conn_write(t.s, (const unsigned char *)"pong!", 5) == 5, "good: server write");
	n = pe_conn_read(t.c, buf, sizeof(buf));
	while (n == PE_WANT_READ)			/* (TLS 1.3 tickets arrive first) */
		n = pe_conn_read(t.c, buf, sizeof(buf));
	CHECK(n == 5 && memcmp(buf, "pong!", 5) == 0, "good: client read %d", n);
	n = pe_conn_read(t.c, buf, sizeof(buf));
	CHECK(n == PE_WANT_READ, "good: nothing more = would block, got %d", n);
	CHECK(pe_conn_close_notify(t.s) == PE_OK, "good: server close_notify");
	n = pe_conn_read(t.c, buf, sizeof(buf));
	CHECK(n == PE_CLOSED, "good: client sees close_notify, got %d", n);
	pair_free(&t);

	/* 2. the transport ends without close_notify -> PE_EOF */
	pair_start(&t, "ca.pem", "good.pem", "good.key", "test.phorepoc.invalid");
	CHECK(pair_handshake(&t) == PE_OK, "eof: handshake");
	t.s2c.closed = 1;
	do
		n = pe_conn_read(t.c, buf, sizeof(buf));
	while (n > 0);
	CHECK(n == PE_EOF, "eof: got %d", n);
	pair_free(&t);

	/* 3. the transport fails -> PE_IOERR */
	pair_start(&t, "ca.pem", "good.pem", "good.key", "test.phorepoc.invalid");
	t.ce.fail_send = 1;
	n = pe_conn_handshake(t.c);
	CHECK(n == PE_IOERR, "ioerr: got %d", n);
	pair_free(&t);

	/* 4. an unknown CA: the handshake still completes (the 0.9.8 side decides), leaf flagged NOT_TRUSTED */
	pair_start(&t, "ca.pem", "rogue.pem", "rogue.key", "test.phorepoc.invalid");
	CHECK(pair_handshake(&t) == PE_OK, "untrusted: handshake completes");
	CHECK(leaf_flags(&t) & PE_BAD_NOT_TRUSTED, "untrusted: leaf flags 0x%x", leaf_flags(&t));
	CHECK(pe_conn_verify_flags(t.c) & PE_BAD_NOT_TRUSTED, "untrusted: overall 0x%x", pe_conn_verify_flags(t.c));
	pair_free(&t);

	/* 5. nothing trusted at all */
	pair_start(&t, NULL, "good.pem", "good.key", "test.phorepoc.invalid");
	CHECK(pair_handshake(&t) == PE_OK, "no anchors: handshake completes");
	CHECK(leaf_flags(&t) & PE_BAD_NOT_TRUSTED, "no anchors: leaf flags 0x%x", leaf_flags(&t));
	pair_free(&t);

	/* 6. expired */
	pair_start(&t, "ca.pem", "expired.pem", "expired.key", "test.phorepoc.invalid");
	CHECK(pair_handshake(&t) == PE_OK, "expired: handshake completes");
	CHECK(leaf_flags(&t) & PE_BAD_EXPIRED, "expired: leaf flags 0x%x", leaf_flags(&t));
	pair_free(&t);

	/* 7. the wrong name (SNI + name check on), and no name at all (no check, as 0.9.8) */
	pair_start(&t, "ca.pem", "good.pem", "good.key", "other.phorepoc.invalid");
	CHECK(pair_handshake(&t) == PE_OK, "name: handshake completes");
	CHECK(leaf_flags(&t) & PE_BAD_CN_MISMATCH, "name: leaf flags 0x%x", leaf_flags(&t));
	pair_free(&t);
	pair_start(&t, "ca.pem", "good.pem", "good.key", NULL);
	CHECK(pair_handshake(&t) == PE_OK, "no name: handshake");
	CHECK(pe_conn_verify_flags(t.c) == 0, "no name: flags 0x%x", pe_conn_verify_flags(t.c));
	pair_free(&t);

	/* 8. per-connection anchors (the X509_STORE path) instead of the shared file */
	{
	FILE *f = fopen(P("ca.der"), "rb");
	unsigned char d[4096];
	int len = f ? (int)fread(d, 1, sizeof(d), f) : 0;
	if (f)
		fclose(f);
	memset(&t, 0, sizeof(t));
	pair_start(&t, NULL, "good.pem", "good.key", "test.phorepoc.invalid");
	pe_conn_free(t.c);					/* again, with the anchor added before the start */
	t.c = pe_conn_new();
	CHECK(pe_conn_add_ca_der(t.c, d, len) == 0, "store: add_ca_der (%d bytes)", len);
	CHECK(pe_conn_start(t.c, 0, "test.phorepoc.invalid", NULL, NULL, q_send, q_recv, &t.ce) == 0, "store: start");
	CHECK(pair_handshake(&t) == PE_OK, "store: handshake");
	CHECK(pe_conn_verify_flags(t.c) == 0, "store: flags 0x%x", pe_conn_verify_flags(t.c));
	pair_free(&t);
	}

	/* 9. a server without credentials is refused; its error has a text */
	{
	pe_conn *s = pe_conn_new();
	end_t e = { 0 };
	CHECK(pe_conn_start(s, 1, NULL, NULL, NULL, q_send, q_recv, &e) != 0, "server without a key refused");
	pe_error_string(pe_conn_last_error(s), err, sizeof(err));
	CHECK(err[0] != 0, "error text");
	pe_conn_free(s);
	}

	printf(failures ? "hostlibssl: FAIL (%d)\n" : "hostlibssl: PASS\n", failures);
	return failures ? 1 : 0;
	}
