// Copyright The Phorepoc Authors
// SPDX-License-Identifier: AGPL-3.0-only WITH LicenseRef-Phorepoc-Build-Output-Exception-1.0
//
// remotekeytest.c -- host test of os/src/openssl/remotekey.c: a TLS client whose private key is only reachable through a signing function, against a server
// that demands a client certificate and verifies it with OpenSSL's own code. TLS 1.3 and 1.2, RSA-PSS and PKCS#1 v1.5, modulus lengths that are and are not
// a multiple of 8. The server's certificate is RSA too: its signature must still be verified by the default provider. Prints "[remotekeytest] PASS" or fails.
#include <stdio.h>
#include <string.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#include "../../openssl/remotekey.h"

extern int phorepoc_openssl_seed_init(void);
#define CHECK(c) do { if (!(c)) { printf("[remotekeytest] FAIL line %d: %s\n", __LINE__, #c); ERR_print_errors_fp(stdout); return 0; } } while (0)

struct store			// stands for the key store server
{
	EVP_PKEY *key;
	int blocks, digestinfos, refuse;
};

static int store_sign(void *arg, int kind, const unsigned char *in, size_t inlen, unsigned char *sig, size_t siglen)
{
	struct store *s = (struct store *)arg;
	size_t len = siglen;
	int ok;
	if (s->refuse)
		return 0;
	EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_pkey(NULL, s->key, NULL);
	ok = c && EVP_PKEY_sign_init(c) == 1
		&& EVP_PKEY_CTX_set_rsa_padding(c, kind == PH_REMOTEKEY_BLOCK ? RSA_NO_PADDING : RSA_PKCS1_PADDING) == 1
		&& EVP_PKEY_sign(c, sig, &len, in, inlen) == 1 && len == siglen;
	EVP_PKEY_CTX_free(c);
	kind == PH_REMOTEKEY_BLOCK ? ++s->blocks : ++s->digestinfos;
	return ok;
}

static X509 *make_cert(EVP_PKEY *key, const char *name)
{
	X509 *x = X509_new();
	X509_set_version(x, 2);
	ASN1_INTEGER_set(X509_get_serialNumber(x), 1);
	X509_gmtime_adj(X509_getm_notBefore(x), -3600);
	X509_gmtime_adj(X509_getm_notAfter(x), 3600);
	X509_set_pubkey(x, key);
	X509_NAME_add_entry_by_txt(X509_get_subject_name(x), "CN", MBSTRING_ASC, (const unsigned char *)name, -1, -1, 0);
	X509_set_issuer_name(x, X509_get_subject_name(x));
	return X509_sign(x, key, EVP_sha256()) ? x : NULL;
}

static int pump(BIO *from, BIO *to)
{
	char buf[4096];
	int n, all = 0;
	while ((n = BIO_read(from, buf, sizeof buf)) > 0)
		all += BIO_write(to, buf, n);
	return all;
}

// 1 = both ends finished, the server has verified the client's certificate and the client the server's
static int handshake(int version, const char *sigalgs, struct store *store, X509 *clientcert, EVP_PKEY *serverkey, X509 *servercert, int *done)
{
	SSL_CTX *cc = SSL_CTX_new(TLS_client_method()), *sc = SSL_CTX_new(TLS_server_method());
	EVP_PKEY *remote = ph_remotekey_new(X509_get0_pubkey(clientcert), store_sign, store);
	int i, c = 0, s = 0;
	*done = 0;
	CHECK(cc && sc && remote);
	CHECK(SSL_CTX_set_min_proto_version(sc, version) && SSL_CTX_set_max_proto_version(sc, version));
	CHECK(SSL_CTX_use_certificate(sc, servercert) == 1 && SSL_CTX_use_PrivateKey(sc, serverkey) == 1);
	CHECK(X509_STORE_add_cert(SSL_CTX_get_cert_store(sc), clientcert) && X509_STORE_add_cert(SSL_CTX_get_cert_store(cc), servercert));
	SSL_CTX_set_verify(sc, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
	SSL_CTX_set_verify(cc, SSL_VERIFY_PEER, NULL);
	CHECK(!sigalgs || SSL_CTX_set1_client_sigalgs_list(sc, sigalgs) == 1);
	SSL *cl = SSL_new(cc), *sv = SSL_new(sc);
	BIO *cr = BIO_new(BIO_s_mem()), *cw = BIO_new(BIO_s_mem()), *sr = BIO_new(BIO_s_mem()), *sw = BIO_new(BIO_s_mem());
	BIO_set_mem_eof_return(cr, -1);
	BIO_set_mem_eof_return(sr, -1);
	SSL_set_bio(cl, cr, cw);
	SSL_set_bio(sv, sr, sw);
	SSL_set_connect_state(cl);
	SSL_set_accept_state(sv);
	CHECK(SSL_use_cert_and_key(cl, clientcert, remote, NULL, 1) == 1);
	EVP_PKEY_free(remote);		// the connection holds its own reference
	for (i = 0; i < 12 && !(c == 1 && s == 1); i++)
	{
		c = SSL_do_handshake(cl);
		pump(cw, sr);
		s = SSL_do_handshake(sv);
		pump(sw, cr);
	}
	*done = c == 1 && s == 1 && SSL_get_verify_result(sv) == X509_V_OK && SSL_get_verify_result(cl) == X509_V_OK && SSL_get0_peer_certificate(sv) != NULL;
	SSL_free(cl);
	SSL_free(sv);
	SSL_CTX_free(cc);
	SSL_CTX_free(sc);
	return 1;
}

static int run(int bits)
{
	struct store store = { EVP_RSA_gen(bits), 0, 0, 0 };
	EVP_PKEY *serverkey = EVP_RSA_gen(2048);
	int done;
	CHECK(store.key && serverkey);
	X509 *cc = make_cert(store.key, "client"), *sc = make_cert(serverkey, "server");
	CHECK(cc && sc);
	CHECK(handshake(TLS1_3_VERSION, NULL, &store, cc, serverkey, sc, &done) && done);
	CHECK(store.blocks == 1 && store.digestinfos == 0);
	CHECK(handshake(TLS1_2_VERSION, "RSA-PSS+SHA384", &store, cc, serverkey, sc, &done) && done);
	CHECK(store.blocks == 2 && store.digestinfos == 0);
	static const char *const old[] = { "RSA+SHA256", "RSA+SHA384", "RSA+SHA512" };
	for (int i = 0; i < 3; i++)
	{
		CHECK(handshake(TLS1_2_VERSION, old[i], &store, cc, serverkey, sc, &done) && done);
		CHECK(store.blocks == 2 && store.digestinfos == i + 1);
	}
	// a store that refuses (the user cancelled): no connection, and no crash
	store.refuse = 1;
	CHECK(handshake(TLS1_3_VERSION, NULL, &store, cc, serverkey, sc, &done) && !done);
	ERR_clear_error();
	printf("[remotekeytest] RSA-%d: TLS 1.3 PSS, TLS 1.2 PSS and PKCS#1 v1.5, a refusal: right\n", bits);
	X509_free(cc);
	X509_free(sc);
	EVP_PKEY_free(store.key);
	EVP_PKEY_free(serverkey);
	return 1;
}

int main(void)
{
	if (!phorepoc_openssl_seed_init() || !run(2048) || !run(3072) || !run(2049) || !run(2050))
		return 1;
	printf("[remotekeytest] PASS\n");
	return 0;
}
