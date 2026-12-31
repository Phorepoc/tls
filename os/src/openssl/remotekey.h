/* Copyright The Phorepoc Authors
 * SPDX-License-Identifier: AGPL-3.0-only WITH LicenseRef-Phorepoc-Build-Output-Exception-1.0 */

/* remotekey.h -- an RSA private key that this program never sees: OpenSSL gets an EVP_PKEY with the public half, and every signature is made by a function of
 * the caller (on Symbian: the key store server). */
#ifndef PHOREPOC_REMOTEKEY_H
#define PHOREPOC_REMOTEKEY_H

#include <stddef.h>
#include <openssl/evp.h>

#ifdef __cplusplus
extern "C" {
#endif

/* what the signer is given */
#define PH_REMOTEKEY_DIGESTINFO	1	/* a DigestInfo: the signer adds the PKCS#1 v1.5 padding, then the private operation */
#define PH_REMOTEKEY_BLOCK		2	/* a finished block of the modulus' length (RSA-PSS): the private operation alone */

/* sig has room for the modulus' length, and the signature has exactly that length. 1 = signed, 0 = not */
typedef int (*ph_remotekey_sign)(void *arg, int kind, const unsigned char *in, size_t inlen, unsigned char *sig, size_t siglen);

/* A key with the public half of `pub` (RSA) whose signatures come from `sign`. `arg` must stay valid as long as the key. NULL = refused.
 * Free it with EVP_PKEY_free. */
EVP_PKEY *ph_remotekey_new(const EVP_PKEY *pub, ph_remotekey_sign sign, void *arg);

#ifdef __cplusplus
}
#endif
#endif
