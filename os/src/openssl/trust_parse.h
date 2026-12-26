/* Copyright The Phorepoc Authors
 * SPDX-License-Identifier: AGPL-3.0-only WITH LicenseRef-Phorepoc-Build-Output-Exception-1.0
 *
 * trust_parse.h -- reads the certificate store's answer (trust_symbian.h). The code, not an interface: trust_symbian.cpp
 * includes it, and so does the host test (os/src/tests/hostlibssl), which has no Symbian. Little-endian:
 *     u32 version (1), u32 serial, u32 n, n * 20 bytes SHA-1 (switched off), u32 m, m * (u32 length, DER) (added)
 */
#include <string.h>
#include "trust_symbian.h"

#define PH_TRUST_VERSION 1u
#define PH_TRUST_HASH 20

static unsigned ph_trust_word(const unsigned char *at)
	{
	return at[0] | ((unsigned)at[1] << 8) | ((unsigned)at[2] << 16) | ((unsigned)at[3] << 24);
	}

/* the start of the list of added authorities, -1 = the answer does not hold together */
static int ph_trust_added_at(const unsigned char *data, int len)
	{
	unsigned off;
	if (!data || len < 16 || ph_trust_word(data) != PH_TRUST_VERSION)
		return -1;
	off = ph_trust_word(data + 8);
	if (off > (unsigned)(len - 16) / PH_TRUST_HASH)
		return -1;
	return 12 + (int)off * PH_TRUST_HASH;
	}

static int ph_trust_well_formed(const unsigned char *data, int len)
	{
	int at = ph_trust_added_at(data, len);
	unsigned n;
	if (at < 0)
		return 0;
	n = ph_trust_word(data + at);
	for (at += 4; n > 0; --n)
		{
		unsigned der;
		if (len - at < 4)
			return 0;
		der = ph_trust_word(data + at);
		at += 4;
		if (der == 0 || der > (unsigned)(len - at))
			return 0;
		at += (int)der;
		}
	return at == len;
	}

#ifdef __cplusplus
extern "C"
#endif
int phorepoc_trust_is_off(const unsigned char *data, int len, const unsigned char *sha1)
	{
	const int end = ph_trust_added_at(data, len);
	int at;
	for (at = 12; at < end; at += PH_TRUST_HASH)
		if (memcmp(data + at, sha1, PH_TRUST_HASH) == 0)
			return 1;
	return 0;
	}

#ifdef __cplusplus
extern "C"
#endif
const unsigned char *phorepoc_trust_next(const unsigned char *data, int len, int *pos, int *derlen)
	{
	int at = *pos;
	unsigned der;
	if (at == 0)
		{
		at = ph_trust_added_at(data, len);
		if (at < 0)
			return NULL;
		at += 4;
		}
	if (len - at < 4)
		return NULL;
	der = ph_trust_word(data + at);
	at += 4;
	if (der == 0 || der > (unsigned)(len - at))
		return NULL;
	*pos = at + (int)der;
	*derlen = (int)der;
	return data + at;
	}
