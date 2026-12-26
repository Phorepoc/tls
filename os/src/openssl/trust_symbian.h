/* Copyright The Phorepoc Authors
 * SPDX-License-Identifier: AGPL-3.0-only WITH LicenseRef-Phorepoc-Build-Output-Exception-1.0
 *
 * trust_symbian.h -- the user's changes to the image's certificate authorities (Control Panel > Certificates).
 *
 * TLS trusts the authorities of \resource\ssl\ca-bundle.crt, minus those the user switched off for "Internet", plus those
 * the user added. The platform's certificate store (fstokenserver) knows the difference; without that server (an older
 * phone, a small image) the bundle counts alone. No OpenSSL in this interface: ssl.dll, libssl.dll and a browser engine
 * with its own copy of the library use the same file.
 */
#ifndef PHOREPOC_TRUST_SYMBIAN_H
#define PHOREPOC_TRUST_SYMBIAN_H

#ifdef __cplusplus
extern "C" {
#endif

/* A number that is another one after each change of the user. 0: there is no store to ask. Odd: there are changes.
 * Cheap (one kernel call), except for the first call after the start of the system: that one starts the server. */
int phorepoc_trust_serial(void);

/* The changes, malloc'd (the caller frees them): *data and *len as the server answered, *serial the number they belong to.
 * 0, or a negative Symbian error: then the user's choice is unknown and the caller must not go on with the bundle alone. */
int phorepoc_trust_changes(unsigned char **data, int *len, int *serial);

/* Is the authority with this SHA-1 (of the whole certificate) switched off? */
int phorepoc_trust_is_off(const unsigned char *data, int len, const unsigned char *sha1);

/* The added authorities, one per call: *pos starts at 0. Returns the DER certificate and its *derlen, NULL = no more. */
const unsigned char *phorepoc_trust_next(const unsigned char *data, int len, int *pos, int *derlen);

#ifdef __cplusplus
}
#endif

#endif
