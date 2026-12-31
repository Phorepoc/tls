// Copyright The Phorepoc Authors
// SPDX-License-Identifier: AGPL-3.0-only WITH LicenseRef-Phorepoc-Build-Output-Exception-1.0

// crpkcs12_openssl.cpp -- crpkcs12.dll: certificate bundles (PKCS #12, .p12 / .pfx) for the certificate installer
// (CertSaver), which loads this library by name and calls its one export (mpkcs12.h, PKCS12Factory::CreateL).
//
// OpenSSL reads the file: PBES2 with AES and a SHA-2 MAC, as today's programs write it, and the older 3DES form. The RC2
// ciphers that programs used for the certificates until about 2021 are not in this OpenSSL; a file that needs them goes to
// the platform's own parser, crpkcs12_2010.dll, when the image has it.
#include <e32std.h>
#include <e32base.h>
#include <mpkcs12.h>
#include <securityerr.h>
#include <utf.h>
#include <x509cert.h>

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/pkcs12.h>
#include <openssl/x509.h>

_LIT(KOldParser, "crpkcs12_2010.dll");
typedef MPKCS12* (*TCreatePkcs12)();

NONSHARABLE_CLASS(CPkcs12) : public CBase, public MPKCS12
	{
public:
	static CPkcs12* NewL();
	// MPKCS12
	void ParseL(const TDesC8& aPKCS12, const TDesC16& aPassword);
	const CArrayPtr<CX509Certificate>& CACertificates() const;
	const CArrayPtr<CX509Certificate>& UserCertificates() const;
	const CArrayPtr<HBufC8>& PrivateKeys() const;
	TUint SafeBagsCount() const;
	TUint IterCount() const;
	void Release();
	TBool IsPKCS12Data(const TDesC8& aBinaryData);
private:
	~CPkcs12();
	void ConstructL();
	void Reset();
	TInt Parse(const TDesC8& aData, const char* aPassword);
	TInt ReadSafes(PKCS12* aFile, const char* aPassword);
	TInt ReadBags(const STACK_OF(PKCS12_SAFEBAG)* aBags, const char* aPassword, TInt aDepth);
	TInt AddKey(const PKCS8_PRIV_KEY_INFO* aKey);
	TInt SortCertificates();
	TBool IsOfAKey(X509* aCert) const;
	void AddCertificateL(X509* aCert, TBool aUser);
	void ParseOldL(const TDesC8& aPKCS12, const TDesC16& aPassword);
private:
	CArrayPtrFlat<CX509Certificate>* iCa;
	CArrayPtrFlat<CX509Certificate>* iUser;
	CArrayPtrFlat<HBufC8>* iKeys;			// PrivateKeyInfo (PKCS #8), DER
	STACK_OF(X509)* iCerts;					// while a file is read
	TUint iBags;
	TUint iIterations;
	RLibrary iOldLib;
	MPKCS12* iOld;							// the platform's parser, when it read the file
	};

CPkcs12* CPkcs12::NewL()
	{
	CPkcs12* self = new (ELeave) CPkcs12;
	TRAPD(err, self->ConstructL());
	if (err != KErrNone)
		{
		self->Release();
		User::Leave(err);
		}
	return self;
	}

void CPkcs12::ConstructL()
	{
	iCa = new (ELeave) CArrayPtrFlat<CX509Certificate>(2);
	iUser = new (ELeave) CArrayPtrFlat<CX509Certificate>(1);
	iKeys = new (ELeave) CArrayPtrFlat<HBufC8>(1);
	}

CPkcs12::~CPkcs12()
	{
	Reset();
	delete iCa;
	delete iUser;
	delete iKeys;
	}

void CPkcs12::Release()
	{
	delete this;
	}

void CPkcs12::Reset()
	{
	if (iCa)
		iCa->ResetAndDestroy();
	if (iUser)
		iUser->ResetAndDestroy();
	if (iKeys)
		{
		for (TInt i = 0; i < iKeys->Count(); i++)
			{
			TPtr8 key((*iKeys)[i]->Des());
			key.FillZ();
			}
		iKeys->ResetAndDestroy();
		}
	sk_X509_pop_free(iCerts, X509_free);
	iCerts = NULL;
	iBags = iIterations = 0;
	if (iOld)
		iOld->Release();
	iOld = NULL;
	iOldLib.Close();
	}

const CArrayPtr<CX509Certificate>& CPkcs12::CACertificates() const
	{
	return iOld ? iOld->CACertificates() : *iCa;
	}

const CArrayPtr<CX509Certificate>& CPkcs12::UserCertificates() const
	{
	return iOld ? iOld->UserCertificates() : *iUser;
	}

const CArrayPtr<HBufC8>& CPkcs12::PrivateKeys() const
	{
	return iOld ? iOld->PrivateKeys() : *iKeys;
	}

TUint CPkcs12::SafeBagsCount() const
	{
	return iOld ? iOld->SafeBagsCount() : iBags;
	}

TUint CPkcs12::IterCount() const
	{
	return iOld ? iOld->IterCount() : iIterations;
	}

// One DER / BER header (tag and length) at aPos: moves aPos behind it. The length itself does not matter here
static TBool Header(const TDesC8& aData, TInt& aPos, TUint aTag)
	{
	if (aPos + 2 > aData.Length() || aData[aPos] != aTag)
		return EFalse;
	const TUint len = aData[aPos + 1];
	aPos += 2 + (len > 0x80 ? (len & 0x7F) : 0);
	return aPos <= aData.Length();
	}

// The recogniser of the file types has only the first bytes of a file, so this looks at those:
// SEQUENCE { INTEGER 3, SEQUENCE { OBJECT IDENTIFIER pkcs7-data or pkcs7-signedData ...
TBool CPkcs12::IsPKCS12Data(const TDesC8& aBinaryData)
	{
	_LIT8(KVersion3, "\x02\x01\x03");
	_LIT8(KPkcs7, "\x06\x09\x2A\x86\x48\x86\xF7\x0D\x01\x07");
	TInt pos = 0;
	if (!Header(aBinaryData, pos, 0x30) || aBinaryData.Mid(pos).Left(KVersion3().Length()) != KVersion3)
		return EFalse;
	pos += KVersion3().Length();
	if (!Header(aBinaryData, pos, 0x30) || aBinaryData.Mid(pos).Left(KPkcs7().Length()) != KPkcs7)
		return EFalse;
	pos += KPkcs7().Length();
	return pos < aBinaryData.Length() && (aBinaryData[pos] == 1 || aBinaryData[pos] == 2);
	}

// Leaves with KErrBadPassphrase (the caller asks again), KErrNotSupported or KErrCorrupt
void CPkcs12::ParseL(const TDesC8& aPKCS12, const TDesC16& aPassword)
	{
	Reset();
	HBufC8* pass = CnvUtfConverter::ConvertFromUnicodeToUtf8L(aPassword);
	CleanupStack::PushL(pass);
	HBufC8* passz = HBufC8::NewLC(pass->Length() + 1);
	passz->Des().Copy(*pass);
	passz->Des().ZeroTerminate();
	TInt r = Parse(aPKCS12, (const char*)passz->Ptr());
	if (r == KErrBadPassphrase && !pass->Length())
		r = Parse(aPKCS12, NULL);				// "no password" has two forms in this format: an empty one and none
	passz->Des().FillZ();
	pass->Des().FillZ();
	CleanupStack::PopAndDestroy(2, pass);
	ERR_clear_error();
	for (TInt i = 0; r == KErrNone && i < sk_X509_num(iCerts); i++)
		{
		X509* cert = sk_X509_value(iCerts, i);
		TRAP(r, AddCertificateL(cert, IsOfAKey(cert)));
		}
	sk_X509_pop_free(iCerts, X509_free);
	iCerts = NULL;
	if (r == KErrNotSupported)
		{
		Reset();
		ParseOldL(aPKCS12, aPassword);
		return;
		}
	if (r != KErrNone)
		{
		Reset();
		User::Leave(r);
		}
	}

void CPkcs12::ParseOldL(const TDesC8& aPKCS12, const TDesC16& aPassword)
	{
	if (iOldLib.Load(KOldParser) != KErrNone)
		User::Leave(KErrNotSupported);
	TCreatePkcs12 create = (TCreatePkcs12)iOldLib.Lookup(1);
	if (!create)
		User::Leave(KErrNotSupported);
	iOld = create();
	TRAPD(err, iOld->ParseL(aPKCS12, aPassword));
	if (err != KErrNone)
		{
		Reset();
		User::Leave(err);
		}
	}

// The error of the OpenSSL call that just failed: a missing algorithm, no memory, or aElse
static TInt OpensslError(TInt aElse)
	{
	TInt r = aElse;
	while (unsigned long e = ERR_get_error())
		{
		const int reason = ERR_GET_REASON(e);
		if (reason == ERR_R_MALLOC_FAILURE)
			return KErrNoMemory;
		if (reason == ERR_R_UNSUPPORTED || reason == ERR_R_FETCH_FAILED
			|| (ERR_GET_LIB(e) == ERR_LIB_EVP && (reason == EVP_R_UNSUPPORTED_ALGORITHM || reason == EVP_R_UNKNOWN_PBE_ALGORITHM
				|| reason == EVP_R_UNSUPPORTED_CIPHER || reason == EVP_R_UNSUPPORTED_PRF || reason == EVP_R_UNKNOWN_CIPHER))
			|| (ERR_GET_LIB(e) == ERR_LIB_PKCS12 && (reason == PKCS12_R_UNKNOWN_DIGEST_ALGORITHM
				|| reason == PKCS12_R_UNSUPPORTED_PKCS12_MODE)))
			r = KErrNotSupported;
		}
	return r;
	}

TInt CPkcs12::Parse(const TDesC8& aData, const char* aPassword)
	{
	ERR_clear_error();
	const unsigned char* p = aData.Ptr();
	PKCS12* file = d2i_PKCS12(NULL, &p, aData.Length());
	if (!file)
		return OpensslError(KErrCorrupt);
	TInt r = KErrNone;
	if (PKCS12_mac_present(file))
		{
		const ASN1_INTEGER* iter = NULL;
		PKCS12_get0_mac(NULL, NULL, NULL, &iter, file);
		iIterations = iter ? (TUint)ASN1_INTEGER_get(iter) : 1;
		if (!PKCS12_verify_mac(file, aPassword, -1))
			r = OpensslError(KErrBadPassphrase);
		}
	if (r == KErrNone)
		r = ReadSafes(file, aPassword);
	PKCS12_free(file);
	return r;
	}

TInt CPkcs12::ReadSafes(PKCS12* aFile, const char* aPassword)
	{
	sk_X509_pop_free(iCerts, X509_free);
	iCerts = sk_X509_new_null();
	if (!iCerts)
		return KErrNoMemory;
	STACK_OF(PKCS7)* safes = PKCS12_unpack_authsafes(aFile);
	if (!safes)
		return OpensslError(KErrCorrupt);
	TInt r = KErrNone;
	for (TInt i = 0; r == KErrNone && i < sk_PKCS7_num(safes); i++)
		{
		PKCS7* safe = sk_PKCS7_value(safes, i);
		STACK_OF(PKCS12_SAFEBAG)* bags = NULL;
		switch (OBJ_obj2nid(safe->type))
			{
		case NID_pkcs7_data:
			bags = PKCS12_unpack_p7data(safe);
			break;
		case NID_pkcs7_encrypted:
			bags = PKCS12_unpack_p7encdata(safe, aPassword, -1);
			break;
		default:								// encrypted for a public key: no password opens it
			r = KErrNotSupported;
			continue;
			}
		// without a MAC the first decryption that fails is the only sign of a wrong password
		r = bags ? ReadBags(bags, aPassword, 0) : OpensslError(PKCS12_mac_present(aFile) ? KErrCorrupt : KErrBadPassphrase);
		sk_PKCS12_SAFEBAG_pop_free(bags, PKCS12_SAFEBAG_free);
		}
	sk_PKCS7_pop_free(safes, PKCS7_free);
	return r;
	}

TInt CPkcs12::ReadBags(const STACK_OF(PKCS12_SAFEBAG)* aBags, const char* aPassword, TInt aDepth)
	{
	TInt r = KErrNone;
	for (TInt i = 0; r == KErrNone && i < sk_PKCS12_SAFEBAG_num(aBags); i++)
		{
		const PKCS12_SAFEBAG* bag = sk_PKCS12_SAFEBAG_value(aBags, i);
		iBags++;
		switch (PKCS12_SAFEBAG_get_nid(bag))
			{
		case NID_keyBag:
			r = AddKey(PKCS12_SAFEBAG_get0_p8inf(bag));
			break;
		case NID_pkcs8ShroudedKeyBag:
			{
			PKCS8_PRIV_KEY_INFO* key = PKCS12_decrypt_skey(bag, aPassword, -1);
			r = key ? AddKey(key) : OpensslError(KErrCorrupt);
			PKCS8_PRIV_KEY_INFO_free(key);
			break;
			}
		case NID_certBag:
			{
			if (PKCS12_SAFEBAG_get_bag_nid(bag) != NID_x509Certificate)
				break;
			X509* cert = PKCS12_SAFEBAG_get1_cert(bag);
			if (!cert)
				r = OpensslError(KErrCorrupt);
			else if (!sk_X509_push(iCerts, cert))
				{
				X509_free(cert);
				r = KErrNoMemory;
				}
			break;
			}
		case NID_safeContentsBag:
			r = aDepth < 8 ? ReadBags(PKCS12_SAFEBAG_get0_safes(bag), aPassword, aDepth + 1) : KErrCorrupt;
			break;
		default:								// revocation lists and secrets: nothing the certificate store takes
			break;
			}
		}
	return r;
	}

TInt CPkcs12::AddKey(const PKCS8_PRIV_KEY_INFO* aKey)
	{
	const int len = aKey ? i2d_PKCS8_PRIV_KEY_INFO(aKey, NULL) : 0;
	if (len <= 0)
		return OpensslError(KErrCorrupt);
	HBufC8* der = HBufC8::New(len);
	if (!der)
		return KErrNoMemory;
	TPtr8 to(der->Des());
	unsigned char* p = (unsigned char*)to.Ptr();
	to.SetLength(i2d_PKCS8_PRIV_KEY_INFO(aKey, &p));
	TRAPD(err, iKeys->AppendL(der));
	if (err != KErrNone)
		{
		to.FillZ();
		delete der;
		}
	return err;
	}

// The user's own certificate is the one whose public key belongs to a private key of the file; the others are its issuers
TBool CPkcs12::IsOfAKey(X509* aCert) const
	{
	TBool found = EFalse;
	for (TInt i = 0; !found && i < iKeys->Count(); i++)
		{
		const unsigned char* p = (*iKeys)[i]->Ptr();
		PKCS8_PRIV_KEY_INFO* info = d2i_PKCS8_PRIV_KEY_INFO(NULL, &p, (*iKeys)[i]->Length());
		EVP_PKEY* key = info ? EVP_PKCS82PKEY(info) : NULL;
		found = key && X509_check_private_key(aCert, key) == 1;
		EVP_PKEY_free(key);
		PKCS8_PRIV_KEY_INFO_free(info);
		}
	ERR_clear_error();
	return found;
	}

void CPkcs12::AddCertificateL(X509* aCert, TBool aUser)
	{
	const int len = i2d_X509(aCert, NULL);
	if (len <= 0)
		User::Leave(KErrCorrupt);
	HBufC8* der = HBufC8::NewLC(len);
	TPtr8 to(der->Des());
	unsigned char* p = (unsigned char*)to.Ptr();
	to.SetLength(i2d_X509(aCert, &p));
	CX509Certificate* cert = CX509Certificate::NewLC(*der);
	(aUser ? iUser : iCa)->AppendL(cert);
	CleanupStack::Pop(cert);
	CleanupStack::PopAndDestroy(der);
	}

EXPORT_C MPKCS12* PKCS12Factory::CreateL()
	{
	return CPkcs12::NewL();
	}
