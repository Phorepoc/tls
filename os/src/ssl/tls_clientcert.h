// Copyright The Phorepoc Authors
// SPDX-License-Identifier: AGPL-3.0-only WITH LicenseRef-Phorepoc-Build-Output-Exception-1.0

// tls_clientcert.h -- a personal certificate for a server that asks for one: the user's certificates whose key is in the key store, the platform's
// question (which certificate, or none), and the signature by the key store server. The private key never enters this program.
#ifndef TLS_CLIENTCERT_H
#define TLS_CLIENTCERT_H

#include <e32base.h>
#include <f32file.h>
#include <mctkeystore.h>
#include <secdlg.h>
#include <securitydefs.h>
#include <unifiedcertstore.h>
#include <unifiedkeystore.h>

// Signatures by the key store server, one after the other; needs an active scheduler. The connection to the server stays open: the code of the key
// store is remembered for it alone, for half a minute
class CTlsKeySigner : public CActive
	{
public:
	static CTlsKeySigner* NewL();
	~CTlsKeySigner();
	// aInput and aSignature stay valid until aDone. aSignature gets exactly its maximum length, with leading zeros
	void Sign(const TCTTokenObjectHandle& aKey, const TDesC8& aInput, TDes8& aSignature, TRequestStatus& aDone);
private:
	CTlsKeySigner();
	void RunL();
	void DoCancel();
	TInt RunError(TInt aError);
	void Finish(TInt aResult);

	enum TState { EIdle, EStore, EOpen, ESign };
	TState iState;
	RFs iFs;
	CUnifiedKeyStore* iStore;
	TCTTokenObjectHandle iKey;
	TPtrC8 iInput;
	TDes8* iOut;
	MRSASigner* iSigner;
	CRSASignature* iSignature;
	TRequestStatus* iDone;
	};

// The same signer in a thread of its own, for a caller that once waits for a request and once cannot
class CTlsKeyThread : public CBase
	{
public:
	static CTlsKeyThread* NewL(const TCTTokenObjectHandle& aKey);
	~CTlsKeyThread();
	void Sign(const TDesC8& aInput, TDes8& aSignature, TRequestStatus& aDone);
	TInt SignAndWait(const TDesC8& aInput, TDes8& aSignature);
	// ends the thread; a signature that is still asked for completes with KErrCancel. The next one starts a thread again
	void Cancel();

	/// what both threads see: written by this one before an order, by the other one only at its start
	struct TShared
		{
		TCTTokenObjectHandle iKey;
		TPtrC8 iInput;
		TDes8* iSignature;
		TRequestStatus* iDone;
		TThreadId iClient;
		TRequestStatus* iOrder;
		TRequestStatus* iStop;
		};
private:
	CTlsKeyThread(const TCTTokenObjectHandle& aKey);
	TInt Start();
	void Stop();

	TShared iShared;
	RThread iThread;
	TBool iRunning;
	TRequestStatus* iDone;
	};

class MTlsClientCertOwner
	{
public:
	// does the server take this certificate (the issuers it named; a chain of the known authorities counts)?
	virtual TBool ClientCertFits(const TDesC8& aDer) = 0;
	// KErrNone: Cert() is the user's choice, and Sign() signs with its key. KErrNotFound: there is none that fits. Anything else: the user said no, or an error
	virtual void ClientCertDone(TInt aResult) = 0;
	};

// The choice
class CTlsClientCert : public CActive
	{
public:
	static CTlsClientCert* NewL(MTlsClientCertOwner& aOwner);
	~CTlsClientCert();
	void Start(const TDesC8& aServerCert);
	const TDesC8& Cert() const { return *iCert; }
	// the signature of the handshake with the chosen key, without the scheduler. The engine calls for it, with its own heap as the thread's: nothing
	// is allocated or freed here
	TInt Sign(const TDesC8& aInput, TDes8& aSignature);
private:
	CTlsClientCert(MTlsClientCertOwner& aOwner);
	void RunL();
	void DoCancel();
	TInt RunError(TInt aError);
	void NextCertL();
	void AskL();
	void ChosenL();

	/// a certificate that the server takes and whose key is here
	struct TCandidate
		{
		TInt iInfo;			// in iCerts
		HBufC8* iDer;
		};

	enum TState { EIdle, EKeyStore, EKeys, ECertStore, ECerts, ERetrieve, EAsk, EUnlock };
	MTlsClientCertOwner& iOwner;
	TState iState;
	RFs iFs;
	CUnifiedKeyStore* iKeyStore;
	CUnifiedCertStore* iCertStore;
	RMPointerArray<CCTKeyInfo> iKeys;
	RMPointerArray<CCTCertInfo> iCerts;
	CCertAttributeFilter* iFilter;
	TInt iAt;
	HBufC8* iDer;
	TPtr8 iDerPtr;
	RArray<TCandidate> iFit;
	RArray<TCTTokenObjectHandle> iChoice;
	MSecurityDialog* iDialog;
	TBool iSend;					// the dialog writes these two when it is answered
	TCTTokenObjectHandle iChosen;
	HBufC8* iServerCert;
	HBufC8* iCert;
	TCTTokenObjectHandle iKey;
	CTlsKeyThread* iSigner;
	HBufC8* iTrial;
	TPtr8 iTrialPtr;
	};

#endif
