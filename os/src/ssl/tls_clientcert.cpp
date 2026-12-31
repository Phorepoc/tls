// Copyright The Phorepoc Authors
// SPDX-License-Identifier: AGPL-3.0-only WITH LicenseRef-Phorepoc-Build-Output-Exception-1.0

// tls_clientcert.cpp -- see tls_clientcert.h
#include "tls_clientcert.h"

#include <asymmetric.h>
#include <bigint.h>
#include <ccertattributefilter.h>
#include <cctcertinfo.h>
#include <e32debug.h>
#include <mctkeystore.h>

// ---- CTlsKeySigner

CTlsKeySigner::CTlsKeySigner() : CActive(EPriorityStandard), iInput(KNullDesC8)
	{
	CActiveScheduler::Add(this);
	}

CTlsKeySigner* CTlsKeySigner::NewL()
	{
	CTlsKeySigner* s = new (ELeave) CTlsKeySigner;
	CleanupStack::PushL(s);
	User::LeaveIfError(s->iFs.Connect());
	CleanupStack::Pop(s);
	return s;
	}

CTlsKeySigner::~CTlsKeySigner()
	{
	Cancel();
	delete iSignature;
	if (iSigner)
		iSigner->Release();
	delete iStore;
	iFs.Close();
	}

void CTlsKeySigner::Sign(const TCTTokenObjectHandle& aKey, const TDesC8& aInput, TDes8& aSignature, TRequestStatus& aDone)
	{
	aDone = KRequestPending;
	iDone = &aDone;
	iKey = aKey;
	iInput.Set(aInput);
	iOut = &aSignature;
	if (iStore)
		{
		iState = EOpen;
		iStore->Open(iKey, iSigner, iStatus);
		SetActive();
		return;
		}
	TRAPD(err, iStore = CUnifiedKeyStore::NewL(iFs));
	if (err != KErrNone)
		{
		Finish(err);
		return;
		}
	iState = EStore;
	iStore->Initialize(iStatus);
	SetActive();
	}

void CTlsKeySigner::RunL()
	{
	User::LeaveIfError(iStatus.Int());
	switch (iState)
		{
	case EStore:
		iState = EOpen;
		iStore->Open(iKey, iSigner, iStatus);
		SetActive();
		break;
	case EOpen:
		iState = ESign;
		iSigner->Sign(iInput, iSignature, iStatus);
		SetActive();
		break;
	case ESign:
		{
		HBufC8* const s = iSignature->S().BufferLC();
		const TInt pad = iOut->MaxLength() - s->Length();
		if (pad < 0)
			User::Leave(KErrOverflow);
		iOut->SetLength(0);
		iOut->AppendFill(0, pad);
		iOut->Append(*s);
		CleanupStack::PopAndDestroy(s);
		Finish(KErrNone);
		break;
		}
	default:
		User::Leave(KErrGeneral);
		}
	}

TInt CTlsKeySigner::RunError(TInt aError)
	{
	Finish(aError);
	return KErrNone;
	}

void CTlsKeySigner::DoCancel()
	{
	if (iState == EStore)
		iStore->CancelInitialize();
	else if (iState == EOpen)
		iStore->CancelOpen();
	else if (iState == ESign)
		iSigner->CancelSign();
	Finish(KErrCancel);
	}

void CTlsKeySigner::Finish(TInt aResult)
	{
	iState = EIdle;
	delete iSignature;
	iSignature = NULL;
	if (iSigner)
		iSigner->Release();
	iSigner = NULL;
	if (aResult != KErrNone)
		{
		delete iStore;			// (a store object is initialized once)
		iStore = NULL;
		}
	if (iDone)
		User::RequestComplete(iDone, aResult);
	}

// ---- CTlsKeyThread

namespace
	{
	// in the thread: waits for an order, has it signed, answers, waits for the next one
	class CKeyOrders : public CActive
		{
	public:
		CKeyOrders(CTlsKeyThread::TShared& aShared, CTlsKeySigner& aSigner) : CActive(EPriorityStandard), iShared(aShared), iSigner(aSigner)
			{
			CActiveScheduler::Add(this);
			}
		~CKeyOrders()
			{
			Cancel();
			iClient.Close();
			}
		void StartL()
			{
			User::LeaveIfError(iClient.Open(iShared.iClient));
			iShared.iOrder = &iStatus;
			Wait();
			}
	private:
		void Wait()
			{
			iStatus = KRequestPending;
			SetActive();
			}
		void RunL()
			{
			if (!iSigning)
				{
				iSigning = ETrue;
				iSigner.Sign(iShared.iKey, iShared.iInput, *iShared.iSignature, iStatus);
				SetActive();
				return;
				}
			const TInt result = iStatus.Int();
			TRequestStatus* done = iShared.iDone;		// (the next order may come as soon as this one is answered)
			iSigning = EFalse;
			Wait();
			iClient.RequestComplete(done, result);
			}
		void DoCancel()
			{
			if (iSigning)
				iSigner.Cancel();
			else if (iStatus == KRequestPending)
				{
				TRequestStatus* s = &iStatus;
				User::RequestComplete(s, KErrCancel);
				}
			}
		CTlsKeyThread::TShared& iShared;
		CTlsKeySigner& iSigner;
		RThread iClient;
		TBool iSigning;
		};

	// in the thread: its end
	class CKeyStop : public CActive
		{
	public:
		CKeyStop(CTlsKeyThread::TShared& aShared) : CActive(EPriorityHigh)
			{
			CActiveScheduler::Add(this);
			aShared.iStop = &iStatus;
			iStatus = KRequestPending;
			SetActive();
			}
		~CKeyStop() { Cancel(); }
	private:
		void RunL() { CActiveScheduler::Stop(); }
		void DoCancel()
			{
			if (iStatus == KRequestPending)
				{
				TRequestStatus* s = &iStatus;
				User::RequestComplete(s, KErrCancel);
				}
			}
		};

	void RunKeyThreadL(CTlsKeyThread::TShared& aShared)
		{
		CActiveScheduler* const as = new (ELeave) CActiveScheduler;
		CleanupStack::PushL(as);
		CActiveScheduler::Install(as);
		CTlsKeySigner* const signer = CTlsKeySigner::NewL();
		CleanupStack::PushL(signer);
		CKeyOrders* const orders = new (ELeave) CKeyOrders(aShared, *signer);
		CleanupStack::PushL(orders);
		orders->StartL();
		CKeyStop* const stop = new (ELeave) CKeyStop(aShared);
		CleanupStack::PushL(stop);
		RThread::Rendezvous(KErrNone);
		CActiveScheduler::Start();
		CleanupStack::PopAndDestroy(4, as);
		}

	TInt KeyThread(TAny* aShared)
		{
		CTrapCleanup* const cleanup = CTrapCleanup::New();
		if (!cleanup)
			return KErrNoMemory;
		TRAPD(err, RunKeyThreadL(*static_cast<CTlsKeyThread::TShared*>(aShared)));
		delete cleanup;
		return err;
		}
	}

CTlsKeyThread::CTlsKeyThread(const TCTTokenObjectHandle& aKey)
	{
	iShared.iKey = aKey;
	iShared.iClient = RThread().Id();
	}

CTlsKeyThread* CTlsKeyThread::NewL(const TCTTokenObjectHandle& aKey)
	{
	CTlsKeyThread* s = new (ELeave) CTlsKeyThread(aKey);
	CleanupStack::PushL(s);
	User::LeaveIfError(s->Start());
	CleanupStack::Pop(s);
	return s;
	}

// (takes nothing from the heap of this thread)
TInt CTlsKeyThread::Start()
	{
	const TInt err = iThread.Create(KNullDesC, KeyThread, 0x4000, 0x1000, 0x100000, &iShared);
	if (err != KErrNone)
		return err;
	TRequestStatus up;
	iThread.Rendezvous(up);
	iThread.Resume();
	User::WaitForRequest(up);
	if (up != KErrNone || iThread.ExitType() != EExitPending)
		{
		iThread.Close();
		return up != KErrNone ? up.Int() : KErrDied;
		}
	iRunning = ETrue;
	return KErrNone;
	}

CTlsKeyThread::~CTlsKeyThread()
	{
	Stop();
	}

void CTlsKeyThread::Stop()
	{
	if (!iRunning)
		return;
	iRunning = EFalse;
	TRequestStatus gone;
	iThread.Logon(gone);
	TRequestStatus* stop = iShared.iStop;
	iThread.RequestComplete(stop, KErrNone);
	User::WaitForRequest(gone);
	iThread.Close();
	}

void CTlsKeyThread::Cancel()
	{
	Stop();
	if (iDone && *iDone == KRequestPending)
		User::RequestComplete(iDone, KErrCancel);
	iDone = NULL;
	}

void CTlsKeyThread::Sign(const TDesC8& aInput, TDes8& aSignature, TRequestStatus& aDone)
	{
	aDone = KRequestPending;
	iDone = &aDone;
	if (!iRunning)
		{
		User::RequestComplete(iDone, KErrDied);
		return;
		}
	iShared.iInput.Set(aInput);
	iShared.iSignature = &aSignature;
	iShared.iDone = &aDone;
	TRequestStatus* order = iShared.iOrder;
	iThread.RequestComplete(order, KErrNone);
	}

TInt CTlsKeyThread::SignAndWait(const TDesC8& aInput, TDes8& aSignature)
	{
	const TInt err = iRunning ? KErrNone : Start();
	if (err != KErrNone)
		return err;
	TRequestStatus done, gone;
	iThread.Logon(gone);
	Sign(aInput, aSignature, done);
	User::WaitForRequest(done, gone);
	iDone = NULL;
	if (done == KRequestPending)
		{
		iRunning = EFalse;
		iThread.Close();
		return KErrDied;
		}
	iThread.LogonCancel(gone);
	User::WaitForRequest(gone);
	return done.Int();
	}

// ---- CTlsClientCert

CTlsClientCert::CTlsClientCert(MTlsClientCertOwner& aOwner)
	: CActive(EPriorityStandard), iOwner(aOwner), iDerPtr(NULL, 0), iTrialPtr(NULL, 0)
	{
	CActiveScheduler::Add(this);
	}

CTlsClientCert* CTlsClientCert::NewL(MTlsClientCertOwner& aOwner)
	{
	CTlsClientCert* s = new (ELeave) CTlsClientCert(aOwner);
	CleanupStack::PushL(s);
	User::LeaveIfError(s->iFs.Connect());
	CleanupStack::Pop(s);
	return s;
	}

CTlsClientCert::~CTlsClientCert()
	{
	Cancel();
	for (TInt i = 0; i < iFit.Count(); ++i)
		delete iFit[i].iDer;
	iFit.Close();
	iChoice.Close();
	iKeys.Close();
	iCerts.Close();
	delete iFilter;
	delete iSigner;
	if (iDialog)
		iDialog->Release();
	delete iCertStore;
	delete iKeyStore;
	delete iDer;
	delete iTrial;
	delete iServerCert;
	delete iCert;
	iFs.Close();
	}

void CTlsClientCert::Start(const TDesC8& aServerCert)
	{
	TRAPD(err,
		iServerCert = aServerCert.AllocL();
		iKeyStore = CUnifiedKeyStore::NewL(iFs));
	if (err != KErrNone)
		{
		iState = EIdle;
		TRequestStatus* s = &iStatus;
		iStatus = KRequestPending;
		SetActive();
		User::RequestComplete(s, err);
		return;
		}
	iState = EKeyStore;
	iKeyStore->Initialize(iStatus);
	SetActive();
	}

void CTlsClientCert::RunL()
	{
	const TInt result = iStatus.Int();
	switch (iState)
		{
	case EKeyStore:
		{
		User::LeaveIfError(result);
		TCTKeyAttributeFilter filter;
		filter.iUsage = EPKCS15UsageSign;
		filter.iKeyAlgorithm = CCTKeyInfo::ERSA;
		iState = EKeys;
		iKeyStore->List(iKeys, filter, iStatus);
		SetActive();
		break;
		}
	case EKeys:
		User::LeaveIfError(result);
		if (!iKeys.Count())
			User::Leave(KErrNotFound);			// the common case: nobody is asked anything
		iCertStore = CUnifiedCertStore::NewL(iFs, EFalse);
		iState = ECertStore;
		iCertStore->Initialize(iStatus);
		SetActive();
		break;
	case ECertStore:
		User::LeaveIfError(result);
		iFilter = CCertAttributeFilter::NewL();
		iFilter->SetOwnerType(EUserCertificate);
		iFilter->SetFormat(EX509Certificate);
		iState = ECerts;
		iCertStore->List(iCerts, *iFilter, iStatus);
		SetActive();
		break;
	case ECerts:
		User::LeaveIfError(result);
		iAt = -1;
		NextCertL();
		break;
	case ERetrieve:
		if (result == KErrNone && iOwner.ClientCertFits(iDerPtr))
			{
			TCandidate c;
			c.iInfo = iAt;
			c.iDer = iDer;
			iFit.AppendL(c);
			iDer = NULL;
			}
		NextCertL();
		break;
	case EAsk:
		User::LeaveIfError(result);				// KErrCancel: the user said no
		ChosenL();								// iSend says nothing: the S60 dialog answers a choice with KErrNone, never with KClientAuthenticationRequested
		break;
	case EUnlock:
		User::LeaveIfError(result);
		iState = EIdle;
		iOwner.ClientCertDone(KErrNone);
		break;
	default:
		User::Leave(result != KErrNone ? result : KErrGeneral);
		}
	}

TInt CTlsClientCert::RunError(TInt aError)
	{
	iState = EIdle;
	iOwner.ClientCertDone(aError);
	return KErrNone;
	}

void CTlsClientCert::DoCancel()
	{
	switch (iState)
		{
	case EKeyStore: iKeyStore->CancelInitialize(); break;
	case EKeys: iKeyStore->CancelList(); break;
	case ECertStore: iCertStore->CancelInitialize(); break;
	case ECerts: iCertStore->CancelList(); break;
	case ERetrieve: iCertStore->CancelRetrieve(); break;
	case EAsk: iDialog->Cancel(); break;
	case EUnlock: iSigner->Cancel(); break;
	default: break;
		}
	iState = EIdle;
	}

// the next certificate whose key is here; after the last one the question
void CTlsClientCert::NextCertL()
	{
	for (++iAt; iAt < iCerts.Count(); ++iAt)
		{
		const CCTCertInfo& c = *iCerts[iAt];
		TInt k = iKeys.Count() - 1;
		while (k >= 0 && !(iKeys[k]->ID() == c.SubjectKeyId()))
			--k;
		if (k < 0)
			continue;
		delete iDer;
		iDer = NULL;
		iDer = HBufC8::NewL(c.Size());
		iDerPtr.Set(iDer->Des());
		iState = ERetrieve;
		iCertStore->Retrieve(c, iDerPtr, iStatus);
		SetActive();
		return;
		}
	if (!iFit.Count())
		User::Leave(KErrNotFound);
	AskL();
	}

void CTlsClientCert::AskL()
	{
	for (TInt i = 0; i < iFit.Count(); ++i)
		iChoice.AppendL(iCerts[iFit[i].iInfo]->Handle());
	iDialog = SecurityDialogFactory::CreateL();
	iState = EAsk;
	iStatus = KRequestPending;
	iSend = ETrue;
	iDialog->EstablishSecureConnection(*iServerCert, iChoice, MSecurityDialog::ETLS, iSend, iChosen, iStatus);
	SetActive();
	}

// One signature that nobody uses: the key store asks for its code now, while this program can still answer events, and remembers it for the real one
void CTlsClientCert::ChosenL()
	{
	for (TInt i = 0; i < iFit.Count(); ++i)
		{
		const CCTCertInfo& c = *iCerts[iFit[i].iInfo];
		if (!(c.Handle() == iChosen))
			continue;
		for (TInt k = 0; k < iKeys.Count(); ++k)
			if (iKeys[k]->ID() == c.SubjectKeyId())
				{
				delete iCert;
				iCert = iFit[i].iDer;
				iFit[i].iDer = NULL;
				iKey = iKeys[k]->Handle();
				iTrial = HBufC8::NewL((iKeys[k]->Size() + 7) / 8);
				iTrialPtr.Set(iTrial->Des());
				iSigner = CTlsKeyThread::NewL(iKey);
				iState = EUnlock;
				_LIT8(KTrial, "phorepoc");
				iSigner->Sign(KTrial(), iTrialPtr, iStatus);
				SetActive();
				return;
				}
		}
	User::Leave(KErrNotFound);
	}

// A handshake needs one signature: the thread ends with it
TInt CTlsClientCert::Sign(const TDesC8& aInput, TDes8& aSignature)
	{
	if (!iSigner)
		return KErrNotReady;
	const TInt result = iSigner->SignAndWait(aInput, aSignature);
	iSigner->Cancel();
	return result;
	}
