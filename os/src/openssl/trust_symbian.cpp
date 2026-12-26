// Copyright The Phorepoc Authors
// SPDX-License-Identifier: AGPL-3.0-only WITH LicenseRef-Phorepoc-Build-Output-Exception-1.0

// trust_symbian.cpp -- trust_symbian.h: asks the platform's certificate store for the user's changes. The other side is
// core's os/toolchain/shims/fstoken_trust (trustchanges.h describes the request and the answer).
#include <e32std.h>
#include <e32property.h>
#include <e32debug.h>
#include <stdlib.h>
#include "trust_parse.h"

namespace
	{
	_LIT(KServer, "!FSTokenServer");
	_LIT(KServerImage, "fstokenserver");
	const TUid KServerUid = {0x101F72A6};		// (also the category of the property)
	const TUint KPropertyKey = 1;
	const TInt KTokenFileCertStore = 1;			// the version of the session: the token, the protocol
	const TInt KProtocol = 2;
	const TInt KGetTrustChanges = 200;
	const TInt KMaxAnswer = 4 * 1024 * 1024;	// (a damaged size)

	class RTrustSession : public RSessionBase
		{
	public:
		TInt Connect()
			{
			const TVersion version(KTokenFileCertStore, KProtocol, 0);
			TInt err = KErrNotFound;
			for (TInt i = 0; i < 2; ++i)
				{
				err = CreateSession(KServer, version, 1);
				if (err != KErrNotFound && err != KErrServerTerminated)
					break;
				if (i == 0)
					{
					const TInt started = Start();
					if (started != KErrNone && started != KErrAlreadyExists)
						return started;
					}
				}
			return err;
			}
		TInt Changes(TDes8& aBuffer) { return SendReceive(KGetTrustChanges, TIpcArgs(0, 0, 0, &aBuffer)); }
	private:
		static TInt Start()
			{
			RProcess server;
			TInt err = server.Create(KServerImage, KNullDesC, TUidType(KNullUid, KNullUid, KServerUid));
			if (err != KErrNone)
				return err;
			TRequestStatus status;
			server.Rendezvous(status);
			if (status != KRequestPending)
				server.Kill(0);
			else
				server.Resume();
			User::WaitForRequest(status);
			err = server.ExitType() == EExitPanic ? KErrGeneral : status.Int();
			server.Close();
			return err;
			}
		};

	TInt Property()
		{
		TInt value = 0;
		return RProperty::Get(KServerUid, KPropertyKey, value) == KErrNone ? value : 0;
		}

	// The store could not be opened once: this process does not try with every connection
	TInt gNoStore;
	}

extern "C" int phorepoc_trust_serial(void)
	{
	TInt value = Property();
	if (value != 0 || gNoStore)
		return value;
	RTrustSession session;
	const TInt err = session.Connect();			// (opening the store defines the property)
	if (err == KErrNone)
		session.Close();
	value = Property();
	if (value == 0)
		{
		gNoStore = 1;
		RDebug::Printf("PH: [ssl] no certificate store to ask (%d): the image's authorities count alone", err);
		}
	return value;
	}

extern "C" int phorepoc_trust_changes(unsigned char** aData, int* aLen, int* aSerial)
	{
	*aData = NULL;
	*aLen = 0;
	RTrustSession session;
	TInt err = session.Connect();
	if (err != KErrNone)
		return err;
	TInt size = 4096;
	for (TInt tries = 0; tries < 4; ++tries)
		{
		unsigned char* data = static_cast<unsigned char*>(malloc(size));
		if (!data)
			{
			err = KErrNoMemory;
			break;
			}
		TPtr8 ptr(data, size, size);			// (the server measures the length, not the maximum)
		err = session.Changes(ptr);
		if (err == KErrNone)
			{
			if (ph_trust_well_formed(data, ptr.Length()))
				{
				*aData = data;
				*aLen = ptr.Length();
				*aSerial = ph_trust_word(data + 4);
				break;
				}
			err = KErrCorrupt;
			}
		const TUint32 needed = err == KErrOverflow && ptr.Length() >= 4 ? ph_trust_word(data) : 0;
		free(data);
		if (needed <= static_cast<TUint32>(size) || needed > static_cast<TUint32>(KMaxAnswer))
			break;
		size = needed;
		}
	session.Close();
	return err;
	}
