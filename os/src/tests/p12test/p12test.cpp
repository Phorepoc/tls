// Copyright The Phorepoc Authors
// SPDX-License-Identifier: AGPL-3.0-only WITH LicenseRef-Phorepoc-Build-Output-Exception-1.0

// p12test.cpp -- crpkcs12.dll over the bundles of gen.sh: "p12test DIRECTORY" (default C:\p12). Each file name says what the
// file holds, "NAME-pPASSWORD-uUSER-cCA-kKEYS.p12", or "NAME-eERROR.p12" for a file that must be refused with that error.
#include <e32std.h>
#include <e32base.h>
#include <e32debug.h>
#include <f32file.h>
#include <mpkcs12.h>
#include <x509cert.h>
#include <stdio.h>

typedef MPKCS12* (*TCreate)();

static TInt Number(const TDesC& aName, TChar aKey)
	{
	for (TInt i = 0; i + 2 < aName.Length(); i++)
		{
		if (aName[i] != '-' || TChar(aName[i + 1]) != aKey)
			continue;
		TInt v = 0;
		TLex lex(aName.Mid(i + 2));
		return lex.Val(v) == KErrNone ? v : KMinTInt;
		}
	return KMinTInt;
	}

static void Password(const TDesC& aName, TDes& aPassword)
	{
	aPassword.Zero();
	const TInt at = aName.Find(_L("-p"));
	for (TInt i = at + 2; at >= 0 && i < aName.Length() && aName[i] != '-' && aName[i] != '.'; i++)
		aPassword.Append(aName[i]);
	// what a file name does not take: a password beyond ASCII
	if (aPassword == _L("umlaut"))
		aPassword = _L("p\x00e4ss\x20ac");
	}

static TInt TestL(TCreate aCreate, const TDesC8& aData, const TDesC& aName)
	{
	TBuf<40> password;
	Password(aName, password);
	MPKCS12* p12 = aCreate();
	const TBool known = p12->IsPKCS12Data(aData) && p12->IsPKCS12Data(aData.Left(KPKCS12DataMinLength));
	TUint t = User::NTickCount();
	TRAPD(err, p12->ParseL(aData, password));
	t = User::NTickCount() - t;
	TInt user = 0, ca = 0, keys = 0;
	if (err == KErrNone)
		{
		user = p12->UserCertificates().Count();
		ca = p12->CACertificates().Count();
		keys = p12->PrivateKeys().Count();
		}
	const TInt want = Number(aName, 'e') == KMinTInt ? KErrNone : -Number(aName, 'e');
	TBool ok = err == want;
	if (ok && err == KErrNone)
		ok = known && user == Number(aName, 'u') && ca == Number(aName, 'c') && keys == Number(aName, 'k');
	TBuf<200> line;
	TPtrC verdict(ok ? _S("ok   ") : _S("WRONG"));
	line.Format(_L("[p12test] %S: %S error %d, known %d, user %d, ca %d, keys %d, %d rounds, %u ms"),
		&verdict, &aName, err, known, user, ca, keys,
		err == KErrNone ? p12->IterCount() : 0, t);
	RDebug::Print(_L("%S"), &line);
	TBuf8<200> narrow;
	narrow.Copy(line);
	printf("%.*s\n", narrow.Length(), (const char*)narrow.Ptr());
	p12->Release();
	return ok ? 0 : 1;
	}

static void RunL(const TDesC& aDir)
	{
	RLibrary lib;
	User::LeaveIfError(lib.Load(_L("crpkcs12.dll")));
	CleanupClosePushL(lib);
	TCreate create = (TCreate)lib.Lookup(1);
	RFs fs;
	User::LeaveIfError(fs.Connect());
	CleanupClosePushL(fs);
	TFileName spec(aDir);
	spec.Append(_L("\\*.p12"));
	CDir* dir = NULL;
	User::LeaveIfError(fs.GetDir(spec, KEntryAttNormal, ESortByName, dir));
	CleanupStack::PushL(dir);
	TInt wrong = 0;
	for (TInt i = 0; i < dir->Count(); i++)
		{
		const TEntry& e = (*dir)[i];
		TFileName path(aDir);
		path.Append('\\');
		path.Append(e.iName);
		RFile f;
		User::LeaveIfError(f.Open(fs, path, EFileRead | EFileShareReadersOnly));
		CleanupClosePushL(f);
		HBufC8* data = HBufC8::NewLC(e.iSize);
		TPtr8 to(data->Des());
		User::LeaveIfError(f.Read(to));
		wrong += TestL(create, *data, e.iName);
		CleanupStack::PopAndDestroy(2, &f);
		}
	RDebug::Print(_L("[p12test] %d files, %d wrong"), dir->Count(), wrong);
	printf("%d files, %d wrong\n", dir->Count(), wrong);
	CleanupStack::PopAndDestroy(3, &lib);
	}

int main(int argc, char** argv)
	{
	CTrapCleanup* cleanup = CTrapCleanup::New();
	TFileName dir(_L("C:\\p12"));
	if (argc > 1)
		dir.Copy(TPtrC8((const TUint8*)argv[1]));
	TRAPD(err, RunL(dir));
	if (err != KErrNone)
		{
		RDebug::Print(_L("[p12test] stopped: %d"), err);
		printf("stopped: %d\n", err);
		}
	delete cleanup;
	return err;
	}
