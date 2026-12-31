# Copyright The Phorepoc Authors
# SPDX-License-Identifier: AGPL-3.0-only

r"""components_tls -- the tls layer's components (merged into core's registry when this repository is built:
PHOREPOC_ADAPTATIONS=<board adaptations>:<tls>, see the pdk's tools/emitter/paths.py).

The images of the boards have one TLS engine, OpenSSL 3.5: static libssl.a + libcrypto.a from recipes/fetch_openssl.sh and
recipes/build_openssl.sh. mbedTLS 3.6 is in the package for older phones alone (ssl_legacy). It is not in the tree:
recipes/fetch_mbedtls.sh unpacks the pinned release to $PHOREPOC_BUILD/tls/mbedtls-src (its include dir goes in through
`flags`, its library/*.c are compiled into the DLL through `extra`, as ".tls/..." = BUILD-relative).
recipes/fetch_cacert.sh fetches the CA bundle the ROM stages as \resource\ssl\ca-bundle.crt. OS paths are relative to the
merged OS tree."""
import glob
import os

from paths import BUILD, OS_ROOT

MBEDTLS_SRC = os.path.join(BUILD, "tls/mbedtls-src")
MBEDTLS_INC = ["-I", os.path.join(MBEDTLS_SRC, "include"), "-iquote", os.path.join(MBEDTLS_SRC, "library")]
MBEDTLS_CFG = "MBEDTLS_CONFIG_FILE=<phorepoc_mbedtls_config.h>"   # (angle brackets: a quoted -D does not survive the shell)
CA_BUNDLE = "resource\\ssl\\ca-bundle.crt=thirdparty/x86/res/ca-bundle.crt"
SSL_INI = "resource\\ssl\\ssl.ini=data/ssl.ini"
SSL_DEF = "oss.FCL.sf.os.networkingsrv/networksecurity/tls/eabi/sslU.def"
LIBSSL_DEF = "oss.FCL.sf.os.ossrv/ssl/libssl/eabi/libsslu.def"

# The OpenSSL 3 headers precede Open C's own <openssl/...> (the 0.9.8 API) through `incs_first`:
# one dir for the 32-bit architectures (x32 and ARM are both 32-bit little-endian: the generated headers are the same);
# a 64-bit architecture has its own (its generated configuration differs), so a 32- and a 64-bit build share a tree
OPENSSL_INC = os.path.join(BUILD, "thirdparty/include/openssl3" + ("-" + os.environ["PHOREPOC_ARCH"]
                           if os.environ.get("PHOREPOC_ARCH") in ("arm64", "x64") else ""))
OPENSSL_MMP = os.path.join(OS_ROOT, "src/ssl/ssl_openssl.mmp")
# libssl.dll's engine sees OpenSSL 3 under its renamed names (recipes/rename_openssl.sh writes the header)
PH3_RENAME = os.path.join(OPENSSL_INC, "ph3_rename.h")


# the x86-family archive directory: x86 (x32) or the 64-bit architecture (recipes/build_openssl.sh --lp64)
_X86 = {"arm64": "arm64", "x64": "x64"}.get(os.environ.get("PHOREPOC_ARCH", ""), "x86")


def _archives(suffix=""):
    """The OpenSSL archives a DLL links: the ARM ones of an ARM build, the x86-family (or 64-bit) ones else. A 64-bit DLL
    exports every global name it has: `ldflags` (read by that link only) keeps the archives' names inside and drops the
    code nothing uses, as the 32-bit links do by themselves (3.4 MB for 4.0)."""
    names = ("libssl" + suffix + ".a", "libcrypto" + suffix + ".a")
    return dict(ldflags=["-Wl,--exclude-libs," + ":".join(names), "-Wl,--gc-sections"],
                arm_archives=["thirdparty/arm/lib/" + n for n in names],
                x32_archives=[f"thirdparty/{_X86}/lib/" + n for n in names])


def _mbedtls_sources():
    """The library sources ssl_legacy compiles into the DLL (empty until fetch_mbedtls.sh has run)."""
    return sorted(".tls/mbedtls-src/library/" + os.path.basename(p) for p in glob.glob(os.path.join(MBEDTLS_SRC, "library/*.c")))


COMPONENTS = {
    # SSL.DLL for Phorepoc on ARM, in place of the 2010 networksecurity/tls SSL.MMP (core's `ssl` entry). The bulk build of
    # an x32 board compiles it too: it links the x32 archives there
    "ssl_ph": dict(mmp=OPENSSL_MMP, rom="ssl.dll",
                   cdriver=True, allow_wsd=True,
                   **{"def": SSL_DEF},
                   incs_first=[OPENSSL_INC], arm_incs_first=True,
                   defs=["__SOFTFP="],
                   rom_data=[CA_BUNDLE, SSL_INI],
                   **_archives()),
    # the drop-in with mbedTLS compiled in (about 265 KB against 2 MB) as a RAM-loaded image for a stock
    # Symbian OS 9.x phone (Belle): the stock loader's image format and exception model (device=True). It is the released package (tls-legacy-arm.sis, recipes/sis.sh): package_only
    # (never part of `build --all`: its image is also called ssl.dll, like ssl_ph's), with the CA bundle beside it. No
    # PHOREPOC_SSL_FILELOG: that appends a line per connection (host names) to C:\data\ssl_trace.txt without bound, fine on
    # a test phone and wrong in a release; add it to `defs` for a debugging build.
    "ssl_legacy": dict(mmp=os.path.join(OS_ROOT, "src/ssl/ssl_mbed.mmp"), rom="ssl.dll",
                       cdriver=True, allow_wsd=True, device=True, package_only=True, arm_only=True,
                       **{"def": SSL_DEF},
                       flags=MBEDTLS_INC,
                       defs=[MBEDTLS_CFG, "__SOFTFP=", "MBEDTLS_PLATFORM_MS_TIME_ALT", "PHOREPOC_SSL_TRACE"],
                       rom_data=[CA_BUNDLE],
                       extra=_mbedtls_sources()),
    # libssl.dll's OpenSSL 3 engine (pe_engine_openssl.c + the seed source) as a static library: the OpenSSL 3 headers
    # first, every OpenSSL 3 name renamed to ph3_<name> (ph3_rename.h), so it binds to libssl_ph3.a / libcrypto_ph3.a.
    # It stands before libssl_ph: an ARM build goes through this list in order, and a DLL linked before its library exists
    # is left with stubs
    "pe_openssl": dict(mmp=os.path.join(OS_ROOT, "src/libssl/pe_openssl.mmp"), incs_first=[OPENSSL_INC],
                       arm_incs_first=True, flags=["-include", PH3_RENAME], defs=["__SOFTFP="]),
    # Open C's libssl.dll (OpenSSL 0.9.8g ABI: QtNetwork, javassl, Internet Radio) with TLS 1.2/1.3: the 0.9.8 front end
    # (ossl_ssl.c) over the engine library pe_openssl.lib and the RENAMED archives (its own exports and its libcrypto.dll
    # imports are OpenSSL's names too). Its CA bundle is the one SSL.DLL puts in the ROM.
    "libssl_ph": dict(mmp=os.path.join(OS_ROOT, "src/libssl/libssl_openssl.mmp"), rom="libssl.dll",
                      cdriver=True, allow_wsd=True,
                      **{"def": LIBSSL_DEF},
                      defs=["__SOFTFP=", "PHOREPOC_LIBSSL_TRACE"],
                      **_archives("_ph3")),
    # crpkcs12.dll: certificate bundles (.p12 / .pfx) for the certificate installer and for the recogniser of the file type.
    # The release's own parser (core's crpkcs12_2010) knows only the ciphers of its time; it is asked for those OpenSSL lacks
    "crpkcs12": dict(mmp=os.path.join(OS_ROOT, "src/crpkcs12/crpkcs12_openssl.mmp"),
                     cdriver=True, allow_wsd=True,
                     **{"def": "../symbian-rcl3/oss.FCL.sf.mw.securitysrv/pkiutilities/PKCS12/CrPkcs12/eabi/crpkcs12U.DEF"},
                     incs_first=[OPENSSL_INC], arm_incs_first=True,
                     defs=["__SOFTFP="],
                     **_archives()),
    # the OpenSSL 0.9.8 API smoke test over libssl_ph (TCP + TLS to example.com:443, "[ssltest]" lines)
    "ssltest": dict(mmp=os.path.join(OS_ROOT, "src/tests/ssltest/ssltest.mmp"), defs=["__SOFTFP="]),
    # crpkcs12.dll over bundles of every kind (os/src/tests/p12test/gen.sh makes them)
    "p12test": dict(mmp=os.path.join(OS_ROOT, "src/tests/p12test/p12test.mmp"), test=True),
    # which SSL.DLL a stock phone's loader picks (writes C:\data\sslprobe.txt)
    "sslprobe": dict(mmp=os.path.join(OS_ROOT, "src/tests/sslprobe/sslprobe.mmp"), device=True),
    # does SSL.DLL resume TLS sessions? three https connections, "[sslresume] PASS" (C:\data\sslresume.txt)
    "sslresume": dict(mmp=os.path.join(OS_ROOT, "src/tests/sslresume/sslresume.mmp"), defs=["__SOFTFP="]),
}

# core's `ssl` keeps the 2010 SSL.MMP (the ARM device build of the release's own TLS); with this layer its x32 build is
# ours (SSL_2010=1 in the environment keeps the 2010 one on x32 too).
EXTEND = {} if os.environ.get("SSL_2010") else {
    "ssl": dict(x32_mmp=OPENSSL_MMP,
                **{"def": SSL_DEF},
                incs_first=[OPENSSL_INC],
                x32_archives=_archives()["x32_archives"], ldflags=_archives()["ldflags"],
                rom_data=[CA_BUNDLE, SSL_INI],
                # the ROM stub (the pdk's tools/rom_stubs.py -> z:\system\install\ssl_stub.sis) carrying the legacy package's
                # UID (recipes/sis.sh): SWI then sees "Phorepoc TLS for older phones" as installed on every image of this layer,
                # and a stray tls-legacy-arm.sis (no ROM-upgrade flag) can never eclipse the image's own ssl.dll.
                # Catalogue hides the listing there (index: compatibility.builtin_on_phorepoc)
                rom_stub=dict(uid=0xE7016F00, name="Phorepoc TLS", files=[r"sys\bin\ssl.dll"])),
}

