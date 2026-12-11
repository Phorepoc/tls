#!/usr/bin/env bash
# Copyright The Phorepoc Authors
# SPDX-License-Identifier: AGPL-3.0-only

# recipes/prepare.sh -- run by the build before the components (pdk docs/layering.md), on the host: mbedTLS and the CA
# bundle at their pinned versions; for x32 mbedTLS is also built here (the ARM builds compile it as components, and the
# libssl.dll front ends use it). The board's TLS engine behind SSL.DLL is OpenSSL unless ENGINE=mbedtls
# (registry/components_tls.py): OpenSSL 3.5 is fetched at its pinned version and built as static archives for the
# architecture (x32, or arm).
set -eu
: "${PHOREPOC_BUILD:?}" "${PHOREPOC_PDK:?}" "${PHOREPOC_ARCH:?}"
HERE="$(cd "$(dirname "$0")/.." && pwd)"; ROOT="$(dirname "$HERE")"   # (the folder of all the checkouts)
# inside a build container already (no docker there): the same steps in place -- they silently did not run
if [ -f /.dockerenv ] || ! command -v docker >/dev/null; then RUN=(bash -c); cd "$HERE"
else RUN=(docker run --rm -v "$ROOT:$ROOT" -v "$PHOREPOC_BUILD:$PHOREPOC_BUILD" -w "$HERE" \
	-e PHOREPOC_BUILD -e PHOREPOC_PDK -e PHOREPOC_CORE -e PHOREPOC_SYMBIAN -e PHOREPOC_ADAPTATIONS -e PHOREPOC_ARCH -e ENGINE \
	"${PHOREPOC_IMAGE:-ghcr.io/phorepoc/base:latest}" bash -c); fi
"${RUN[@]}" 'set -e; bash recipes/fetch_mbedtls.sh; bash recipes/fetch_cacert.sh
		if [ "$PHOREPOC_ARCH" = x32 ]; then bash recipes/build_mbedtls.sh; fi
		if [ "${ENGINE:-openssl}" = openssl ]; then
			bash recipes/fetch_openssl.sh
			case "$PHOREPOC_ARCH" in x32) bash recipes/build_openssl.sh ;; arm64|x64) bash recipes/build_openssl.sh --lp64 ;; *) bash recipes/build_openssl.sh --arm ;; esac
		fi'
