#!/usr/bin/env bash
# Copyright The Phorepoc Authors
# SPDX-License-Identifier: AGPL-3.0-only

# recipes/prepare.sh -- run by the build before the components (pdk docs/layering.md), on the host: the CA bundle and
# OpenSSL 3.5 at their pinned versions, OpenSSL built as static archives for the architecture. With LEGACY_PACKAGE=1
# (package.conf: the package for older Symbian phones) mbedTLS instead, which the component compiles itself.
set -eu
: "${PHOREPOC_BUILD:?}" "${PHOREPOC_PDK:?}" "${PHOREPOC_ARCH:?}"
HERE="$(cd "$(dirname "$0")/.." && pwd)"; ROOT="$(dirname "$HERE")"   # (the folder of all the checkouts)
# inside a build container already (no docker there): the same steps in place -- they silently did not run
if [ -f /.dockerenv ] || ! command -v docker >/dev/null; then RUN=(bash -c); cd "$HERE"
else RUN=(docker run --rm -v "$ROOT:$ROOT" -v "$PHOREPOC_BUILD:$PHOREPOC_BUILD" -w "$HERE" \
	-e PHOREPOC_BUILD -e PHOREPOC_PDK -e PHOREPOC_CORE -e PHOREPOC_SYMBIAN -e PHOREPOC_ADAPTATIONS -e PHOREPOC_ARCH -e LEGACY_PACKAGE \
	"${PHOREPOC_IMAGE:-ghcr.io/phorepoc/base:latest}" bash -c); fi
"${RUN[@]}" 'set -e; bash recipes/fetch_cacert.sh
		if [ -n "${LEGACY_PACKAGE:-}" ]; then bash recipes/fetch_mbedtls.sh; exit; fi
		bash recipes/fetch_openssl.sh
		case "$PHOREPOC_ARCH" in x32) bash recipes/build_openssl.sh ;; arm64|x64) bash recipes/build_openssl.sh --lp64 ;; *) bash recipes/build_openssl.sh --arm ;; esac'
