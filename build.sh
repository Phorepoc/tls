#!/usr/bin/env bash
# Copyright The Phorepoc Authors
# SPDX-License-Identifier: AGPL-3.0-only
#
# build.sh -- fetch and build everything the registry entries need: OpenSSL (the x32 archives;
# build_openssl.sh --arm makes the ARM ones), the CA bundle.
# Inside the toolchain container, with PHOREPOC_PDK / PHOREPOC_CORE / PHOREPOC_BUILD set (see README.md).
set -eu
here=$(cd "$(dirname "$0")" && pwd)
bash "$here/recipes/fetch_openssl.sh"
bash "$here/recipes/build_openssl.sh"
bash "$here/recipes/fetch_cacert.sh"
