#!/usr/bin/env bash
# Copyright The Phorepoc Authors
# SPDX-License-Identifier: AGPL-3.0-only WITH LicenseRef-Phorepoc-Build-Output-Exception-1.0
#
# run.sh -- the host test of libssl.dll's OpenSSL 3 engine (hostlibssl.c + os/src/libssl/pe_engine_openssl.c,
# unmodified). Runs in the toolchain container (perl, gcc, g++, the openssl command and the fetched OpenSSL,
# recipes/fetch_openssl.sh):
#
#   docker volume create tls-build
#   docker run --rm -v tls-build:/build -v <this repository>:/tls ghcr.io/phorepoc/base \
#       bash /tls/os/src/tests/hostlibssl/run.sh
#
# Builds a NATIVE libssl/libcrypto with the device's Configure options (recipes/openssl_options.sh), once, into
# $TLS_BUILD/openssl-host-libssl (kept in the volume), and compiles the real seed provider (seed_symbian.cpp over the
# opensslhost shim). The certificates are test data, made fresh on every run with the container's openssl command
# (the device build has no-apps): a CA, a server certificate it signed, an expired one, and one from a CA the client
# does not know.
. "$(dirname "${BASH_SOURCE[0]}")/../../../../recipes/env.sh"
. "$TLS/recipes/openssl_options.sh"
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
bash "$TLS/recipes/fetch_openssl.sh" > /dev/null
B=$TLS_BUILD/openssl-host-libssl
if [ ! -f "$B/libssl.a" ] || [ ! -f "$B/libcrypto.a" ]; then
    rm -rf "$B"; mkdir -p "$B"
    (cd "$B" && perl "$OPENSSL_SRC/Configure" linux-x86_64 "${OPENSSL_OPTIONS[@]}" --prefix=/opt/openssl-host \
        > configure.log 2>&1) || { tail "$B/configure.log"; exit 1; }
    make -C "$B" -j "${JOBS:-$(nproc)}" build_libs > "$B/make.log" 2>&1 || { grep -m5 error "$B/make.log"; exit 1; }
fi
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
cd "$W"
export OPENSSL_CONF=/dev/null
ca() {	# <name> <subject>: a self-signed P-256 CA
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$1.key" -out "$1.pem" -days 30 \
        -subj "/CN=$2" -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign 2> /dev/null
    mkdir -p "$1.db"; : > "$1.db/index.txt"; echo 01 > "$1.db/serial"
    printf '[ca]\ndefault_ca=d\n[d]\ndatabase=%s\nnew_certs_dir=%s\nserial=%s\ndefault_md=sha256\npolicy=p\nunique_subject=no\n[p]\ncommonName=supplied\n' \
        "$1.db/index.txt" "$1.db" "$1.db/serial" > "$1.cnf"
}
leaf() {	# <name> <ca> <start> <end> (YYMMDDHHMMSSZ): a server certificate for test.phorepoc.invalid
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$1.key" -out "$1.csr" \
        -subj "/CN=test.phorepoc.invalid" 2> /dev/null
    printf 'subjectAltName=DNS:test.phorepoc.invalid\nbasicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=serverAuth\n' > "$1.ext"
    openssl ca -batch -notext -config "$2.cnf" -cert "$2.pem" -keyfile "$2.key" -in "$1.csr" -out "$1.pem" \
        -startdate "$3" -enddate "$4" -extfile "$1.ext" 2> "$1.log" || { cat "$1.log"; exit 1; }
}
t() { date -u -d "$1" +%y%m%d%H%M%SZ; }
ca ca "Phorepoc Test CA"
ca rogueca "Unknown CA"
openssl x509 -in ca.pem -outform DER -out ca.der
cat ca.pem rogueca.pem > bundle.pem
leaf good ca "$(t '-1 day')" "$(t '+10 days')"
leaf expired ca "$(t '-20 days')" "$(t '-10 days')"
leaf rogue rogueca "$(t '-1 day')" "$(t '+10 days')"
g++ -O1 -I"$TLS/os/src/tests/opensslhost/shim" -I"$B/include" -I"$OPENSSL_SRC/include" \
    -c "$TLS/os/src/openssl/seed_symbian.cpp" -o seed.o
gcc -O1 -g -Wall -I"$TLS/os/src/libssl" -I"$TLS/os/src/openssl" -I"$B/include" -I"$OPENSSL_SRC/include" \
    "$here/hostlibssl.c" "$TLS/os/src/libssl/pe_engine_openssl.c" seed.o "$B/libssl.a" "$B/libcrypto.a" -lstdc++ \
    -o hostlibssl
./hostlibssl "$W"
