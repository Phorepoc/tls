#!/usr/bin/env bash
# Copyright The Phorepoc Authors
# SPDX-License-Identifier: AGPL-3.0-only WITH LicenseRef-Phorepoc-Build-Output-Exception-1.0
#
# gen.sh DIRECTORY -- the bundles p12test reads: made on the build host with the openssl program (3.x with its legacy
# provider). The names say what p12test has to find.
set -eu
O=$1; mkdir -p "$O"; O=$(cd "$O" && pwd); W=$(mktemp -d); cd "$W"
export OPENSSL_CONF=/dev/null
q() { openssl "$@" 2> err.txt || { cat err.txt >&2; exit 1; }; }
printf 'basicConstraints=critical,CA:TRUE\nkeyUsage=keyCertSign,cRLSign\n' > ca.ext
printf 'basicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\n' > user.ext
q genrsa -out ca.key 2048
q req -new -key ca.key -subj "/CN=Test Root" -out ca.csr
q x509 -req -in ca.csr -signkey ca.key -days 7300 -sha256 -extfile ca.ext -out ca.pem
q genrsa -out user.key 2048
q req -new -key user.key -subj "/CN=Test User" -out user.csr
q x509 -req -in user.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 3650 -sha256 -extfile user.ext -out user.pem
p12() { n=$1; shift; q pkcs12 -export -inkey user.key -in user.pem -out "$O/$n.p12" "$@"; }
p12 aes256-psecret-u1-c1-k1 -certfile ca.pem -passout pass:secret
p12 aes256nochain-psecret-u1-c0-k1 -passout pass:secret
p12 des3-psecret-u1-c1-k1 -certfile ca.pem -passout pass:secret -keypbe PBE-SHA1-3DES -certpbe PBE-SHA1-3DES -macalg sha1
p12 rc2-psecret-u1-c1-k1 -certfile ca.pem -passout pass:secret -legacy -keypbe PBE-SHA1-3DES -certpbe PBE-SHA1-RC2-40 -macalg sha1
p12 empty-p-u1-c1-k1 -certfile ca.pem -passout pass:
p12 nomac-psecret-u1-c1-k1 -certfile ca.pem -passout pass:secret -nomac
p12 plaincerts-psecret-u1-c1-k1 -certfile ca.pem -passout pass:secret -certpbe NONE
p12 umlaut-pumlaut-u1-c1-k1 -certfile ca.pem -passout "pass:$(printf 'p\303\244ss\342\202\254')"
q pkcs12 -export -nokeys -in ca.pem -out "$O/certonly-psecret-u0-c1-k0.p12" -passout pass:secret
# to be refused: a wrong password (KErrBadPassphrase = -11000), a file cut off, something else
cp "$O/aes256-psecret-u1-c1-k1.p12" "$O/wrongpass-pother-e11000.p12"
cp "$O/rc2-psecret-u1-c1-k1.p12" "$O/wrongpassrc2-pother-e11000.p12"
head -c 900 "$O/aes256-psecret-u1-c1-k1.p12" > "$O/cut-psecret-e20.p12"
cp ca.pem "$O/pem-psecret-e20.p12"
ls "$O"
cd /; rm -r "$W"
