#!/bin/sh
# Подпись манифеста Ed25519 и проверка подписи открытым ключом.
#   sign.sh КЛЮЧ.pem dist/latest.json ОТКРЫТЫЙ_КЛЮЧ_HEX
# Ключи (один раз, на своём компьютере, закрытый ключ никуда, кроме секрета GitHub):
#   openssl genpkey -algorithm ed25519 -out netmon-sign.pem
#   openssl pkey -in netmon-sign.pem -pubout -outform DER | tail -c 32 | od -An -tx1 | tr -d ' \n'
set -eu
key=$1; file=$2; pub=$3
openssl pkeyutl -sign -rawin -inkey "$key" -in "$file" -out "$file.sig"
# проверка тем же открытым ключом, что вшит в службу
got=$(openssl pkey -in "$key" -pubout -outform DER | tail -c 32 | od -An -tx1 | tr -d ' \n')
[ "$got" = "$pub" ] || { echo "закрытый ключ не соответствует NETMON_UPDATE_PUBKEY"; exit 1; }
openssl pkey -in "$key" -pubout -out /tmp/netmon-pub.pem
openssl pkeyutl -verify -rawin -pubin -inkey /tmp/netmon-pub.pem -in "$file" -sigfile "$file.sig"
