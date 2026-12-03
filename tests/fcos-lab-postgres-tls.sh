#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 SecPal Contributors
# SPDX-License-Identifier: MIT

set -euo pipefail
root=$(cd -- "$(dirname -- "$0")/.." && pwd)
# shellcheck source=scripts/fcos-lab-renew-postgres-tls.sh
source "$root/scripts/fcos-lab-renew-postgres-tls.sh"
fixture() {
    local name=$1 days=$2
    store=$temp/$name
    mkdir "$store"
    certificate=$store/server.crt
    key=$store/server.key
    trust=$store/client.pem
    served=$store/served.pem
    reload_log=$store/reload.log
    openssl req -new -x509 -newkey rsa:2048 -nodes -days "$days" -sha256 \
        -subj /CN=db.secpal.internal -addext 'subjectAltName=DNS:db.secpal.internal,DNS:postgres' \
        -addext 'extendedKeyUsage=serverAuth' -out "$certificate" -keyout "$key" 2>/dev/null
    cp "$certificate" "$served"
    cp "$certificate" "$trust"
    cp "$certificate" "$store/original.pem"
    cp "$key" "$store/original.key"
    : > "$reload_log"
    fail_candidate=false
    fail_reload=false
    fail_narrow=false
}

runtime() {
    [[ $1 == podman && $2 == unshare ]]
    shift 2
    if [[ $1 == stat ]]; then
        case "$4" in
            "$certificate") printf '%s\n' '999:999:644:1' ;;
            "$key") printf '%s\n' '999:999:400:1' ;;
            "$trust") printf '%s\n' '10001:10001:400:1' ;;
            *) return 1 ;;
        esac
    else
        "$@"
    fi
}

cluster() { printf '%s\n' '1234:unchanged'; }
reload() {
    if "$fail_reload"; then return 1; fi
    # Old and newly installed leaves must both be trusted at the reload boundary.
    openssl verify -purpose sslserver -verify_hostname db.secpal.internal \
        -CAfile "$trust" "$served" "$certificate" >/dev/null
    cp "$certificate" "$served"
    printf 'reload\n' >> "$reload_log"
}

probe() {
    [[ $(certificate_fingerprint "$served") == "$1" ]] || return 1
    if "$fail_narrow" && cmp -s "$certificate" "$trust"; then return 1; fi
    if "$fail_candidate" && ! cmp -s "$store/original.pem" "$served"; then return 1; fi
    openssl verify -purpose sslserver -verify_hostname db.secpal.internal \
        -CAfile "$trust" "$served" >/dev/null
}
await_probe() { probe "$@"; }

if [[ ${1:-} == reject-* ]]; then
    store=$2 certificate=$3 key=$4 trust=$5 served=$6 reload_log=$7
    fail_candidate=false fail_reload=false fail_narrow=false
    case $1 in
        reject-candidate) fail_candidate=true ;;
        reject-reload) fail_reload=true ;;
        reject-narrow-trust) fail_narrow=true ;;
        *) exit 64 ;;
    esac
    renew
    exit
fi

temp=$(mktemp -d)
trap 'rm -rf -- "$temp"' EXIT
fixture current 90
(renew)
cmp "$certificate" "$store/original.pem"
[[ ! -s $reload_log ]]

fixture due 15
(renew)
cmp "$certificate" "$served"
cmp "$certificate" "$trust"
cmp "$key" "$store/original.key"
[[ $(wc -l < "$reload_log") == 1 ]]
openssl x509 -in "$certificate" -checkend $((364 * 86400)) -noout
if openssl verify -CAfile "$trust" -verify_hostname wrong.invalid "$served" >/dev/null 2>&1; then
    exit 1
fi
(renew)
[[ $(wc -l < "$reload_log") == 1 ]]

fixture rejected 2
fail_candidate=true
if bash "$0" reject-candidate "$store" "$certificate" "$key" "$trust" "$served" "$reload_log"; then
    exit 1
fi
cmp "$certificate" "$store/original.pem"
cmp "$trust" "$store/original.pem"
cmp "$served" "$store/original.pem"
[[ $(wc -l < "$reload_log") == 2 ]]

fixture interrupted 2
openssl req -new -x509 -key "$key" -days 365 -subj '/CN=db.secpal.internal/serialNumber=replayed' \
    -addext 'subjectAltName=DNS:db.secpal.internal,DNS:postgres' \
    -addext 'extendedKeyUsage=serverAuth' -out "$store/replayed.pem"
cat "$certificate" "$store/replayed.pem" > "$trust"
cp "$store/replayed.pem" "$certificate"
cp "$trust" "$store/overlap.pem"
if bash "$0" reject-reload "$store" "$certificate" "$key" "$trust" "$served" "$reload_log"; then
    exit 1
fi
cmp "$trust" "$store/overlap.pem"
cmp "$served" "$store/original.pem"
[[ ! -s $reload_log ]]
if bash "$0" reject-narrow-trust "$store" "$certificate" "$key" "$trust" "$served" "$reload_log"; then
    exit 1
fi
cmp "$trust" "$store/overlap.pem"
cmp "$served" "$store/replayed.pem"
(renew)
cmp "$certificate" "$store/replayed.pem"
cmp "$certificate" "$served"
cmp "$certificate" "$trust"
[[ $(wc -l < "$reload_log") == 2 ]]

(
    # Exercise the production source order without enrolling or touching a guest.
    # shellcheck source=scripts/fcos-lab-rollout-guest.sh disable=SC1091
    source "$root/scripts/fcos-lab-rollout-guest.sh"
    [[ $(certificate_fingerprint "$temp/current/server.crt") =~ ^[0-9A-F]{64}$ ]]
)

printf '%s\n' 'PostgreSQL certificate material passed threshold, overlap, idempotency and rollback checks.'
