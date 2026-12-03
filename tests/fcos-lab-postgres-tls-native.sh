#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 SecPal Contributors
# SPDX-License-Identifier: MIT
set -Eeuo pipefail
[[ $# == 1 && $1 =~ ^docker\.io/library/postgres@sha256:[a-f0-9]{64}$ ]]
image=$1
root=$(cd -- "$(dirname -- "$0")/.." && pwd)
# shellcheck source=scripts/fcos-lab-renew-postgres-tls.sh
source "$root/scripts/fcos-lab-renew-postgres-tls.sh"
temp=$(mktemp -d)
container="secpal-oci-tls-$(basename "$temp")"
trap 'podman rm -f "$container" >/dev/null 2>&1 || true; rm -rf -- "$temp"' EXIT
store=$temp/private
mkdir -m 700 "$store"
certificate="$temp/server.crt"
key="$temp/server.key"
trust="$temp/client.pem"
openssl req -new -x509 -newkey rsa:2048 -nodes -days 2 -sha256 \
    -subj /CN=db.secpal.internal -addext 'subjectAltName=DNS:db.secpal.internal,DNS:postgres' \
    -addext 'extendedKeyUsage=serverAuth' -out "$certificate" -keyout "$key" 2>/dev/null
cp "$certificate" "$trust"
chmod 400 "$key"
openssl rand -hex 32 > "$temp/admin-password"
openssl rand -hex 32 > "$temp/runtime-password"
cat > "$temp/pg_hba.conf" <<'HBA'
local all secpal_fixture_admin trust
local all all reject
hostssl all all 127.0.0.1/32 scram-sha-256
host all all 127.0.0.1/32 reject
HBA
podman run --pull=never --detach --network=none --userns=keep-id --user "$(id -u):$(id -g)" \
    --name "$container" --tmpfs /var/lib/postgresql:rw,size=128m,mode=1777 \
    --volume "$temp:/fixture:ro,Z" --env POSTGRES_USER=secpal_fixture_admin \
    --env POSTGRES_DB=secpal --env POSTGRES_PASSWORD_FILE=/fixture/admin-password \
    "$image" postgres -c ssl=on -c ssl_cert_file=/fixture/server.crt -c ssl_key_file=/fixture/server.key \
    -c hba_file=/fixture/pg_hba.conf -c password_encryption=scram-sha-256 >/dev/null
sql() {
    podman exec "$container" psql -X -At -v ON_ERROR_STOP=1 -U secpal_fixture_admin -d secpal -c "$1"
}
for _ in {1..30}; do
    if [[ $(sql 'SHOW ssl' 2>/dev/null) == on ]]; then break; fi
    sleep 1
done
[[ $(sql 'SHOW ssl') == on ]]
sql 'CREATE ROLE secpal_poc_runtime LOGIN'
password=$(cat "$temp/runtime-password")
printf '%s\n%s\n' "$password" "$password" |
    podman exec -i "$container" psql -X -q -v ON_ERROR_STOP=1 -U secpal_fixture_admin -d secpal -c '\password secpal_poc_runtime'
unset password
sql "SELECT rolpassword LIKE 'SCRAM-SHA-256\$%' FROM pg_authid WHERE rolname='secpal_poc_runtime'" | grep -Fxq t
# Keep this isolated fixture on its own user and anonymous temporary paths.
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
probe() {
    local expected=$1
    [[ $(certificate_fingerprint "$certificate") == "$expected" ]] || return 1
    podman exec -i "$container" bash -es -- <<'CLIENT'
set -eu
base='hostaddr=127.0.0.1 dbname=secpal user=secpal_poc_runtime connect_timeout=3'
PGPASSWORD=$(cat /fixture/runtime-password)
export PGPASSWORD
[[ $(psql -XAt "$base host=db.secpal.internal sslmode=verify-full sslrootcert=/fixture/server.crt channel_binding=require" \
    -c "select version from pg_stat_ssl where pid=pg_backend_pid() and ssl") == TLSv1.3 ]]
[[ $(psql -XAt "$base host=db.secpal.internal sslmode=verify-full sslrootcert=/fixture/client.pem channel_binding=require" \
    -c 'select current_user') == secpal_poc_runtime ]]
unset PGPASSWORD
if psql -w "$base host=wrong.invalid sslmode=verify-full sslrootcert=/fixture/client.pem" -c 'select 1' > /dev/null 2>/tmp/wrong; then
    exit 1
fi
grep -Ei 'certificate.*does not match host name' /tmp/wrong >/dev/null
if psql -w "$base host=db.secpal.internal sslmode=disable gssencmode=disable" -c 'select 1' >/dev/null 2>/tmp/plain; then
    exit 1
fi
grep -Ei 'pg_hba\.conf.*no encryption' /tmp/plain >/dev/null
CLIENT
}
previous=$(cluster)
old=$(certificate_fingerprint "$certificate")
(renew)
[[ $(cluster) == "$previous" && $(certificate_fingerprint "$certificate") != "$old" ]]
cmp "$certificate" "$trust"
(renew)
printf '%s\n' 'Isolated PostgreSQL 18 accepted the new exact server certificate over authenticated TLS 1.3 after reload; cluster and postmaster identity were unchanged.'
