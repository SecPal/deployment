#!/usr/bin/bash
# SPDX-FileCopyrightText: 2026 SecPal Contributors
# SPDX-License-Identifier: MIT
# The installed guest helper supplies the enrolled paths and workload slot.
# shellcheck disable=SC1091,SC2154

set -Eeuo pipefail
export PATH=/usr/bin:/usr/sbin LC_ALL=C
umask 077


replace() {
    local destination=$1 input=$2
    # shellcheck disable=SC2016
    runtime podman unshare bash -ec '
        dest=$1
        temporary=$(mktemp "$(dirname -- "$dest")/.rotate.XXXXXXXX")
        trap "rm -f -- \"\$temporary\"" EXIT
        cat > "$temporary"
        chown --reference="$dest" "$temporary"
        chmod --reference="$dest" "$temporary"
        if [ "$(stat -c %C "$temporary")" != "$(stat -c %C "$dest")" ]; then
            chcon --reference="$dest" "$temporary"
        fi
        sync "$temporary"
        mv -T -- "$temporary" "$dest"
        sync -f "$(dirname -- "$dest")"
    ' bash "$destination" < "$input"
}

certificate_fingerprint() { openssl x509 -in "$1" -noout -fingerprint -sha256 | cut -d= -f2 | tr -d ':'; }
cluster() { sql "SELECT system_identifier::text || ':' || pg_postmaster_start_time()::text FROM pg_control_system()"; }
reload() { [[ $(sql 'SELECT pg_reload_conf()') == t ]]; }

probe() {
    local expected=$1
    runtime timeout 18 podman exec -i --env "SECPAL_TLS_EXPECTED=$expected" "$slot-php-fpm" php \
        -d auto_prepend_file= -d display_errors=0 -d log_errors=0 <<'PHP'
<?php
$host = 'db.secpal.internal';
$dir = '/run/secpal/secrets/database';
$context = stream_context_create(['ssl' => [
    'verify_peer' => true, 'verify_peer_name' => true, 'peer_name' => $host,
    'allow_self_signed' => false, 'cafile' => "$dir/postgres-ca.crt", 'capture_peer_cert' => true,
]]);
try {
    $stream = @stream_socket_client("tcp://$host:5432", $errno, $error, 3, STREAM_CLIENT_CONNECT, $context);
    if (!$stream) exit(1);
    stream_set_timeout($stream, 3);
    if (fwrite($stream, pack('NN', 8, 80877103)) !== 8 || fread($stream, 1) !== 'S' ||
        @stream_socket_enable_crypto($stream, true, STREAM_CRYPTO_METHOD_TLSv1_3_CLIENT) !== true) exit(1);
    $cert = stream_context_get_options($stream)['ssl']['peer_certificate'];
    if (strtoupper(openssl_x509_fingerprint($cert, 'sha256')) !== getenv('SECPAL_TLS_EXPECTED')) exit(1);
    unset($stream);
    $user = trim(file_get_contents("$dir/postgres-username"));
    $password = trim(file_get_contents("$dir/postgres-password"));
    if ($user !== 'secpal_poc_runtime' || $password === '') exit(1);
    $base = "pgsql:port=5432;dbname=secpal;connect_timeout=3";
    $ssl = "sslmode=verify-full;sslrootcert=$dir/postgres-ca.crt";
    $pdo = new PDO("$base;host=$host;$ssl;channel_binding=require", $user, $password);
    if ($pdo->query("SELECT version FROM pg_stat_ssl WHERE pid = pg_backend_pid() AND ssl")->fetchColumn() !== 'TLSv1.3') exit(1);
    $address = gethostbyname($host);
    if (!filter_var($address, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) exit(1);
    $rejected = static function (string $dsn, string $pattern) use ($user): bool {
        try {
            new PDO($dsn, $user, '');
            return false;
        } catch (PDOException $error) {
            return preg_match($pattern, $error->getMessage()) === 1;
        }
    };
    if (!$rejected("$base;host=wrong.invalid;hostaddr=$address;$ssl", '/certificate.*does not match host name/i') ||
        !$rejected("$base;host=$host;sslmode=disable;gssencmode=disable", '/pg_hba\\.conf.*no encryption/i')) exit(1);
} catch (Throwable) {
    exit(1);
}
PHP
}

await_probe() {
    local wanted=$1
    for _ in {1..5}; do
        if probe "$wanted"; then return 0; fi
        sleep 1
    done
    return 1
}

cleanup() {
    local status=$?
    trap - EXIT
    if "$mutation" && ! "$reconciled"; then
        printf 'fcos-lab-postgres-tls.%s: failed; restoring previous certificate and trust\n' "$phase" >&2
        if replace "$trust" "$work/overlap.pem" && replace "$certificate" "$work/previous.pem" &&
            reload && await_probe "$before" && [[ $(cluster) == "$identity" ]] &&
            replace "$trust" "$work/previous-trust.pem" && await_probe "$before"; then
            printf '%s\n' 'fcos-lab-postgres-tls.rollback: previous certificate and trust verified' >&2
        else
            printf '%s\n' 'fcos-lab-postgres-tls.rollback: failed; local reconciliation required' >&2
            exit 1
        fi
        status=1
    elif (( status != 0 )); then
        printf 'fcos-lab-postgres-tls.%s: failed\n' "$phase" >&2
    fi
    rm -rf -- "$work"
    exit "$status"
}
verify_certificate() {
    local file=$1
    openssl x509 -in "$file" -pubkey -noout | cmp -s - "$work/key.pub" &&
        openssl x509 -in "$file" -noout -ext subjectAltName |
            grep -Eq '^ *DNS:db\.secpal\.internal(, DNS:postgres)? *$' &&
        openssl verify -check_ss_sig -purpose sslserver -verify_hostname db.secpal.internal \
            -CAfile "$file" -no-CApath -no-CAstore "$file" >/dev/null
}

renew() {
    work=$(mktemp -d "$store/.postgres-tls.XXXXXXXX")
    phase=observe
    mutation=false
    reconciled=false
    trap cleanup EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    for spec in "$certificate 999:999:644" "$key 999:999:400" "$trust 10001:10001:400"; do
        file=${spec% *}
        [[ -f $file && ! -L $file &&
           $(runtime podman unshare stat -c '%u:%g:%a:%h' "$file") == "${spec##* }:1" ]]
    done
    runtime podman unshare cat -- "$certificate" > "$work/previous.pem"
    runtime podman unshare cat -- "$trust" > "$work/previous-trust.pem"
    [[ $(stat -c %s "$work/previous-trust.pem") -le 16384 ]]
    before=$(certificate_fingerprint "$work/previous.pem")
    identity=$(cluster)
    [[ $identity =~ ^[0-9]+:.+$ ]]
    runtime podman unshare openssl pkey -in "$key" -pubout > "$work/key.pub"
    verify_certificate "$work/previous.pem"
    if ! cmp -s "$work/previous.pem" "$work/previous-trust.pem"; then
        # A prior interruption may have left two trusted certificates. Only
        # finish that transition if both anchors belong to this exact key.
        phase=reconcile-overlap
        awk -v folder="$work" '
            /^-----BEGIN CERTIFICATE-----$/ { if (inside || ++n > 2) exit 1; inside=1 }
            { if (!inside) exit 1; print > (folder "/trust-" n ".pem") }
            /^-----END CERTIFICATE-----$/ { inside=0 }
            END { if (inside || n < 1) exit 1 }
        ' "$work/previous-trust.pem"
        found=false
        for anchor in "$work"/trust-*.pem; do
            verify_certificate "$anchor"
            if [[ $(certificate_fingerprint "$anchor") == "$before" ]]; then found=true; fi
        done
        "$found"
        reload || return 1
        await_probe "$before" || return 1
        [[ $(cluster) == "$identity" ]]
        if ! replace "$trust" "$work/previous.pem" || ! probe "$before"; then
            replace "$trust" "$work/previous-trust.pem"
            return 1
        fi
        cp -- "$work/previous.pem" "$work/previous-trust.pem"
    else
        phase=verify-current
        probe "$before"
    fi
    if openssl x509 -checkend $((30 * 86400)) -in "$work/previous.pem" -noout >/dev/null; then
        printf '%s\n' 'fcos-lab-postgres-tls: current certificate is outside the renewal window'
        return
    fi
    phase=qualify-candidate
    serial=$(openssl rand -hex 16)
    # Distinct distinguished names let OpenSSL independently select the two
    # self-signed leaves in the overlap bundle. The key and DNS identity stay fixed.
    runtime podman unshare openssl req -new -x509 -key "$key" -sha256 -days 365 -set_serial "0x$serial" \
        -subj "/CN=db.secpal.internal/serialNumber=$serial" \
        -addext 'basicConstraints=critical,CA:TRUE' \
        -addext 'subjectAltName=DNS:db.secpal.internal,DNS:postgres' \
        -addext 'keyUsage=critical,digitalSignature,keyEncipherment,keyCertSign' \
        -addext 'extendedKeyUsage=serverAuth' > "$work/candidate.pem"
    verify_certificate "$work/candidate.pem"
    openssl x509 -checkend $((364 * 86400)) -in "$work/candidate.pem" -noout >/dev/null
    after=$(certificate_fingerprint "$work/candidate.pem")
    [[ $after != "$before" ]]
    cat "$work/previous.pem" "$work/candidate.pem" > "$work/overlap.pem"
    openssl verify -purpose sslserver -verify_hostname db.secpal.internal -CAfile "$work/overlap.pem" \
        "$work/previous.pem" "$work/candidate.pem" >/dev/null

    phase=publish-overlap
    mutation=true
    replace "$trust" "$work/overlap.pem"
    probe "$before"
    phase=reload-certificate
    replace "$certificate" "$work/candidate.pem"
    reload
    await_probe "$after"
    [[ $(cluster) == "$identity" ]]
    phase=narrow-trust
    replace "$trust" "$work/candidate.pem"
    probe "$after"
    reconciled=true
    printf '%s\n' 'fcos-lab-postgres-tls: renewed certificate and verified authenticated TLS after reload'
}

renew_enrolled_postgres_tls() {
    trap 'printf "%s\n" "fcos-lab-postgres-tls.enrollment: failed" >&2' ERR
    # Use the guest's account, enrollment and deployment lock. No SSH operation
    # or controller credential is involved.
    guest=/usr/local/libexec/secpal-fcos-lab-rollout/guest
    [[ $# == 0 && $EUID == 0 && -f $guest && ! -L $guest &&
       $(stat -c '%u:%g:%a' "$guest") == '0:0:755' ]]
    # shellcheck source=scripts/fcos-lab-rollout-guest.sh
    source "$guest"
    trusted_directory "$store" '0 0 700'
    [[ -f $policy && ! -L $policy && $(stat -c '%u:%g:%a' "$policy") == '0:0:600' ]]
    local host
    host=$(jq -er '.host' "$policy")
    case "$host:$(uname -m)" in
        cx23:x86_64|cx33:x86_64|cax21:aarch64) ;;
        *) exit 64 ;;
    esac
    jq -e --arg machine "$(cat /etc/machine-id)" \
        '.machine_id == $machine' "$policy" >/dev/null

    exec 9>"$store/lock"
    flock -w 30 9
    migrations_idle
    [[ $(sql "SELECT NOT rolcanlogin FROM pg_roles WHERE rolname='secpal_poc_migrate'") == t ]]
    storage=$(runtime podman volume inspect --format '{{.Mountpoint}}' "$slot-secrets")
    [[ $storage == /var/home/secpal-runtime/.local/share/containers/storage/volumes/"$slot"-secrets/_data ]]
    [[ $(runtime podman volume inspect --format '{{index .Labels "org.secpal.integration.instance"}}' "$slot-secrets") == haproxy01 ]]
    certificate="$storage/postgresql/server.crt"
    key="$storage/postgresql/server.key"
    trust="$storage/runtime-database/postgres-ca.crt"
    [[ ! -e $storage/migration-database && ! -L $storage/migration-database ]]
    trap - ERR
    renew
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
    renew_enrolled_postgres_tls "$@"
fi
