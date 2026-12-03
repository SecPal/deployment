#!/usr/bin/bash
# SPDX-FileCopyrightText: 2026 SecPal Contributors
# SPDX-License-Identifier: MIT
# shellcheck disable=SC1091,SC2034,SC2154

# The existing attended enrollment, scoped to the authorized fresh Lab cohort.
set -Eeuo pipefail
umask 077
procedure=$(readlink -f -- "${BASH_SOURCE[0]}")
cd /
[[ $EUID == 0 && $# == 5 ]] || exit 64
target=$1 stage=$2 revision=$3 operation=$4 dispatched=$5
fresh_phase() { phase=$1; }
fresh_exit() {
    local status=$?
    if [[ -n ${seed_path:-} ]]; then
        runtime podman exec "$slot-php-fpm" rm -f -- "$seed_path" >/dev/null 2>&1 || :
    fi
    if ((status != 0)); then printf 'FCOS Lab operation failed: fcos-lab-fresh.%s\n' "$phase" >&2; fi
}
fresh_phase admission
trap fresh_exit EXIT
[[ $dispatched =~ ^[a-f0-9]{64}$ && $(sha256sum < "$procedure") == "$dispatched  -" ]]
case "$target:$(uname -m)" in
    cx23:x86_64) cluster=7710251108046708761 platform=linux/amd64 ;;
    cx33:x86_64) cluster=7710259205002502169 platform=linux/amd64 ;;
    cax21:aarch64) cluster=7710253390870708249 platform=linux/arm64 ;;
    *) exit 64 ;;
esac
[[ $stage =~ ^/var/tmp/secpal-fresh-api93\.[[:alnum:]]{8}$ && $revision =~ ^[0-9a-f]{40}$ ]]
[[ $operation == stage || $operation == activate ]]
[[ $(stat -c '%u %g %a' "$stage") == '0 0 711' && ! -L $stage ]]
guest=/usr/local/libexec/secpal-fcos-lab-rollout/guest
[[ $(stat -c '%u %g %a' "$guest") == '0 0 755' && ! -L $guest ]]
# shellcheck source=scripts/fcos-lab-rollout-guest.sh
source "$guest"
trusted_directory "$store" '0 0 700'
[[ -f $policy && ! -L $policy && $(stat -c '%u %g %a' "$policy") == '0 0 600' ]]
jq -e 'keys == ["foundation","host","machine_id","witness"]' "$policy" >/dev/null
[[ $(jq -er .host "$policy") == "$target" && $(jq -er .machine_id "$policy") == "$(cat /etc/machine-id)" ]]
mapfile -t inputs < <(grep -vE '^(#|$)' "$peer/release-paths.txt")
exec 9>"$store/lock"
flock -n 9
scratch=$stage
refresh
[[ $(git_object rev-parse "$branch") == "$revision" ]]
cmp -s "$procedure" <(git_object show "$revision:scripts/fcos-lab-adopt-fresh-baseline.sh")
api_source=eedacc0fc66a4bd59ded0fc8b71b8e9490c2c946
pair=sha256:ea2c5becb61b6381d113a45abe92c7ff5309b92ca930811d1161c70c67c9e73a
front_source=f120d994fd2546486f9bee16557f752c2c841b0b
front_index=sha256:6954ee63a157b15d36c64ba6e6b679ae5afed476c9f4325e8430338c049234b9
mapfile -t pins < <(backend_pins "$revision")
[[ ${#pins[@]} == 5 && ${pins[0]} == "$api_source" && ${pins[1]} == "$pair" ]]
[[ $(frontend_field "$revision" FRONTEND_SOURCE_COMMIT "$sha") == "$front_source" &&
   $(frontend_field "$revision" FRONTEND_DIGEST "$digest") == "$front_index" ]]
wanted=$(fingerprint "$revision")
admitted "$revision" "$wanted"
fresh_phase archive
for path in proof nginx.tar fpm.tar streets.csv current-guest; do
    [[ -f $stage/$path && ! -L $stage/$path && $(stat -c %u "$stage/$path") == 0 ]]
done
cmp -s "$stage/current-guest" <(git_object show "$revision:scripts/fcos-lab-rollout-guest.sh")
[[ $(stat -c %s "$stage/proof") -le 4000000 && $(stat -c %s "$stage/nginx.tar") -le $archive_max &&
   $(stat -c %s "$stage/fpm.tar") -le $archive_max ]]
verify_archived_backend "${pins[@]}"
printf '%s  %s\n' 1066a96a6b3a16629a94c834fca49fe58a2bb01558e17242c53a12d68b290088 "$stage/streets.csv" |
    sha256sum --check --status
# The reviewed guest functions independently bind both native subjects from the receipt.
config_for() {
    local ref=$1 source=$2 raw
    raw=$(runtime podman image inspect --format \
        '{{.Id}} {{.Digest}} {{.Architecture}} {{.Config.User}} {{index .Labels "org.opencontainers.image.revision"}}' "$ref")
    [[ $raw =~ ^([^[:space:]]+)\ "${ref##*@}"\ "${platform#linux/}"\ (101:101|secpal|10001(:10001)?)\ "$source"$ ]]
    normalize_image "${BASH_REMATCH[1]}"
}
images='{}'
for role in nginx fpm; do
    child=$(cat "$stage/$role.child")
    [[ $child =~ ^$digest$ ]]
    ref="$api_image@$child"
    if [[ $operation == stage ]]; then pull_archived_child "$role" "$api_image"; fi
    identity=$(config_for "$ref" "$api_source")
    images=$(jq -c --arg role "$role" --arg ref "$ref" --arg config "$identity" \
        '.[$role]={ref:$ref,config:$config}' <<< "$images")
done
fresh_phase predecessor
previous=$(cat "$store/accepted.json")
expected_ledger=add031b713105ebedd9ec674ca9d06e1416a12e73b8d3daefbadb36496ac5177
if [[ $(jq -er .fingerprint <<< "$previous") == "$wanted" ]]; then
    enrolled=$(jq -er .revision <<< "$previous")
    admitted "$enrolled" "$wanted"
    jq -e --arg pair "$pair" --argjson images "$images" \
        '.backend.pair==$pair and .backend.nginx==$images.nginx and .backend.fpm==$images.fpm' <<< "$previous" >/dev/null
    check_installed && matches "$previous" && migrations_idle || exit 1
    new_cluster=$(sql 'SELECT system_identifier FROM pg_control_system()')
    schema=$(backend_schema --no-owner --no-privileges)
    ledger=$(backend_ledger_hash)
    [[ $new_cluster =~ ^[0-9]+$ && $new_cluster == "$(cat "$store/cluster-id")" && $schema =~ ^$hash$ &&
       $ledger == "$expected_ledger" ]]
    if [[ $operation == stage ]]; then
        jq -cn --arg host "$target" --arg fingerprint "$wanted" --argjson images "$images" '$ARGS.named'
        exit
    fi
    witness=$(jq -er '.witness | select(test("^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$"))' "$policy")
    fresh_phase guest-health
    health "$previous"
    fresh_phase enrollment
    candidate=$(jq -c --arg revision "$revision" '.revision=$revision' <<< "$previous")
    persist_accepted "$candidate"
    jq -cn --arg target "$target" --arg fingerprint "$wanted" --arg membership "$witness" \
        --arg cluster "$new_cluster" --arg schema "$schema" --arg ledger "$ledger" \
        '$ARGS.named + {already_enrolled:true}'
    exit
fi
jq -e --arg image "$front_index" '.revision=="b11bc834f033f580f9e87f3c474ba51d58dccf5e" and .index==$image
    and .backend.pair=="sha256:fec1bf683cc4cb545d0b7e1af7038b0b5f317499388b22f828c9b5735c3e4c1e"' <<< "$previous" >/dev/null
front_ref=$(jq -er .ref <<< "$previous")
[[ $(config_for "$front_ref" "$front_source") == "$(jq -er .config <<< "$previous")" ]]
candidate=$(jq -c --arg revision "$revision" --arg fingerprint "$wanted" --arg pair "$pair" --arg expiry "${pins[4]}" \
    --argjson images "$images" '.revision=$revision | .fingerprint=$fingerprint | .backend=($images+{pair:$pair,expires:$expiry})' <<< "$previous")
if [[ ! -e $stage/resetting ]]; then
    check_installed && matches "$previous" && migrations_idle || exit 1
    [[ $(sql 'SELECT system_identifier FROM pg_control_system()') == "$cluster" && $(cat "$store/cluster-id") == "$cluster" ]]
    [[ $(backend_ledger_hash) == 650271e203e03a473618dbe7f7bcb1e9e9a26e4627ce4a27cef2c7f932e87e93 ]]
fi
if [[ $operation == stage ]]; then
    [[ ! -e $stage/resetting ]]
    jq -cn --arg host "$target" --arg fingerprint "$wanted" --argjson images "$images" '$ARGS.named'
    exit
fi
IFS= read -r password
[[ ${#password} -ge 8 && ${#password} -le 72 ]]
[[ ! -e $stage/resetting ]] || { printf '%s\n' 'A previous reset needs its bounded stage reconciled.' >&2; exit 1; }
[[ $(timeout 24 git ls-remote --exit-code https://github.com/SecPal/api.git refs/heads/main | cut -f 1) == "$api_source" ]]
[[ $(timeout 24 git ls-remote --exit-code https://github.com/SecPal/frontend.git refs/heads/main | cut -f 1) == "$front_source" ]]
roles_helper=$assets/assets/fcos-poc-db-roles.sh
[[ $(sha256sum < "$roles_helper") == "$(git_object show "$revision:scripts/fcos-poc-db-roles.sh" | sha256sum)" ]]
[[ $(sha256sum < "$assets/assets/init-local-secrets.sh") == "$(git_object show "$revision:scripts/init-local-secrets.sh" | sha256sum)" ]]
for role in postgres secrets private-storage; do
    [[ $(runtime podman volume inspect --format '{{index .Labels "org.secpal.integration.instance"}}' "$slot-$role") == haproxy01 ]]
done
# Stop only the enrolled workload. Other host services and the existing archive custody remain outside the transaction.
fresh_phase stop-workloads
touch "$stage/resetting"
runtime systemctl --user --job-mode=ignore-requirements stop "$slot-gateway.socket" "$slot-gateway.service" \
    "$slot-api.service" "$slot-php-fpm.service" "$slot-worker-general.service" "$slot-worker-hash-chain.service" \
    "$slot-scheduler.service" "$slot-migrate.service" "$slot-postgres.service" "$slot-secrets-init.service"
for role in api php-fpm worker-general worker-hash-chain scheduler migrate postgres secrets-init gateway; do
    [[ $(runtime systemctl --user show --value -p ActiveState "$slot-$role.service") == inactive ]]
done
runtime systemctl --user stop "$slot-postgres-volume.service" "$slot-secrets-volume.service" "$slot-private-storage-volume.service"
for role in postgres secrets private-storage; do
    [[ -z $(runtime podman ps -a --filter "volume=$slot-$role" --format '{{.Names}}') ]]
done
fresh_phase reset-volumes
runtime podman volume rm "$slot-postgres" "$slot-secrets" "$slot-private-storage"
fresh_phase initialize
identity=$slot-global-identity-roots
[[ ! -e $units/$identity.volume ]]
identity_root=/run/secpal/global-identity-roots
printf '[Volume]\nVolumeName=%s\nLabel=org.secpal.integration=true\nLabel=org.secpal.integration.instance=haproxy01\n' "$identity" > "$units/$identity.volume"
chmod 0644 "$units/$identity.volume"
fpm_ref=$(jq -er .fpm.ref <<< "$images")
rewrite_unit() {
    local role=$1 temporary path=$units/$slot-$1.container
    shift
    release_asset "$path"
    temporary=$(mktemp "${path%/*}/.fresh.XXXXXXXX")
    awk -v ref="$fpm_ref" -v replace="$role" '
        /^Image=/ && (replace=="migrate" || replace=="secrets-init") {print "Image=" ref; next}
        /^Environment=SECPAL_POSTGRES_TLS_PROFILE=/ && replace=="secrets-init" {next}
        /^\[Service\]/ {while (getline extra < "/dev/stdin" > 0) print extra}
        {print}
    ' "$path" > "$temporary" <<< "$(printf '%s\n' "$@")"
    chmod 0644 "$temporary"
    chcon --reference="$path" "$temporary"
    mv -T -- "$temporary" "$path"
}
rewrite_unit secrets-init "Environment=SECPAL_POSTGRES_TLS_PROFILE=persistent-lab" \
    "Environment=SECPAL_FIXTURE_IDENTITY_ROOTS=$identity_root" "Volume=$identity.volume:$identity_root:rw,z"
restorecon "$units/$identity.volume"
runtime systemctl --user daemon-reload
runtime systemctl --user start "$slot-secrets-init.service"
volume=$(runtime podman volume inspect --format '{{.Mountpoint}}' "$slot-secrets")
[[ $volume == /var/home/secpal-runtime/.local/share/containers/storage/volumes/"$slot"-secrets/_data ]]
kek_hash=$(runtime podman unshare sha256sum "$volume/api/tenant-kek" | cut -d ' ' -f 1)
kek_id=$(cat /proc/sys/kernel/random/uuid)
[[ $kek_hash =~ ^$hash$ && $kek_id =~ ^[a-f0-9-]{36}$ ]]
for role in migrate php-fpm worker-general worker-hash-chain scheduler; do
    args=("Environment=TENANT_KEK_ID=$kek_id" "Environment=TENANT_KEK_GENERATION=1" "Environment=TENANT_KEK_FINGERPRINT=$kek_hash")
    case "$role" in migrate|php-fpm|worker-general)
        args+=("Environment=GLOBAL_IDENTITY_ROOT_DIRECTORY=$identity_root" "Volume=$identity.volume:$identity_root:ro,z");;
    esac
    rewrite_unit "$role" "${args[@]}"
done
install_backend_refs "$candidate"
write_release_asset "$fpm_pool" render_api_release "$fpm_pool" "$api_source"
runtime systemctl --user daemon-reload
runtime bash "$roles_helper" prepare haproxy01
runtime systemctl --user start "$slot-postgres.service"
for ((i=0;i<60;i++)); do
    if sql 'SELECT 1' >/dev/null 2>&1; then break; fi
    sleep 1
done
new_cluster=$(sql 'SELECT system_identifier FROM pg_control_system()')
[[ $new_cluster =~ ^[0-9]+$ && $new_cluster != "$cluster" ]]
fresh_phase migration
runtime bash "$roles_helper" migrate haproxy01
fresh_phase seed
runtime systemctl --user --job-mode=ignore-dependencies start "$slot-php-fpm.service"
seed_path=/app/storage/app/private/.fresh-openplz.csv
# The path argument is expanded by the process inside the container.
# shellcheck disable=SC2016
runtime podman exec -i "$slot-php-fpm" sh -ec 'umask 077; cat > "$1"' -- "$seed_path" < "$stage/streets.csv"
runtime podman exec "$slot-php-fpm" php artisan identity:bootstrap integration-fixture 1 --force --no-interaction >&2
runtime podman exec -e "ADDRESS_DATA_SETUP_SOURCE_PATH=$seed_path" "$slot-php-fpm" php artisan db:seed --force --no-interaction >&2
printf '%s\n' "$password" | runtime podman exec -i "$slot-php-fpm" php artisan identity:seed-preview --no-interaction >&2
unset password
runtime podman exec "$slot-php-fpm" rm -f -- "$seed_path"
unset seed_path
# Project the grants through the same membership service used by authenticated context requests.
runtime podman exec -i "$slot-php-fpm" php >&2 <<'PHP_MEMBERSHIP'
<?php
require '/app/vendor/autoload.php';
$app = require '/app/bootstrap/app.php';
$app->make(Illuminate\Contracts\Console\Kernel::class)->bootstrap();
$account = $app->make(App\Services\GlobalIdentity\GlobalIdentityAccounts::class)->find('test@example.com');
if ($account === null) exit(1);
$links = $app->make(App\Repositories\TenantMembershipRepository::class)->forUser($account->id);
if ($links->count() !== 1) exit(1);
$link = $links->first();
if (App\Models\Tenant::query()->whereKey($link->tenant_id)->value('name') !== 'SecPal development tenant') exit(1);
$verified = $app->make(App\Services\TenantMembershipService::class)->reconcile($link->tenant_id, $account->id);
if ($verified->id !== $link->id || $verified->state !== App\Enums\TenantMembershipState::Active) exit(1);
PHP_MEMBERSHIP
witness=$(sql "SELECT m.id FROM tenant_memberships AS m JOIN tenants AS t ON t.id=m.tenant_id
    WHERE m.user_id IS NOT NULL AND m.state='active' AND NOT m.is_suspended AND t.name='SecPal development tenant'")
[[ $witness =~ ^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$ ]]
schema=$(backend_schema --no-owner --no-privileges)
ledger=$(backend_ledger_hash)
[[ $schema =~ ^$hash$ && $ledger == "$expected_ledger" ]]
migrations_idle
[[ $(sql "SELECT NOT rolcanlogin FROM pg_roles WHERE rolname='secpal_poc_migrate'") == t ]]
fresh_phase start-workloads
runtime systemctl --user --job-mode=ignore-dependencies start "$slot-api.service" "$slot-worker-general.service" \
    "$slot-worker-hash-chain.service" "$slot-scheduler.service"
runtime systemctl --user start "$slot-gateway.socket" "$slot-gateway.service"
# Enroll using the protected guest probe for the current membership contract.
fresh_phase guest-health
# The same functions are declared by the first sourced guest. The selected
# revision changes the membership check used for this acceptance.
# shellcheck source=/dev/null
source "$stage/current-guest"
printf '%s\n' "$new_cluster" > "$store/cluster-id"
frozen_layout > "$store/layout"
unchanged_roles fixed > "$store/roles"
check_installed && matches "$candidate" && health "$candidate" || exit 1
fresh_phase enrollment
new_policy=$(mktemp "${policy%/*}/.guest-baseline.XXXXXXXX")
jq --arg foundation "$revision" --arg membership "$witness" '.foundation=$foundation | .witness=$membership' "$policy" > "$new_policy"
chmod 0600 "$new_policy"
chcon --reference="$policy" "$new_policy"
mv -fT "$new_policy" "$policy"
install -o root -g root -m 0755 "$stage/current-guest" "$guest"
restorecon "$guest"
persist_accepted "$candidate"
rm -f -- "$store/prepared.json"
sync -f "$store"
jq -cn --arg target "$target" --arg fingerprint "$wanted" --arg membership "$witness" --arg cluster "$new_cluster" \
    --arg schema "$schema" --arg ledger "$ledger" '$ARGS.named'
